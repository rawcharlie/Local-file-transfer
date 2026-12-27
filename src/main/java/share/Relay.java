package share;

import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.zip.*;
import jakarta.servlet.http.*;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@SpringBootApplication
@RestController
public class Relay {
    public static void main(String[] args) throws Exception {
        Vault.configureTls(args);
        SpringApplication.run(Relay.class,args);
    }

    private final Vault vault;
    public Relay() throws Exception {vault=new Vault();}
    record Item(UUID id,String name,long size,long time,boolean hostCanDelete) {}

    private boolean onServerPc(HttpServletRequest request) {
        // Use the direct TCP connection, never a forwarded client address.
        return request.getRemoteAddr().equals(request.getLocalAddr())
                && request.getLocalAddr().equals(request.getServerName());
    }

    @GetMapping("/files")
    List<Item> list(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setHeader("Cache-Control","no-store");
        boolean host = onServerPc(request);
        List<Item> result=new ArrayList<>();
        try (var entries=Files.newDirectoryStream(Vault.root,"*.vault")) {
            for (Path entry:entries) {
                try {
                    UUID id=UUID.fromString(entry.getFileName().toString().replace(".vault",""));
                    var h=vault.read(id,null);
                    result.add(new Item(id,h.name(),h.size(),h.time(),host));
                } catch (IllegalArgumentException | NoSuchFileException ignored) {}
            }
        }
        result.sort(Comparator.comparingLong(Item::time).reversed());
        return result;
    }

    String hash(String token) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(token.getBytes(StandardCharsets.UTF_8)));
    }

    @PostMapping(value="/files",consumes="application/octet-stream")
    Item upload(@RequestParam String name,@RequestHeader("X-Delete-Key") String token,
                HttpServletRequest request) throws Exception {
        long size=request.getContentLengthLong();
        if (size<0) throw new ResponseStatusException(HttpStatus.LENGTH_REQUIRED);
        if (size > 20L * 1024 * 1024 * 1024) throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
        if (!token.matches("[a-f0-9]{64}") || name.length()>512)
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        name=name.replace('\\','/').replaceAll("(?s)^.*/","").replaceAll("[\\p{Cntrl}\"]","_");
        if (name.isBlank() || name.equals(".") || name.equals("..")) name="download";
        UUID id=UUID.randomUUID();
        long now=System.currentTimeMillis();
        vault.save(id,new Vault.Header(name,size,now,hash(token)),request.getInputStream());
        return new Item(id,name,size,now,onServerPc(request));
    }

    @ExceptionHandler(NoSuchFileException.class)
    @ResponseStatus(HttpStatus.NOT_FOUND)
    void missing() {}

    @DeleteMapping("/files/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void delete(@PathVariable UUID id,@RequestHeader(value="X-Delete-Key",defaultValue="") String token,
                HttpServletRequest request) throws Exception {
        String expected=vault.read(id,null).ownerHash();
        boolean uploader = !expected.isEmpty() && MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                hash(token).getBytes(StandardCharsets.US_ASCII));
        if (!uploader && !onServerPc(request))
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        Files.delete(vault.file(id));
    }

    @GetMapping("/archive.zip")
    void archive(HttpServletRequest request,HttpServletResponse response) throws Exception {
        var files=list(request,response);
        response.setContentType("application/zip");
        response.setHeader("Content-Disposition","attachment; filename=\"Relay-files.zip\"");
        Set<String> used=new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        try (var zip=new ZipOutputStream(new BufferedOutputStream(response.getOutputStream(),65536))) {
            zip.setLevel(Deflater.NO_COMPRESSION);
            for (Item item:files) {
                String name=item.name().replaceAll("[\\\\/:*?\"<>|\\p{Cntrl}]","_")
                        .strip().replaceFirst("[. ]+$","");
                if (name.isEmpty()) name="file";
                if (name.matches("(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\\..*)?")) name="_"+name;
                int dot=name.lastIndexOf('.');
                if (dot<=0) dot=name.length();
                String unique=name;
                for (int n=2;!used.add(unique);n++)
                    unique=name.substring(0,dot)+" ("+n+")"+name.substring(dot);
                var entry=new ZipEntry(unique);
                entry.setTime(item.time());
                zip.putNextEntry(entry);
                vault.read(item.id(),zip);
                zip.closeEntry();
            }
        }
    }

    @GetMapping("/files/{id}")
    void download(@PathVariable UUID id,HttpServletResponse response) throws Exception {
        var h=vault.read(id,null);
        response.setContentType("application/octet-stream");
        response.setHeader("Cache-Control","no-store");
        response.setHeader("X-Content-Type-Options","nosniff");
        response.setHeader("Content-Disposition",ContentDisposition.attachment()
                .filename(h.name(),StandardCharsets.UTF_8).build().toString());
        response.setContentLengthLong(h.size());
        vault.read(id,response.getOutputStream());
    }
    private UUID transferId(String token) throws Exception {
        if (!token.matches("[a-f0-9]{64}")) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        var b=java.nio.ByteBuffer.wrap(HexFormat.of().parseHex(hash("transfer:"+token)));
        return new UUID(b.getLong(),b.getLong());
    }

    @PutMapping("/transfer")
    UUID chunk(@RequestParam String name,@RequestParam long size,@RequestParam long offset,
               @RequestHeader("X-Delete-Key") String token,HttpServletRequest request) throws Exception {
        UUID id=transferId(token);
        if (size>20L*1024*1024*1024) throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
        if (size<0 || offset<0 || offset%Vault.CHUNK!=0 || offset>size || (size>0 && offset==size)
                || name.isBlank() || name.length()>512 || name.matches("(?s).*[\\\\/\"\\p{Cntrl}].*"))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        int n=(int)Math.min(Vault.CHUNK,size-offset);
        if (request.getContentLengthLong()!=n) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        byte[] bytes=request.getInputStream().readNBytes(n);
        if (bytes.length!=n) throw new EOFException();
        vault.append(id,new Vault.Header(name,size,System.currentTimeMillis(),hash(token)),offset,bytes);
        return id;
    }

    @DeleteMapping("/transfer")
    void cancel(@RequestHeader("X-Delete-Key") String token) throws Exception {
        vault.cancel(transferId(token));
    }

    @GetMapping(value="/qr",produces="image/png")
    byte[] qr(HttpServletRequest request) throws Exception {
        String url="https://"+request.getLocalAddr()+":"+request.getLocalPort()+"/";
        var matrix=new com.google.zxing.qrcode.QRCodeWriter().encode(url,com.google.zxing.BarcodeFormat.QR_CODE,264,264);
        var image=new java.awt.image.BufferedImage(264,264,java.awt.image.BufferedImage.TYPE_BYTE_BINARY);
        for(int y=0;y<264;y++) for(int x=0;x<264;x++) image.setRGB(x,y,matrix.get(x,y)?0:0xffffff);
        var out=new ByteArrayOutputStream();
        javax.imageio.ImageIO.write(image,"png",out);
        return out.toByteArray();
    }

    private static final byte[] probe=Vault.randomBytes(4*1024*1024);
    @GetMapping("/speed")
    void speed(HttpServletResponse response) throws IOException {
        response.setHeader("Cache-Control","no-store");
        response.setContentType("application/octet-stream");
        response.getOutputStream().write(probe);
    }
    @PostMapping("/speed")
    void measure(HttpServletRequest request) throws IOException {
        if (request.getContentLengthLong()!=probe.length) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        request.getInputStream().transferTo(OutputStream.nullOutputStream());
    }
}

