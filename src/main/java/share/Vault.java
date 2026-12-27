package share;

import java.io.*;
import java.nio.file.*;
import java.nio.ByteBuffer;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;

final class Vault {
    static final Path home = Path.of(System.getProperty("user.home"));
    static final Path root = home.resolve("RelayFiles");
    static final Path keys = home.resolve(".relay");
    static final SecureRandom random = new SecureRandom();
    static final int BLOCK = 1024 * 1024;
    private final SecretKey key;

    static byte[] randomBytes(int n) {
        byte[] bytes = new byte[n];
        random.nextBytes(bytes);
        return bytes;
    }

    static void configureTls(String[] args) throws Exception {
        Files.createDirectories(keys);
        String ip = Arrays.stream(args).filter(a -> a.startsWith("--server.address="))
                .map(a -> a.substring(a.indexOf('=')+1)).findFirst().orElse("127.0.0.1");
        if (!ip.matches("[0-9.]+")) throw new IllegalArgumentException("Use an IPv4 address");
        Path store = keys.resolve(ip + ".p12");
        Path pass = keys.resolve("tls-password");
        if (!Files.exists(pass))
            Files.writeString(pass, HexFormat.of().formatHex(randomBytes(32)), StandardOpenOption.CREATE_NEW);
        String password = Files.readString(pass);
        if (!Files.exists(store)) {
            var process = new ProcessBuilder(Path.of(System.getProperty("java.home"),"bin","keytool.exe").toString(),
                    "-genkeypair","-alias","relay","-keyalg","RSA","-keysize","3072","-validity","3650",
                    "-dname","CN=Relay","-ext","SAN=IP:"+ip+",IP:127.0.0.1,DNS:localhost",
                    "-keystore",store.toString(),"-storetype","PKCS12","-storepass:env","RELAY_TLS_PASS");
            process.environment().put("RELAY_TLS_PASS",password);
            if (process.inheritIO().start().waitFor()!=0) throw new IOException("Certificate generation failed");
        }
        System.setProperty("server.ssl.key-store",store.toUri().toString());
        System.setProperty("server.ssl.key-store-password",password);
        System.setProperty("server.ssl.enabled","true");
    }

    Vault() throws Exception {
        Files.createDirectories(root);
        Path path = keys.resolve("storage.key");
        if (!Files.exists(path)) {
            try (var files = Files.newDirectoryStream(root,"*.vault")) {
                if (files.iterator().hasNext()) throw new IOException("Restore missing storage.key");
            }
            Files.write(path,randomBytes(32),StandardOpenOption.CREATE_NEW);
        }
        key = new SecretKeySpec(Files.readAllBytes(path),"AES");
        migrate();
    }

    record Header(String name, long size, long time, String ownerHash) {}
    Path file(UUID id) { return root.resolve(id+".vault"); }

    // Bind each authenticated block to its position and file, including the header at index zero.
    private byte[] crypt(int mode, UUID id, int index, byte[] nonce, byte[] input) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode,key,new GCMParameterSpec(128,nonce));
        cipher.updateAAD(ByteBuffer.allocate(20).putLong(id.getMostSignificantBits())
                .putLong(id.getLeastSignificantBits()).putInt(index).array());
        return cipher.doFinal(input);
    }

    private void writeBlock(DataOutputStream out, UUID id, int index, byte[] bytes) throws Exception {
        byte[] nonce = randomBytes(12);
        out.writeInt(bytes.length);
        out.write(nonce);
        out.write(crypt(Cipher.ENCRYPT_MODE,id,index,nonce,bytes));
    }

    private byte[] readBlock(DataInputStream in, UUID id, int index) throws Exception {
        int n = in.readInt();
        if (n<1 || n>BLOCK) throw new IOException("Invalid block");
        return crypt(Cipher.DECRYPT_MODE,id,index,in.readNBytes(12),in.readNBytes(n+16));
    }

    // Each request contains four existing vault blocks, except the final request.
    static final int CHUNK = 4 * BLOCK;
    static final long RECORD = BLOCK + 4L + 12 + 16;
    private Path partial(UUID id) {return root.resolve(id+".partial");}

    synchronized void cancel(UUID id) throws IOException {
        Files.deleteIfExists(partial(id));
    }

    synchronized void append(UUID id, Header h, long offset, byte[] bytes) throws Exception {
        if (Files.exists(file(id))) {
            if (!read(id,null).ownerHash().equals(h.ownerHash())) throw new IOException("ID conflict");
            return; // Final response was lost.
        }
        Path path=partial(id);
        if (!Files.exists(path) && offset==0) {
            Path tmp=Files.createTempFile(root,"start-", ".part");
            try {
                try (var out=new DataOutputStream(Files.newOutputStream(tmp))) {writeHeader(out,id,h);}
                Files.move(tmp,path);
            } finally {Files.deleteIfExists(tmp);}
        }
        long start;
        try (var in=new DataInputStream(Files.newInputStream(path))) {
            byte[] header=readBlock(in,id,0);
            var meta=new DataInputStream(new ByteArrayInputStream(header));
            if (!meta.readUTF().equals(h.name()) || meta.readLong()!=h.size())
                throw new IOException("Upload metadata changed");
            meta.readLong();
            if (!meta.readUTF().equals(h.ownerHash())) throw new IOException("Invalid owner");
            start=header.length+32L+offset/BLOCK*RECORD;
        }
        long length=Files.size(path);
        if (length<start) throw new IOException("Missing earlier chunk");
        if (length>=start+4*RECORD && offset+bytes.length<h.size()) return;
        // Discard any incomplete tail left by an interrupted write.
        try (var channel=java.nio.channels.FileChannel.open(path,StandardOpenOption.WRITE)) {
            channel.truncate(start).position(start);
            var out=new DataOutputStream(java.nio.channels.Channels.newOutputStream(channel));
            for (int i=0;i<bytes.length;i+=BLOCK)
                writeBlock(out,id,1+(int)((offset+i)/BLOCK),Arrays.copyOfRange(bytes,i,Math.min(bytes.length,i+BLOCK)));
            channel.force(true);
        }
        if (offset+bytes.length==h.size()) Files.move(path,file(id));
    }
    private void writeHeader(DataOutputStream out, UUID id, Header h) throws Exception {
        var buffer = new ByteArrayOutputStream();
        var meta = new DataOutputStream(buffer);
        meta.writeUTF(h.name());
        meta.writeLong(h.size());
        meta.writeLong(h.time());
        meta.writeUTF(h.ownerHash());
        writeBlock(out,id,0,buffer.toByteArray());
    }
    void save(UUID id, Header h, InputStream source) throws Exception {
        Path temp = Files.createTempFile(root,"upload-", ".part");
        try {
            try (var out = new DataOutputStream(Files.newOutputStream(temp))) {
                writeHeader(out,id,h);
                int index=1;
                for (long remaining=h.size(); remaining>0;) {
                    byte[] bytes = source.readNBytes((int)Math.min(BLOCK,remaining));
                    if (bytes.length==0) throw new EOFException();
                    writeBlock(out,id,index++,bytes);
                    remaining-=bytes.length;
                }
                if (source.read()!=-1) throw new IOException("Unexpected length");
            }
            Files.move(temp,file(id));
        } finally { Files.deleteIfExists(temp); }
    }

    Header read(UUID id, OutputStream destination) throws Exception {
        try (var in = new DataInputStream(Files.newInputStream(file(id)))) {
            var meta = new DataInputStream(new ByteArrayInputStream(readBlock(in,id,0)));
            Header h = new Header(meta.readUTF(),meta.readLong(),meta.readLong(),meta.readUTF());
            if (destination!=null) {
                int index=1;
                for (long remaining=h.size(); remaining>0;) {
                    byte[] bytes=readBlock(in,id,index++);
                    if (bytes.length!=Math.min(BLOCK,remaining)) throw new IOException("Invalid length");
                    destination.write(bytes);
                    remaining-=bytes.length;
                }
            }
            return h;
        }
    }

    private void migrate() throws Exception {
        try (var entries=Files.newDirectoryStream(root,"*.name")) {
            for (Path name:entries) {
                UUID id;
                try { id=UUID.fromString(name.getFileName().toString().replace(".name","")); }
                catch (IllegalArgumentException e) {continue;}
                Path data=root.resolve(id+".data");
                if (!Files.exists(data)) continue;
                if (!Files.exists(file(id))) {
                    try (var source=Files.newInputStream(data)) {
                        save(id,new Header(Files.readString(name),Files.size(data),
                                Files.getLastModifiedTime(data).toMillis(),""),source);
                    }
                }
                MessageDigest a=MessageDigest.getInstance("SHA-256"), b=MessageDigest.getInstance("SHA-256");
                try (var source=new DigestInputStream(Files.newInputStream(data),a)) {
                    source.transferTo(OutputStream.nullOutputStream());
                }
                Header verified=read(id,new DigestOutputStream(OutputStream.nullOutputStream(),b));
                if (!verified.name().equals(Files.readString(name)) || !MessageDigest.isEqual(a.digest(),b.digest()))
                    throw new IOException("Migration verification failed");
                Files.delete(data);
                Files.delete(name);
            }
        }
    }
}

