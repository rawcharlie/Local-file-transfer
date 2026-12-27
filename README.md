# Local-file-transfer

**Relay** is a personal file-sharing server for devices on the same Wi-Fi network. Run it on a Windows PC, then open the HTTPS link on a phone or another computer. Clients only need a browser.

## Quick start

On the Windows host, install **JDK 21** and Git. Set `JAVA_HOME` to the JDK folder. Clone the repository once from PowerShell.

```powershell
git clone https://github.com/rawcharlie/Local-file-transfer.git
```

1. **Turn on** — Open the cloned `Local-file-transfer` folder in File Explorer and double-click **Start-Relay.cmd**. On first launch the included Maven Wrapper downloads Maven and dependencies and builds Relay automatically. This requires internet access. Later launches reuse the built JAR.
2. **Connect** — Wait for **Started Relay** and open the printed HTTPS address. Expand **Connect another device** and scan the QR code from a device on the same network.
3. **Turn off** — Double-click **Start-Relay.cmd** again, type **Y** and press Enter. Press Enter alone to keep sharing. You can also press **Ctrl+C** in the original server window.

The launcher uses Windows PowerShell and the adapter named `Wi-Fi`. No separate Maven installation is needed.

Relay generates a self-signed certificate for the server IP. Browsers may warn that the issuer is unknown. Verify the certificate fingerprint against the host before trusting it. Use **HTTPS** on port **8091**. Plain HTTP returns a 400 error.

Keep the terminal open while sharing. Stopping Relay interrupts active transfers and keeps saved files on disk.

## Share a file

1. Drag files onto the page or use **Choose files**. Multiple files upload in sequence. Each file can be up to 20 GiB (21,474,836,480 bytes).
2. Follow the progress bar, upload speed and estimated time remaining. Pause, resume or cancel the current transfer.
3. Open the shared list on another device and select **Download**. Only complete files appear. The list refreshes every three seconds.
4. Select **Delete** and confirm to remove a file from the server. The uploading browser can delete its own files. Anyone using a browser directly on the server PC can delete any shared file.

### Manage multiple files

**Download all (.zip)** streams completed files in one ZIP without saving another copy on the server. Duplicate names receive numeric suffixes. The downloaded ZIP is unencrypted.

**Delete all** on the server PC removes the listed files after confirmation. On other devices, **Delete all my uploads** applies only to files with deletion keys in that browser. Keep the page open until deletion finishes. Files added after confirmation are excluded.

### Recover an interrupted upload

Relay sends 4 MiB chunks and retries transient failures up to eight times per chunk. After a reload or a longer outage, choose the same unchanged file in the same browser profile at the same HTTPS address. Relay checks saved chunk hashes before continuing. Changing the IP address, clearing site data or leaving private browsing can make saved progress and deletion keys unavailable. Unfinished uploads can occupy disk space until cancelled.

### Check Wi-Fi performance

On a second device, expand **Local network speed** and run the test. It downloads and uploads 4 MiB each way and reports Mbps. This short test measures the path to Relay. Large transfers also depend on encryption, disk performance and network congestion.

## Privacy and storage

**Use a trusted private network.** Relay has no user accounts. Anyone who can reach the server can list, upload and download files. Avoid public port forwarding. HTTPS protects traffic and AES-256-GCM protects stored file contents and metadata. The host decrypts downloads, so this is not end-to-end encryption.

| Windows location | Contents |
| --- | --- |
| `%USERPROFILE%\RelayFiles` | Completed encrypted files and partial transfers |
| `%USERPROFILE%\.relay\storage.key` | AES storage key required to recover files |
| `%USERPROFILE%\.relay` | Private keys, TLS keystores and local certificate credentials |

Keep a secure backup of the storage key separately from the encrypted files. Never publish these folders. There is no total storage quota. Monitor free space on the host. Older plaintext Relay uploads are migrated on startup after verification.

## Troubleshooting

- **Another device cannot connect** — Check the current IP, Wi-Fi client isolation and Windows Firewall permissions for Java on your trusted network.
- **Port already in use** — Check whether Relay is already running with `netstat -ano | findstr :8091`.
- **Different adapter name** — Find the host IPv4 address with `ipconfig`. Replace the example address below with that address and run the packaged JAR directly.

```powershell
java -jar target/relay-1.jar --server.address=192.168.1.20 --server.port=8091
```

## Development

The backend uses Java 21, Spring Boot 4.2 and ZXing. The browser interface uses plain HTML, CSS and JavaScript. QR codes are generated locally.

- [Relay.java](src/main/java/share/Relay.java) handles HTTP requests, transfers, permissions, QR codes and speed tests.
- [Vault.java](src/main/java/share/Vault.java) manages TLS certificates, encrypted blocks and storage migration.
- [index.html](src/main/resources/static/index.html) implements the browser interface and upload recovery.
- [application.properties](src/main/resources/application.properties) sets the default loopback address and port. The launcher overrides the address for Wi-Fi access.

After pulling updates or editing the source, stop the server and run `.\mvnw.cmd package` in the project folder to rebuild. To check a change, upload a file larger than 4 MiB, interrupt and resume it, then compare the original and downloaded files with PowerShell's `Get-FileHash`.
