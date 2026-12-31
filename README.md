# pqc

Encrypt any file with post-quantum hybrid encryption.
Built by Tushar Malik.

> Experimental and not independently audited. Do not use it as the
> only protection for important data. Keep a backup of your files.

![pqc window](docs/screenshot.png)

## Download for Windows
Download `pqc.exe` from the
[latest release](https://github.com/Tushar-sketch-bit/PostQ_tool/releases/latest),
then double-click it. The file is not code-signed, so Windows can show
a warning.

## How to use
1. **Generate keys:** select a folder, a name and a password.
2. **Encrypt:** select your file and the recipient's `.pub` file.
3. **Decrypt:** select the `.pqenc` file and your `.key` file, then
   enter your password.

**Keep your `.key` file and password safe.** If you lose one, you
cannot recover your files. Share only the `.pub` file, and compare its
fingerprint with the sender by phone or in person.

## Command line
Run these in the folder that contains `pqc.exe`:

```powershell
.\pqc.exe keygen --out mykey
.\pqc.exe encrypt photo.jpg --to mykey.pub
.\pqc.exe decrypt photo.jpg.pqenc --key mykey.key --out photo-copy.jpg
```

## More
- [All commands](docs/COMMANDS.md)
- [How it works and security limits](docs/SECURITY.md)
- [Build from source](docs/BUILD.md)

License: [Apache-2.0](LICENSE)
