# Module: Firmware, Boot Images & Device Containers

- `analyze <image>` detects and unpacks U-Boot legacy uImage (`27 05 19 56`: header CRC, load/entry addresses, OS/arch/compression, payload), CPIO newc (`070701`, initramfs), Intel HEX (`:` records), and Motorola S-record (`S0`–`S3`) in pure Rust.
- SquashFS, JFFS2, UBIFS, FIT/uImage FDT, TRX, Broadcom, DFU, ESP32 images, Android boot/payload.bin, UEFI capsules: `signatures.toml` identifies them; `unpack --tool 7z|binwalk|unblob` (see `registry.toml`) handles extraction, then re-run `index <ws>`.
- After extraction, re-run `analyze` on extracted ELF/PE/MIPS/ARM executables for architecture-aware `decompile`, `funcs`, `autopilot`, and `portcheck`.
- For drivers: PE `.sys` / ELF `.ko` / Mach-O kexts are native targets — inspect imports (`IoGetDeviceObjectPointer`, `probe`/`init_module`, IOKit), strings, and `decompile`.
