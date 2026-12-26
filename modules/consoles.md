# Module: Desktop Native & Game Consoles

`triage`/`probe` returns `arch` (`cpu`, `bits`, `endian`, `rizin`, `ghidra`) and `header` (entry point, load address, sections, game ID/title). `decompile` automatically passes the detected architecture to Ghidra/rizin.

## CPU targets
- PlayStation: `mips32` LE (`PS-X EXE`, `SYSTEM.CNF` gives boot executable; overlays are headerless MIPS images).
- PS2: `mips64_r5900` (ELF32 MIPS with `e_flags & 0x00ff0000 == 0x00920000`; `BOOT2` in `SYSTEM.CNF`; IOP modules are `IRX`).
- PSP: `mips32_allegrex` (`EBOOT.PBP` header holds 8 member offsets; `DATA.PSP` is a plain ELF or `~PSP` signed PRX).
- PS3/Vita: `ppc64` / `arm32` (`SCE SELF`, `PARAM.SFO`, `PS3 PKG`); `spu` ELFs use the SPU language.
- GameCube/Wii: `ppc32` BE (`DOL` 0x100-byte header, `GCM` disc magic `0x5D1C9EA3` @0x18 for Wii / `0xC2339F3D` @0x1C for GC; `WAD` title packages; `REL` modules).
- Wii U: `ppc32` BE (`RPX`/`RPL` ELF32).
- Xbox: `x86_32` (`XBEH`, XOR-encoded entry point); Xbox 360: `ppc64` (`XEX2` big-endian optional headers).
- Switch: `arm64` (`NCA`, `PFS0`/`NSP`, `XCI`, `ExeFS`, `RomFS`); use `hactool`.
- 3DS/DS/GBA: `arm32` (`3DSX`, `CIA`, `NCCH`/`CXI`, `NDS`, `GBA` ROM); `NTR`/`ARM9` payloads often load at fixed addresses.
- N64: `mips64` BE (`.z64` native, `.v64` 16-bit swapped, `.n64` 32-bit swapped; convert to `.z64` before hashing).
- NES: `6502`, SNES: `65816`, GB/GG/SMS/Z80: `z80`, MD/32X/Neo Geo/Amiga/Atari ST: `m68k`, Dreamcast: `sh4`, Saturn: `sh2`.
- PC Engine: `hu6280`, virtual boy: `v810`, WonderSwan: `v30mz`.

## Recommended specialist tools (via registry.toml)
Wii/GC: `WiiPy`, `wit`, Dolphin's `discKey`; Switch: `hactool`, `nx-hac-toolkit`; PS3/PSP: `psptool`, `scetool`; 3DS: `ninja-files`, `ctrtool`; Unity IL2CPP: `Il2CppDumper`, `Cpp2IL`; Unreal: `FModel`, `UE4SS`; retro: `splat`, `spimdisasm`, `ghidra` CPU modules, `rizin -a <arch> -b <bits> -e <endian>`.

Always check `siblings` on symbols before declaring a symbol unique; console SDKs commonly ship `-v2`/`_v3` variants.
