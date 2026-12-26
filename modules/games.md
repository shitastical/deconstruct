# Module: Game Engines & Asset Containers

- Unity: `global-metadata.dat` + `libil2cpp.so` -> `Il2CppDumper` or `Cpp2IL`; `UnityFS` asset bundles -> `AssetStudio` (maintained forks) / `unpack`.
- Unreal: `.pak`/`.utoc`/`.ucas`/`.uasset` -> `FModel`, `UE4SS` for live SDK/property inspection; `unpack --tool 7z` for some pak variants.
- Godot: `GDPC` `.pck` -> unpacked natively by `deconstruct unpack`; `.gds` tokens and `.scn`/`.tres` resources are indexed as text.
- Nintendo archives: `SARC`, `U8`, `Yaz0` (Wii/GC/N64), `NARC`, `RARC` -> native unpack/decompress where supported; otherwise `WiiPy`, `wit`.
- Quake/Doom/Valve/Idtech: `PACK`, `WAD`/`WAD2`/`WAD3`, `VPK`, `PAK`, `BSP`, `MDL` -> native WAD/PAK/VPK unpack or `7z`; `bsp` tools for maps.
- Race the fastest path: `analyze <target>` gives header, CPU, asset inventory, endpoints, and config keys in one call; then `plan <ws>` for an ordered reimplementation worklist.
