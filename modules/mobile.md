# Module: Mobile Packages (APK / IPA / Flutter / Hermes)

- `unpack <ws>` safely extracts ZIP/APK/IPA/AAB/JAR with zip-slip checks. `--tool jadx` decompiles DEX to Java; `--tool apktool` decodes `AndroidManifest.xml` and resources.
- Flutter: `triage` scans `libapp.so` for `f5 f5 dc dc` and records the 32-hex snapshot hash at +20 in `flutter_snapshot_hashes`. Multiple distinct hashes across ABIs = partial coverage; inspect each ABI. Check `assets/flutter_assets/` and `kernel_blob.bin` (debug). Use `blutter` for Dart AOT recovery.
- Hermes / React Native: magic `c6 1f bc 03` (`index.android.bundle`) or `libhermes.so`; use `hermes-dec` / `hbc-decompiler`, not text slices.
- iOS IPA: read `Payload/*.app/Info.plist` via Python `plistlib` (`query <ws> CFBundleIdentifier`, `CFBundleURLTypes`, privacy strings) and triage the main Mach-O separately via `modules/native.md`.
- After unpack, `index <ws>` then query routes, endpoints, and exported components.
