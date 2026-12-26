# Module: Network Traces & Wire Protocols

- PCAP/PCAPNG: `unpack --tool tshark` emits requested fields (HTTP URIs, DNS names, TLS SNI) into stdout; `index` also extracts ASCII strings directly from captures.
- HAR: `index <ws>` treats `.har` as JSON text; `contract <ws>` lists every URL/endpoint with evidence.
- For live traffic: `hook <ws> --trace <symbol>` with Frida intercepts IPC or wire functions; `frida` scripts can be written to `<ws>/hooks/hook.js` and reused.
- Use `baseline`/`check` to capture and verify exact wire output of a reimplementation against the original.
