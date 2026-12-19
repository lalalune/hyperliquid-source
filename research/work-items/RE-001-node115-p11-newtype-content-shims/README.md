RE-001 · derived newtype Deserialize forwarders for Unvalidated and BridgeEpoch
==============================================================================

- Components: `action-wire` (5 forwarders of the `Unvalidated` wrapper) and `bridge` (2 forwarders of `BridgeEpoch`). First-party derived code; the serde reader they call is a separate dependency window.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary was only read.
- Work list: vendored-crates part p11, issue #11389. Shape `9f41599a3b` (17-byte FDEs).
- Claim: 7 complete `.text` FDEs (119 bytes, 63 raw-equal) equal one compiled 17-byte body outside its two relocation fields, and each one's string operand reads the type name of the compiled function it is paired with (observation). Registry: shard `research/byte-windows/fp-p11-newtype-shims.json`.
- Replaces seven automatic copy entries (one `node115-xcopy-`, six `node115-dcopy-`) that pointed at the `Unvalidated` forwarder of RE-001-node115-set-bole-content. Two of them (0x25d5dd0, 0x4469d20) load the string `BridgeEpoch`, not `Unvalidated`, and the function owner table assigns 0x25d5dd0 and 0x4469d20 to `bridge` by their callers. No new extent is credited; the change is source and attribution.

Question
--------

Seven 17-byte FDEs load an 11-byte name, pass length 11 and tail-jump to a registered `ContentDeserializer::deserialize_newtype_struct` reader (0x2127820, 0x211eb00, 0x2122450, 0x3a9c250, 0x3aa6bb0). Which source produces them?

Answer
------

`#[derive(Deserialize)] struct Unvalidated<T>(T)` and `#[derive(Deserialize)] struct BridgeEpoch(u64)`, instantiated as `<T as Deserialize>::deserialize::<serde::__private::de::ContentDeserializer<E>>`. Fields of internally tagged enum variants are read through `ContentDeserializer`, which creates these instances; the harness uses such an enum (`harness/src/main.rs`).

| Window | Name operand | Reader | Component (owner table rule) |
| --- | --- | --- | --- |
| 0x25d50c0 | `Unvalidated` (0x5f174d) | 0x2127820 | action-wire (owner table: unknown; wrapper type as in set-bole) |
| 0x25d53c0 | `Unvalidated` (0x5f174d) | 0x211eb00 | action-wire (callers-first-party) |
| 0x25d57b0 | `Unvalidated` (0x5f174d) | 0x2122450 | action-wire (owner table: unknown) |
| 0x25d5dd0 | `BridgeEpoch` (0x5f1758) | 0x2122450 | bridge (callers-first-party) |
| 0x4469d20 | `BridgeEpoch` (0x7d22a9) | 0x3a9c250 | bridge (callers-first-party) |
| 0x469a930 | `Unvalidated` (0x7db279) | 0x3a9c250 | action-wire (owner table: unknown) |
| 0x469ad00 | `Unvalidated` (0x7db279) | 0x3aa6bb0 | action-wire (owner table: unknown) |

The inner type of each `Unvalidated<T>` and the error type `E` are not identified; the forwarder bytes do not depend on them (the harness uses `u64` and `serde_json::Error`). The reader is compiled at 107 bytes here; #115 has 117- and 121-byte readers, so every tail call is counted as `callee_extent_differs`. The readers are not claimed by this packet.

Method
------

`rebuild.py --build DIR` compiles `harness/` with rustc 1.95.0 (offline, locked, release, `lto = "thin"`, overflow checks, `-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=38`) through the fixed path `/tmp/node115-p11-newtype-content-shims`. The import limit is the one used by RE-001-node115-set-bole-content; without it the forwarders are not 17-byte functions (`offline.log`). It keeps the two selected forwarders and compares each with every complete #115 FDE of the same length that no other packet registers, ignoring automatic copy entries. A window is accepted when every byte outside the relocation fields is equal, the string operand reads the same 11 bytes as the compiled function's string, and the tail call lands on a complete FDE start. With `--write` it registers the windows and removes copy entries with the same extents from `research/byte-windows/exact-copies.json` and `research/byte-windows/exact-copies-differing-callees.json`.

Results
-------

| Metric | Value |
| --- | ---: |
| Windows (complete FDEs) | 7 |
| Bytes compared | 119 |
| Raw-equal bytes | 63 |
| Distinct compiled bodies | 1 (both forwarders compile to the same bytes; they differ only in the string relocation) |
| String operands checked | 7 |
| Tail calls landing on a complete FDE start (reader length differs) | 7 |
| Negative controls failing as expected | 14 (one flipped byte outside relocations; target start shifted by one) |

Two clean builds give the same record (`offline.log`).

Unknowns and limitations
------------------------

- Inner types of `Unvalidated<T>` and the error type are not identified. The readers (117 and 121 bytes in #115) are not reproduced here.
- Relocation fields are compared as fields, not resolved through a link.
- No gate changes.

Reproduce
---------

```sh
python3 research/work-items/RE-001-node115-p11-newtype-content-shims/rebuild.py            # replay committed bodies
python3 research/work-items/RE-001-node115-p11-newtype-content-shims/rebuild.py --build DIR # needs rustc 1.95.0 on x86_64 Linux
python3 tools/run_tests.py --only tests/test_p11_newtype_content_shims_115.py
```
