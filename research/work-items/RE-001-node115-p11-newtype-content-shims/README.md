RE-001 · derived newtype Deserialize forwarders over ContentDeserializer (Unvalidated, BridgeEpoch, Nonce, UnvalidatedKeywordTo*)
================================================================================================================================

- Components: `action-wire` (5 forwarders of the `Unvalidated` wrapper, 2 of `Nonce`, 5 of `UnvalidatedKeywordToHint`, 3 of `UnvalidatedKeywordToValue`) and `bridge` (2 forwarders of `BridgeEpoch`). First-party derived code; the serde reader they call is a separate dependency window.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary was only read.
- Work list: vendored-crates part p11, issue #11389. Shape `9f41599a3b` (17-byte FDEs).
- Claim: 17 complete `.text` FDEs (289 bytes, 155 raw-equal) equal one of four compiled 17-byte bodies outside its two relocation fields, and each one's string operand reads the type name of the compiled function it is paired with (observation). Registry: shard `research/byte-windows/fp-p11-newtype-shims.json`.
- Replaces seven automatic copy entries (one `node115-xcopy-`, six `node115-dcopy-`) that pointed at the `Unvalidated` forwarder of RE-001-node115-set-bole-content. Two of them (0x25d5dd0, 0x4469d20) load the string `BridgeEpoch`, not `Unvalidated`, and the function owner table assigns 0x25d5dd0 and 0x4469d20 to `bridge` by their callers. No new extent is credited for those seven; the change is source and attribution. The two `Nonce` forwarders (0x2bad540, 0x4469c00, on the foundation part lists) were not registered before and are new windows (34 bytes). The ten `UnvalidatedKeywordTo*` forwarders (action-wire part lists) were not registered before and are new windows (170 bytes).

Question
--------

Nineteen 17-byte FDEs load a name, pass its length and tail-jump to a registered `ContentDeserializer::deserialize_newtype_struct` reader (0x2127820, 0x211eb00, 0x2122450, 0x3a9c250, 0x3aa6bb0). Which source produces them?

Answer
------

`#[derive(Deserialize)] struct Unvalidated<T>(T)`, `#[derive(Deserialize)] struct BridgeEpoch(u64)` `#[derive(Deserialize)] struct Nonce(u64)`, and `UnvalidatedKeywordToHint` / `UnvalidatedKeywordToValue` newtypes, instantiated as `<T as Deserialize>::deserialize::<serde::__private::de::ContentDeserializer<E>>`. Fields of internally tagged enum variants are read through `ContentDeserializer`, which creates these instances; the harness uses such an enum (`harness/src/main.rs`).

| Window | Name operand | Reader | Component (owner table rule) |
| --- | --- | --- | --- |
| 0x25d50c0 | `Unvalidated` (0x5f174d) | 0x2127820 | action-wire (owner table: unknown; wrapper type as in set-bole) |
| 0x25d53c0 | `Unvalidated` (0x5f174d) | 0x211eb00 | action-wire (callers-first-party) |
| 0x25d57b0 | `Unvalidated` (0x5f174d) | 0x2122450 | action-wire (owner table: unknown) |
| 0x25d5dd0 | `BridgeEpoch` (0x5f1758) | 0x2122450 | bridge (callers-first-party) |
| 0x4469d20 | `BridgeEpoch` (0x7d22a9) | 0x3a9c250 | bridge (callers-first-party) |
| 0x469a930 | `Unvalidated` (0x7db279) | 0x3a9c250 | action-wire (owner table: unknown) |
| 0x469ad00 | `Unvalidated` (0x7db279) | 0x3aa6bb0 | action-wire (owner table: unknown) |
| 0x2bad540 | `Nonce` | 0x2122450 | action-wire (callers-first-party, 23 callers) |
| 0x4469c00 | `Nonce` | 0x3a9c250 | action-wire (callers-first-party, 23 callers) |
| 0x2907a40, 0x2907a60, 0x44be650, 0x44be670, 0x50c8fa0 | `UnvalidatedKeywordToHint` | 0x2121d70, 0x21269c0, 0x3aa7bd0, 0x3aa79d0, 0x573f4b0 (112 each) | action-wire (owner table: inventory or callers-first-party) |
| 0x2907e40, 0x2907e60, 0x50c9390 | `UnvalidatedKeywordToValue` | 0x2123860, 0x2120ff0, 0x5741810 (112 each) | action-wire (owner table: unknown; by type) |

The `UnvalidatedKeywordTo*` forwarders use the other register form (`lea rdx`, `mov ecx`). In the harness, a newtype over `String` produces this form and a newtype over `u64` the `lea rsi` / `mov edx` form; the harness uses `String` as the inner type of both, which is a stand-in.

The inner type of each `Unvalidated<T>` and the error type `E` are not identified; the forwarder bytes do not depend on them (the harness uses `u64` and `serde_json::Error`). The `u64` reader is compiled at 107 bytes here; #115 has 112-, 117- and 121-byte readers, and no compiled reader has the target length, so every tail call is counted as `callee_extent_differs`. The readers are not claimed by this packet.

Method
------

`rebuild.py --build DIR` compiles `harness/` with rustc 1.95.0 (offline, locked, release, `lto = "thin"`, overflow checks, `-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=38`) through the fixed path `/tmp/node115-p11-newtype-content-shims`. The import limit is the one used by RE-001-node115-set-bole-content; without it the forwarders are not 17-byte functions (`offline.log`). It keeps the five selected forwarders and compares each with every complete #115 FDE of the same length that no other packet registers, ignoring automatic copy entries. A window is accepted when every byte outside the relocation fields is equal, the string operand reads the same bytes as the compiled function's string, and the tail call lands on a complete FDE start. With `--write` it registers the windows and removes copy entries with the same extents from `research/byte-windows/exact-copies.json` and `research/byte-windows/exact-copies-differing-callees.json`.

Results
-------

| Metric | Value |
| --- | ---: |
| Windows (complete FDEs) | 17 (10 replace copy entries, 7 new) |
| Bytes compared | 289 |
| Raw-equal bytes | 155 |
| Distinct compiled bodies | 4 (two register forms; within a form, bodies differ only in the length immediate) |
| String operands checked | 17 |
| Tail calls landing on a complete FDE start (reader length differs) | 17 |
| Negative controls failing as expected | 38 (one flipped byte outside relocations; target start shifted by one) |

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

0x44bead0 and 0x44beaf0 (`UnvalidatedKeywordToValue`) are not registered here: RE-001-node115-outcome-keyword-entry registered compiled windows for them first; this build still equals them.
