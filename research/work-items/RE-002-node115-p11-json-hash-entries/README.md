RE-002 · serde_json map entries for primitive-types hashes (`Option<H256>` pretty, `Vec<H160>` compact)
========================================================================================================

- Component: dependency `vendored-crates` (serde 1.0.229, serde_json 1.0.154, primitive-types 0.12.2, impl-serde 0.4.0), registered under `foundation`; no first-party credit. owners.tsv.gz names all five extents `crate:serde_json` (rule library-location).
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary was only read.
- Work list: vendored-crates part p11, issue #11389. Shape `5a764d4715` (3 FDEs of 285 bytes: 0x259ecf0, 0x4650340, 0x5086fa0). The same build also matches two 710-byte FDEs on the p14 / lead lists (0x2eba9e0, 0x506ee10).
- Claim: the 5 complete `.text` FDEs equal two compiled bodies outside relocation fields (observation, `offline.log`). Registry: 5 new windows, 2,275 bytes, shard `research/byte-windows/dep-vendored-crates-p11.json`. None was registered before.

Question
--------

The 285-byte FDEs call the registered key writer, write `: `, test a byte tag at offset 0 of the value and write `null` when it is zero. Otherwise they zero a 0x42-byte stack buffer and call the registered impl-serde `serialize_raw` (0x2630fd0) with `(buffer, 0x42, value + 1, 0x20, serializer)`: a 32-byte hash written as 0x plus 64 hex digits. Which source and build produce them?

Answer
------

- 285 bytes: `<Compound<&mut Vec<u8>, PrettyFormatter> as SerializeMap>::serialize_entry::<str, Option<primitive_types::H256>>`. `Option<H256>` has no niche, so the tag is byte 0 and the hash starts at byte 1. `H256::serialize` (impl-serde `impl_fixed_hash_serde!`: a `[0u8; 2 + 2 * 32]` buffer passed to `serialize_raw`) is inlined, and `serialize_raw` stays out of line.
- 710 bytes: `<Compound<&mut Vec<u8>, CompactFormatter> as SerializeMap>::serialize_entry::<str, Vec<primitive_types::H160>>` (one inlined `H160::serialize` per element, buffer 0x2a).

The hash types are the published primitive-types 0.12.2 types (vendored in `src/node115-risk-outcome-rmp/vendor`), pinned as in that crate. The node may name them through an alias; a type with the same impl-serde serializer and layout compiles to the same bytes, so the owning struct and field are not identified here.

The rest of the harness (the `Hx` `collect_str` user, the `Vec` growth users and the `opt2` module) is copied unchanged from [RE-002-node115-p11-json-option-entries](../RE-002-node115-p11-json-option-entries/) and [RE-002-node115-p11-json-vec-strides](../RE-002-node115-p11-json-vec-strides/), so that the key writer stays out of line as in #115. `rebuild.py` builds through `/tmp/node115-p11-json-hash-entries` (Cargo hashes the absolute path into crate names, as in RE-010).

Near miss (negative result, not registered)
-------------------------------------------

Shape `cebc27c01e` (0x25a9f50, 0x465f170, 315 bytes) tests a byte tag and writes either a `u64` with itoa (0x26d4420) or a 16-byte hash through `serialize_raw` with a 0x22-byte buffer. Harness `oc::E0` (`#[serde(untagged)] enum { Oid(u64), Cloid(H128) }`) compiles to 315 bytes with the same instructions, but the target computes the hash pointer (`inc r14`) before zeroing the buffer and swaps r14/r15 in the itoa arm. A manual `Serialize` impl, a `serialize_u64` arm and a transparent newtype around `H128` gave the same 315-byte body; a derived newtype `Cloid(H128)` gave 283 bytes. The `oc` module stays in the harness so the near miss can be rebuilt.

Method
------

As in RE-002-node115-p11-json-vec-strides. `rebuild.py --build DIR` compiles `harness/` with rustc 1.95.0 (offline, locked, release, `lto = "thin"`, overflow checks, `-C save-temps -C symbol-mangling-version=v0`), keeps the two `serialize_entry` functions named in `SELECT` and compares each with every complete #115 FDE of the same length that no other packet registers. A window is accepted when every byte outside the relocation fields is equal, the literal operand (`internal error: entered unreachable code`) reads the same bytes and every direct call to a function of the same build lands on a complete FDE start. `PROBE_ALL=1` prints every match of every compiled function instead (used only while probing).

Results
-------

See `offline.log` (two clean builds and the replay) and `comparison.json`.

Replay
------

`python3 research/work-items/RE-002-node115-p11-json-hash-entries/rebuild.py` replays `bodies.bin` and `comparison.json` against the target (no build); `tests/test_p11_json_hash_entries_115.py` runs it.
