RE-002 · serde_json pretty map entries for an optional u64 newtype and for Vec<i64>
===================================================================================

- Component: dependency `vendored-crates` (serde 1.0.229, serde_json 1.0.154), registered under `foundation`; no first-party credit.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary was only read.
- Work list: vendored-crates part p11, issue #3929. Shapes `612a9b2ec3` (7 FDEs of 348 bytes) and `8b77fe4dd9` (1 FDE of 1002 bytes).
- Claim: 8 complete `.text` FDEs equal two compiled bodies outside relocation fields (observation). Registry: 8 new windows, 3,438 bytes, 3,140 raw-equal, shard `research/byte-windows/dep-vendored-crates-p11.json`. None was registered before.

Question
--------

Seven uncompared 348-byte FDEs call the registered serde_json key writer 0x26077c0, write `: `, then test a tag byte and write either an itoa u64 or `null`. One 1002-byte FDE calls the same key writer and writes a JSON array of signed integers. Which source and build produce this code?

Answer
------

| Shape | Windows | Bytes each | Harness function |
| --- | ---: | ---: | --- |
| `612a9b2ec3` | 7 (0x25a1400, 0x25a1ec0, 0x4641c20, 0x464f2e0, 0x506bb20, 0x506fc40, 0x50813d0) | 348 | `serialize_entry::<str, Option<U>>`, where `struct U(u64)` has a hand-written `Serialize` calling `serialize_u64` |
| `8b77fe4dd9` | 1 (0x259de10) | 1002 | `serialize_entry::<str, Vec<i64>>` |

Both are `<Compound<&mut Vec<u8>, PrettyFormatter> as SerializeMap>::serialize_entry`. The value types are layout stand-ins: the original field types are not known, only that their code is the same.

Negative results from the same probe build (`harness/a/src/lib.rs`, 68 value types):

- `Option<u64>` gives a 354-byte body that loads the tag as a quadword (`cmp r14, 1`); the target tests a byte (`cmp byte ptr [rbx], 0`). It does not match.
- `Option<UA>`, where `UA(u64)` derives `Serialize`, gives a body that differs from the target after register allocation (44 differing lines in the normalized diff). It does not match. The first packet build selected `Option<UA>` by mistake and matched only the `Vec<i64>` window; the selection was corrected to `Option<U>`.

As in the earlier p11 packets, the crate has a `collect_str` user (`Hx`) and varied `Vec` growth (`grow`) so that the key writer stays out of line with unfolded reserve arguments. Codegen units are left at the default. `rebuild.py` builds through `/tmp/node115-p11-json-option-i64` because Cargo hashes the absolute path into crate names, as in RE-010.

Method
------

As in [RE-002-node115-p11-json-newtype-sets](../RE-002-node115-p11-json-newtype-sets/). `rebuild.py --build DIR` compiles `harness/` with rustc 1.95.0 (offline, locked, release, `lto = "thin"`, overflow checks, `-C save-temps -C symbol-mangling-version=v0`). It keeps the two selected functions and compares each with every complete #115 FDE of the same length that no other packet registers. A window is accepted when every byte outside the relocation fields is equal, the literal operand reads the same bytes and every direct call to a function of the same build lands on a complete FDE start.

Results
-------

| Metric | Value |
| --- | ---: |
| Windows (complete FDEs) | 8 |
| Bytes compared | 3,438 |
| Raw-equal bytes | 3,140 |
| Distinct compiled bodies | 2 (6 windows reuse the `Option<U>` body for other target copies) |
| Literal operands checked | 8 |
| Direct calls whose callee FDE has the length of the compiled callee | 45 |
| Direct calls whose callee FDE length differs | 1 (`RawVecInner::reserve::do_reserve_and_handle` in the `Vec<i64>` window: 127 bytes compiled, 142 at 0x231e050, as in the earlier p11 packets) |
| Negative controls failing as expected | 16 (one flipped byte outside relocations; target start shifted by one) |

Two clean builds give the same record (`offline.log`).

Unknowns and limitations
------------------------

- The owning structs and field names are not traced. The windows carry the `vendored-crates` dependency tag.
- The original newtype behind `Option<U>` is not identified; any `u64` newtype whose `Serialize` calls `serialize_u64` directly gives this code in the harness.
- No gate changes.

Reproduce
---------

```sh
python3 research/work-items/RE-002-node115-p11-json-option-i64/rebuild.py            # replay committed bodies
python3 research/work-items/RE-002-node115-p11-json-option-i64/rebuild.py --build DIR # needs rustc 1.95.0 on x86_64 Linux
python3 tools/run_tests.py --only tests/test_p11_json_option_i64_115.py
```
