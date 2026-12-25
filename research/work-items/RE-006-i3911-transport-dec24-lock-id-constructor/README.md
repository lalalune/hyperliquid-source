# RE-006 #3911 · Named lock id constructor, 0x154c700 (1,547 B)

Owner: `foundation` (#3906), not transport. `0x5649680` reaches it through GOT slot `0x64e1078`, so it is compiled outside `net_utils`; its teardown `0x15516f0` and the name reader `0x1551df0` are foundation windows ([RE-001-node115-lock-registry](../RE-001-node115-lock-registry/README.md)). Reassigned by the transport lead on 2026-12-24.

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

This closes the constructor left open by [RE-001-node115-lock-registry](../RE-001-node115-lock-registry/README.md), which
kept a 1,518-byte body as a negative result. The key, its teardown and the global tables are described there.

## Result

| FDE | Bytes | Raw equal | Bound relocations | Other differences |
|---|---:|---:|---:|---:|
| 0x154c700..0x154cd0b | 1547/1547 | 1411 | 34 | 0 |

Filling each compiler relocation with its #115 destination reproduces the #115 bytes exactly. The 18 references to the
name table all resolve to one object at 0x64f0130 with the field offsets of
`LazyLock<parking_lot::RwLock<HashMap<_, String>>>`. The FDE instructions and exception table agree (`check_unwind` on
`--rebuild`). Path length, line and column of the lazy-lock location, and size and alignment of the Once callback, are
compared by value.

## Source shape

[lib.rs](source/registry/lib.rs): take the next token, copy file and line from the caller location, build the id with
detection off, then `NAMES.write().insert(id.key, name)`. Rejected alternatives are in [records.json](records.json): a named
write guard gives 1,568 bytes, and copying the key to a local first gives 1,466.

The hash rotation by 20 is that of `rustc-hash` 2.1.0. Version 2.1.1 rotates by 26.

## Codegen units matter here

The bytes need the constructor and `HashMap::insert` in one codegen unit, and the drop of `RawVec<u8>` in another. The
string release is then inlined only at link time, which is why #115 loads the capacity and pointer of the name before the
table grows. With one unit the same source gives 1,533 bytes.

A crate this small does not split that way by itself. [text.rs](source/registry/text.rs) and
[index.rs](source/registry/index.rs) are unrelated filler that produces the split with three units. They stand for other
code of the real crate and are **not** evidence about #115. Several other fillers gave the same body.

## Assumptions and limits

- No callee is credited: table growth 0x1559e80, the slow lock paths and the destructor 0x15516f0 are only bound by address.
- The probe's edge table and destructor exist to keep the types and the unwind edge; their bodies are not compared here.
- `Relaxed` is enough for the observed instruction. The original ordering is unknown.
- `src/node115-base` is unchanged. Its constructor uses std's `RwLock` and has the same behavior.
- Names are descriptive.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-lock-id-constructor/verify.py --self-test --rebuild

The rebuild makes two clean offline builds, each with an empty `CARGO_HOME`, from vendored sources (no registry entries in
`Cargo.lock`), plus the controls. Output: [offline.log](offline.log).
