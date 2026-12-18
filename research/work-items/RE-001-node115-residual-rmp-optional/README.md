# RE-001 #3929 · MessagePack optional integer fields

Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two empty-attribution S3 residuals map to one compiled rmp-serde 1.3.0
`Compound::serialize_field` specialization. Register in
`dep-vendored-crates-05.json` under foundation / vendored-crates.

## Observation

| FDE half-open | Caller FDE start | M and m call sites | M and m key VAs | Raw equal | Outside RELA |
|---|---|---|---|---:|---:|
| 0x2ceaaa0–0x2ceabdb | 0x2bbdba0 | 0x2bbddcc, 0x2bbddf5 | 0x60c484, 0x60c47e | 299/315 | 299/299 |
| 0x37bc2a0–0x37bc3db | 0x369e6a0 | 0x369e8cc, 0x369e8f5 | 0x79c6e0, 0x79c6e1 | 303/315 | 299/299 |

Both callers test RCX and skip each call on zero. The callee tests the
named flag at offset 11, optionally writes a single-byte key, then writes an
unsigned integer or a nil marker (0xc0). The nil path checks capacity, can
return an allocation error, and does not arise at these four guarded sites.
The FDEs have matching compiler CFI after excluding the record prefix. Neither
has an LSDA. The two placements share the same 315 bytes in `bodies.bin`.
The disjoint target intervals count once each. No raw-equal body is claimed.

| PLT32 offset | Compiler symbol fragment | First target | Second target | Helper source / target lengths |
|---:|---|---|---|---|
| 51 | write_str | 0x25e8750 | 0x41c6110 | 1117 / 1184, 1270 |
| 76 | write_uint | 0x25e9c70 | 0x3d517e0 | 405 / 658, 626 |
| 217 | finish_grow | 0x231dc90 | 0x43bd550 | 382 / 233, 233 |
| 302 | do_reserve_and_handle | 0x231e050 | 0x43bd910 | 142 / 142, 142 |

The only code masks cover the four 4-byte compiler PLT32 operands (addend −4).
Each decoded E8 destination is checked separately. Swapping the two destination
sets, shifting a start by one, truncating a byte or flipping the low bit of
any target byte must fail. The 142-byte reserve helpers qualify as controls
only. The other helpers differ in length in this build. No helper is registered
here. `comparison.json` holds caller samples, compiler symbols, hashes, FDE
records, raw difference offsets and the stock adapter relocations. Replaying
in another directory changes Rust symbol hash suffixes, LLVM numeric suffixes
and the object FDE backward CIE pointer. The replay comparison disregards
these metadata fields only. The stored record retains their original values.
The binary and all eight target call displacements remain fully checked.

## Attribution and limits

Two derived records exercise `rmp_serde::to_vec` and its fallible Vec writer.
`Option<NonZeroU64>` explains the null niche and unsigned path. The original
type, outer record and market are unknown. The two sides arrays provide
distinct callers and have no identity credit. Three codegen units and
changing only the inline hint on the vendored method in a **temporary copy**
expose the 315-byte serializer symbol. With 16 units the three serializer
symbols are 291, 291 and 314 bytes. A separate build of unmodified dependencies
with an independently authored non-inlined forwarding function emits exactly
the same 315 bytes with the same four relocation roles. A plain borrowed Vec
probe lacked the fallible reserve path. These experiments do not establish the
original compiler options. Deep helper, caller, data and whole-ELF identity
remain open.

## Replay

Use Linux x86-64 with Rust 1.95.0, cached dependencies for the existing
RE-011 EVM block writer Cargo.lock, Python 3, pyelftools and Capstone. Start
with a fresh path directly under work so the copied workspace resolves its relative
vendor patches. The Cargo build provides locked rlibs. No program is run.

```sh
p=research/work-items/RE-001-node115-residual-rmp-optional
d=work/optional-replay
bash "$p/build.sh" "$d"
python3 "$p/check.py" "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For registration use `python3 "$p/check.py" "$d" --register` followed by
`make catalogue`. Verify with `make verify catalogue-check`.
