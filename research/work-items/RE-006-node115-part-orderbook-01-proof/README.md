# RE-006 #3915 — Optional tif in the lower #115 order writer

Orderbook, Linux x86-64, base 7f21f18d2f99514a8d8d5c84635931ecb883bada.
Static input artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF VAs.

## Finding

RE-012-snapshot-direct-tristate-field-115 left the field type open.
All 13 entries in RE-006-tif-codec-115 already have catalogue rows.
The named t helper at 0x44f83e0 has 248/264 raw bytes equal and the
limit path at 0x520c170 has 996/1037. Neither covers the dynamic key
helper here. The base catalogue has no window over 0x260eef0.

The enclosing FDE at 0x25ddf30 saves RSI in R14 and RDX in R15.
The call at 0x25de2ff passes R14+0xa5, the three bytes tif from
0x5f14a3 and the serializer in R15. It checks the result against
0x8000000000000004. In the callee, byte +0x1b gates key serialization.
A value byte of 5 appends c0, growing when length equals capacity,
then stores the success word. The other edge restores the registers
and jumps to 0x25da5c0. Its five arms are the same serializer tested
by the codec's retained target vectors. This supports Option<Tif> with
5 as None. No claim about invalid Rust discriminants or the original
type name. In particular, named None emits a3 74 69 66 c0.

The new Tif::write_optional_field in src/node115-tif-name-codec/src/lib.rs
models this field only. It reuses write_msgpack and keeps the crate
no_std with alloc and no external dependencies. The caller owns framing.
The name parsers, unknown text ownership and visitor result encodings
are unchanged. tests/adversarial_115.rs adds last-tag versus nil checks
in both modes with a prefix. tests/target_vectors.rs still exercises the
original serializer and visitor vectors.

## Compiler comparison

Candidate for coordinator registration, 0x260eef0..0x260ef7a, one
138-byte FDE, 43 reachable instructions. The object is from probe.rs,
a separate real serde SerializeStruct instantiation, adapted from the
MIT RE-001-i3929-tif-option-field harness. The codec API itself is
compared behaviorally. The probe uses the existing locked
RE-007-i3920-tracker-bool-field manifest, local rmp 0.8.14, rmp-serde
1.3.0, serde 1.0.229 and node115-alt-trading-action-serialize's Tif.
The writer function exposes the leaf by reference. reserve_words keeps
the generic reserve path shared across element sizes. An initial two
CGU build retained a key error path (171 bytes). A single CGU with
the leaf address exposed but without reserve_words gave 127 bytes.

126/138 bytes equal raw. All 12 differences are the three complete
R_X86_64_PLT32 fields with addend -4. No instruction bytes are rewritten.
Each object's relocation symbol selects a peer independently of the
target displacement. The verifier checks that peer's registered raw
identity, full FDE hash and the actual next-IP-relative destination.

| Offset | Peer role | Target VA | Local / target bytes |
|---|---|---|---|
| 0x1e | rmp write_str | 0x25e8bf0 | 643 / 650 |
| 0x62 | Tif serialize | 0x25da5c0 | 110 / 863 |
| 0x7d | reserve | 0x231e050 | 127 / 142 |

The helper sizes preclude claiming this build reproduces the transitive
code. The parent, unwind bytes, data placement, whole ELF and book
transitions remain outside the comparison. No registration or gate edits.

## Offline replay from repository root

Use Linux AMD64 with rustc 1.95.0, Python 3, Capstone 5.0.7 and
pyelftools 0.32. verify.py builds in a fresh directory under work/
with two Cargo jobs, locked offline release ThinLTO, one codegen unit,
opt-level 2, inline threshold 80 and argpromotion. It decodes actual
.eh_frame records and compares the whole helper. offline.log retains
the caller slice, disassembly, input hashes, raw hex, ELF relocations
(symbol hashes omitted), and offsets. The verifier corrupts the tag
immediate and the tail displacement separately after authentication.
Its test build includes an unchanged copy of the assigned lib.rs and
compares 6 values x 2 modes x 3 spare capacities against named serde
and positional record output. Only locally built Rust runs.

```sh
make doctor
make verify
p=research/work-items/RE-006-node115-part-orderbook-01-proof
c=src/node115-tif-name-codec
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" -- --check
cargo +1.95.0 test -j2 --locked --offline --manifest-path "$c/Cargo.toml" >work/ptests 2>&1
grep '^test ' work/ptests | sed 's/; finished in .*//' | diff -u "$p/tests.log" -
python3 "$p/verify.py" >work/pproof
diff -u "$p/offline.log" work/pproof
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Base doctor and verify passed. tests.log keeps the seven passing tests
without elapsed times. Full integration suite and public PR checks stay
with the coordinator.
