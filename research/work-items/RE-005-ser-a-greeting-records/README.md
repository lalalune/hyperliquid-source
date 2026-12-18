# RE-005 greeting record writer at `0x2a01300`

Serialization, issue #3907, Linux x86-64 node #115. The only capture
used is `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `dbfcededc7`. All addresses are ELF VAs. The comparison uses
static analysis and Rust compilation. No probe or captured executable runs.

## Evidence

The [earlier greeting analysis](../RE-017-node115-greeting-encoder-source/)
identified the three fixed records. The 1,305-byte parent at `0x2cd6de0`
loads the boxed payload at +32 and calls this function at `0x2cd7176`.
The [fork encoder](../../../src/bincode-fork/src/abci.rs) now writes the
two scalar fields and the fixed block explicitly for each of the three
records. The selector belongs to the caller. There is no count prefix.

The [probe](harness/probe.rs) models each 2,064-byte record with the
2,048-byte array at +0 and two x86-64 words at +2048 and +2056.
The wire order puts the two integers first. The fork uses u64 fields,
equivalent on this target for the selected standard configuration.
Two other typed slice extensions keep the generic allocator arguments
live. The probe reuses the ordered varint structure from the
[deque packet](../RE-005-ser-a-deque-size/) with a growing vector.
The error declaration models result layout. The successful result tag
is 8. The original source spelling, crate partition and field names
remain unknown.

[Records](records.json), [unmodified object sections](bodies.bin) and
[offline output](offline.log) use rustc 1.95.0, edition 2021, ThinLTO,
16 codegen units, opt-level 3, checked overflow and tikv-jemallocator
0.6.0. All three complete FDEs have matching header entries, CIEs,
CFA programs and no LSDA. All relocation fields remain zero.

| Function | Size | Equal raw | Equal outside object relocations |
| --- | ---: | ---: | ---: |
| `0x2a01300..0x2a01555` fixed triple | 597 | 549 | 549/549 |
| `0x2935e30` varint | 680 | 652 | 652/652 |
| `0x231e050` reserve | 142 | 130 | 130/130 |

Only the triple is newly registered. It is an application record codec
under serialization because it fixes the field offsets, order and number
of records for this specific greeting. The generic helpers retain their
prior owners. This window adds no raw identity or gate credit.

## Call and data bindings

* All six scalar calls reach `0x2935e30`. Both its seven growth edges
  and the triple's three growth edges reach the five-argument reserve
  at `0x231e050`.
* All three copies use GOT `0x64df508`. The two independent ELF import
  tables identify `memcpy@GLIBC_2.14` with zero addend.
* Reserve calls `0x231dc90` directly and reaches `0x141e264` twice
  through `0x64df498`. The verifier follows the corresponding calls in the
  linked probe, comparing both helper bodies up to their six separately
  bound GOT operands. The four allocation destinations and two error
  destinations are listed in records.json. These are comparison boundaries.
  No allocator implementation, runtime libc resolution or panic behavior
  is claimed. There are no additional literals or vtables in the triple.

The loop control produces 581 bytes. It is rejected by extent. Tests
also reject substituted call symbols, changed slots, a shifted relocation,
an incorrect FDE and modified CIE data. The [crate test](../../../src/bincode-fork/tests/greeting_records.rs)
checks each partial write against an explicit sequence of varint markers,
payloads and full fixed blocks. The writer failure checks describe the
safe local API. The target comparison covers the dedicated Rust probe.

## Lower census

This callee lies outside the [frozen mapped inventory](../RE-005-node115-serialization-mapped-inventory/).
Its union with the 83 lower mapped serialization FDEs has 84 members
and 36,337 bytes. At registration 82 have exact-extent windows totaling
32,445 bytes, including 81 in the mapped subset. This bounded count omits
unowned callers. The global denominator is still open. The parent writer,
the greeting hash decoder and the three-byte TCP greeting are uncredited
here. Issue #3907 was reopened during this work. Identity remains false.

## Reproduce offline

Use the locked Cargo cache, a C toolchain and GNU readelf.

```sh
p=research/work-items/RE-005-ser-a-greeting-records
python3 -B "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_a_greeting_records_115
cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
python3 tools/byte_window_overlaps.py
```
