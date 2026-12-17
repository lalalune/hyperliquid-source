# RE-002 · JSON collections and IndexMap hash

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild seven [whole FDEs](windows.json) from the
[locked serde_json probe](../RE-002-node115-json-randomstate-drop-link/probe/Cargo.toml).
The probe uses serde_json 1.0.154 and IndexMap 2.5.0. The
[compiler bytes](source-code.bin) agree at 1,564 of 1,686 positions.
The [linked bytes](linked-code.bin) agree in all 1,686 positions
with zero masks. Six previously uncovered drop methods account
for 1,296 bytes. The 390-byte IndexMap method retains its Wave 3 ID
and original source hash. Its eight remaining differences resolve.

| Entry | Role | Before | After |
| --- | --- | ---: | ---: |
| 0x5c4f7e0 | Vec of IndexMap buckets | 184 | 203 |
| 0x5c534b0 | Vec of IndexMap buckets | 184 | 203 |
| 0x5c537a0 | ErrorCode | 227 | 242 |
| 0x5c56a30 | ErrorCode | 227 | 242 |
| 0x5c590c0 | Vec of IndexMap buckets | 180 | 203 |
| 0x5c59840 | IndexMap hash | 382 | 390 |
| 0x5c5e090 | Vec of IndexMap buckets | 180 | 203 |

## Placement and limits

* Discovery screened FDE extents and compiler shapes. The replay
  excludes all seven bodies from placement. The separate Option drop
  at 0x5c55530 has two unique matching compiler intervals together,
  [0,157) and [272,545). Calls at 130, 284 and 493 locate Value at
  0x5c57750. Offset 445 locates Bucket at 0x5c57900. The gap between
  these intervals remains unresolved.
* The three disjoint Error constructors and cleanup methods at
  0x5c54780, 0x5c54800 and 0x5c548e0 match full compiler sections
  after accounting for their own relocation fields. Together with
  the Option intervals they identify the allocator and panic slots
  and the unwind PLT entry.
* Searching for the relocation-free 471-byte SipHasher write alone
  returned 16 matches. The 286-byte hashbrown guard returned five.
  The guard begins immediately after the aligned end of the registered
  390-byte hash. Only one write lies between the Option and that guard.
  The 366-byte intervening FDE and 16-byte alignment agree. Both
  measured hash calls use that same local compiler definition.
* No trial binding contributes to these results. The [report](linked-comparison.json)
  retains all disjoint intervals, candidate sets, three interchangeable
  Vec sections and two interchangeable ErrorCode sections, and 160
  bytes of LSDA. Every alias used for a measured body has the same
  bytes and the same relocation symbols. Original compilation-unit
  identity, exact crate graph, remaining methods and whole-ELF
  equivalence remain open. No witness receives credit.

## Offline replay

```sh
p=research/work-items/RE-002-node115-json-collection-drops-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/json-collection-drops
python3 -B "$p/rebuild.py" --objects work/json-collection-drops/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both independent Rust 1.95.0 offline builds produced the same hashes.
Replay applies 24 GOTPCREL and 16 PLT32 relocations. Shifting one
binding by eight bytes failed for all 40 fields, with 42 combined
differences. All 166 substitutions using other bindings failed, with
428 combined differences. All seven one-byte address shifts failed.
Separate checks rejected 1,686 individual one-byte source mutations
and registry conflicts in ID, start and digest. No captured executable
was run.
