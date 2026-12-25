# RE-007 #3916 | Question insertion and the Outcome reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2c805381113feb492106d1a1f7125d14f4204835, worker part-risk-39.
Candidate for the coordinator is the existing risk row
`node115-risk-question-add-outcome-3c093d0`, [0x3c093d0,0x3c0958e).
The [registered wave](../RE-007-i3916-risk-relocations-wave1/README.md)
places the panic slot only. Its 423/446 becomes 446/446 after seven
additional placements (+23 equal bytes, zero masks). No new extent or gate.

## Observations

The [original crate](../../../src/node115-risk-question-add/src/main.rs)
has one Rust unit. Book uses vendored IndexMap 2.10.0, std BTreeSet
and String, with tikv-jemallocator 0.6.0 global. Its extra entry,
raw lookup and clone roots influence inlining. The release object
contains eight RELA fields and matches 419 bytes before placement.
The verifier checks indexed PC-relative FDE headers against .eh_frame,
decodes the full caller and checks internal jump boundaries. It resolves
symbols before comparing the caller, using S+A-P with A=-4 and the
slot address for GOTPCREL. The log includes the unplaced and placed
hex, actual symbol records, branch instructions and peer calls.

* +0xd9 uses the only complete 244-byte FDE matching the emitted
  get_index_of outside its own RELA fields, 0x3ed2b10.
* +0x17f uses the clone called at 0x3c07c20 by the disjoint
  [application](../RE-010-i3919-exchange-question-apply/README.md).
  Three FDEs fit the local clone outside fields. Only 0x3d37ae0 is
  called there. The application's LEA at 0x3c07d1c selects +0x48.
  Its next two direct calls supply hash 0x47172c0 (+0xc9 and +0x15e)
  and insert_full 0x3ecf4e0 (+0x174). Both application hashes agree.
* +0x141 has eleven compatible VacantEntry bodies. The two
  [set readers](../RE-001-node115-residual-book-set/README.md)
  share 0x392e0b0 with clone cleanup at 0x3d37c9e. Cleanup alone
  cannot choose. The readers' element conversion functions load
  different tables. Following R_X86_64_RELATIVE at table +24 and
  decoding each formatter's RSI and EDX identifies the following pair.

| Reader | Conversion | Table | Formatter | String | Insert |
|---|---|---|---|---|---|
| 0x2fce8f0 | 0x3c04a20 | 0x64756f8 | 0x3c4d3b0 | 0x7ba859 tuple struct Outcome | 0x370ec10 |
| 0x2fced70 | 0x38d28a0 | 0x646d7b0 | 0x38db940 | 0x7a02c8 tuple struct Perp | 0x3709480 |

* +0x1ab and +0x1ba use a separate registered IndexMap lookup
  0x4717860. Its final LEA/call select Location 0x6493b48 and
  slot 0x64df620 pointing to 0x1680cbf. Source and target agree
  on map.rs 820:30. Vendor paths differ (101 vs 57 bytes here).
* At 0x3c09445 the unsigned comparison feeds SETA and SBB.
  Equality produces zero. JE at 0x3c09465 lands at 0x3c09515,
  skipping 0x3c09510 but retaining calls at 0x3c0952d, 0x3c09543
  and 0x3c0954e. The new Rust test exercises this with u64::MAX
  assigned to question 7, then 8, then 7 again. It checks replacement,
  both sets and independence of the returned snapshot.

## Interpretation and limits

The first set behaves like a set of Outcome keys. Selecting the Outcome
reader predicts the insertion target independently of the caller bytes.
The peer bindings are hypotheses tested by exact placement. Shared code
does not uniquely recover nominal types. Local hash and insert_full
lengths differ (355 vs 371 and 909 vs 924). No helper credit, clone
placement, CFI/LSDA equality or exact data layout claim. The existing
second set uses a pair placeholder inconsistent with the eight-byte
[exchange evidence](../RE-010-i3919-exchange-question-create/README.md).
The test exercises the local method without asserting that upstream
validation admits this sequence. Production source is unchanged.

## Evidence

Change types: non-ui

Test results: Linux AMD64 rustc 1.95.0, Python 3, Capstone 5.0.7,
pyelftools 0.32. Run from root with the existing FDE index and fresh
work/r39 directory for a clean build. Cargo emits vendored warnings.
Compiler symbol suffixes and local path lengths may vary by checkout.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-39-proof
cargo +1.95.0 test --manifest-path src/node115-risk-question-add/Cargo.toml --target-dir work/r39 --release --offline --locked -j2
python3 "$p/verify.py"
bash "$p/test.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [offline.log](offline.log) compares the same target
against the crate, wave and independent placement. All ten alternate
insertions including Perp, both alternate clones and a corrupt copy
of the duplicate branch input fail equality.

Runtime logs: [two passing Rust tests](tests.log) and the static log
above. No captured code executed. Full integration remains with reviewer.

The original packet pins main.rs. The packet test imports that unit by
path and links the Cargo-built rlibs. No pinned file was edited.
Doctor passed. Initial make verify passed before upstream sync.
On 2c80538111 make verify fails in verify_packets.py on an unrelated
digest for src/node115-agent-erase-state/nonce.rs. That file matches
HEAD. Packet checks and both Rust runs are isolated from this failure.
