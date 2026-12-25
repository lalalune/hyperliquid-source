# RE-002 #11389 · revm-context JournalInner::finalize (two #115 copies)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency code (vendored-crates), registered under `evm` like the other revm packets. Static comparison only.
No gate change. Worker vendored-crates-p12.

## Result

2 complete `.eh_frame` `.text` FDEs (2,568 bytes, 2,435 raw-equal) are relocation-qualified matches of one
compiled body of revm-context 41.0.0 `JournalInner<ENTRY>::finalize`. Every byte outside the 4-byte relocation
fields is equal. The relocation fields are not compared; `census.py` checks that inside each window every
relocation symbol resolves to one #115 address and that no two named functions share one (12 symbols; 3 resolve
to different addresses in the two copies because #115 keeps per-codegen-unit copies of some callees and data).

| #115 FDE | Bytes | Raw-equal | Function |
| --- | ---: | ---: | --- |
| 0x2972c20 | 1284 | 1218 | revm-context 41.0.0 `JournalInner::finalize` |
| 0x4324850 | 1284 | 1217 | same body, second copy |

Both copies reuse one compiled body; their call and data fields point at per-copy #115 addresses. These fields
were not linked by us.

## Harness

No new harness: `build.sh` builds the committed harness of
[RE-002-i11389-revm-foldhash-journal](../RE-002-i11389-revm-foldhash-journal/) (revm 41.0.0 with three
`optional_*` features, alloy-primitives 1.6.1 + `rand`, so `AddressMap` hashes with foldhash). That packet
did not compare `finalize`.

`finalize` clears the journal state maps, so it reads foldhash's thread-local per-hasher seed. That access is
an `R_X86_64_TPOFF32` field (`mov rax, fs:[...]`, twice per copy). `census.py` accepts that 4-byte type;
`links()` checks it as a TLS offset (the field value itself), and the test requires one negative offset for
all four uses.

## Controls

- The same census over a build of the earlier harness
  [RE-002-i11389-revm-optional-cfg](../RE-002-i11389-revm-optional-cfg/) (alloy-primitives 1.5.2, FxHasher
  address maps): the closest `finalize` body is 1,156 bytes, so neither target qualifies.
- Two independent builds give the same body; `--rebuild` finds it in a fresh build.
- `tests/test_dep_p12_revm_journal_finalize_115.py`: a one-bit change in the body and a one-byte shift of each
  target window are refused, and a moved extent fails `check`.

## Reproduce

    sh research/work-items/RE-002-i11389-p12-revm-journal-finalize/build.sh OUT1
    sh research/work-items/RE-002-i11389-p12-revm-journal-finalize/build.sh OUT2
    python3 research/work-items/RE-002-i11389-p12-revm-journal-finalize/census.py --generate OUT1/x86_64-unknown-linux-gnu/release/deps OUT2/x86_64-unknown-linux-gnu/release/deps
    python3 research/work-items/RE-002-i11389-p12-revm-journal-finalize/census.py

`offline.log` holds every command and output behind the numbers above (build output trimmed to the
`Finished` line). MIT licence for the scripts; `REVM-INTERPRETER-LICENSE-MIT` is revm's licence.
