# RE-004 · Indexed fee credits · #3913

The two complete credit bodies now match Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
outside their compiler relocation fields. The [indexed ledger](../../../src/node115-fees/indexed-credit/src/lib.rs)
builds separately from the flat BTreeMap model so it can exercise the
outer address index and the nested token maps with the measured layout.
Source baseline `84e1b55c1` plus the preceding cached-state change.
Static only. No captured binary was run.

## Evidence

- Change types: non-ui
- Test results: [Offline replay](validation.txt) with Rust 1.95.0, LLVM 22.1.2 and Python 3.12.3 on Linux x86-64. Four Rust tests cover offsets, zero handling, map growth, user and token isolation and independent saturation. The credit and dossier suites passed 70 tests. The build also reports existing vendored anyhow and chrono warnings.
- Proof of change: Two previously uncovered FDEs now agree over all 614 bytes outside the fields in [records.json](records.json). The comparison includes both overflow continuations in secondary credit. [rebuilt.hex](rebuilt.hex) contains the original unlinked Rust function bodies in record order.
- Runtime logs: [Two identical release objects, all comparison offsets, 694 rejected single-bit changes, and three local overflow reports](validation.txt). A mutation within a relocation must fail the linked destination check. The target digest is checked before decoding.

| ELF VA interval | FDE VA | Bytes | Raw equal | ELF fields | Equal outside fields |
|---|---|---:|---:|---:|---:|
| 0x3c1a3f0..0x3c1a50b | 0xe513ac | 283 | 260 | 7 | 255/255 |
| 0x3c1a250..0x3c1a3eb | 0xe5134c | 411 | 368 | 13 | 359/359 |

## Observations

The call at 0x4489b71 reaches extra credit. The calls at 0x3c1b29b
and 0x3c1b315 reach secondary credit. The latter returns on zero before
touching either map. Extra credit still enters the address and token rows.
For both, the address index starts at tracker +0xb0. The ordered calls at
0x4717440, 0x3ee6280 and 0x4717c50 hash, probe and obtain the row.
The next calls at 0x3cd7aa0 and 0x3f14bc0 use the map at row +0xa0.
Extra credit adds to cell +0 and secondary credit adds to +8.
The latter then enters tracker +0x138 by address and token through
0x3cd5840, 0x3f171d0, 0x3cd0da0 and 0x3f14f20, and credits that total.

Carry reaches slot 0x64e4ea8 (RELATIVE to 0x4524e40) with zero in edi.
The Location records resolve to l1/src/qtys/impl_ntl.rs at 682:1 and
l1/src/qtys/mod.rs at 835:1. After reporting, each path saturates
independently. The [prior instruction evidence](../fees-credit-distribution-115/README.md)
and [map study](../fees-ledger-maps-115/README.md) support these names.
Only compiler-emitted PLT32, PC32 and GOTPCREL fields of width 4 and
addend −4 are masked. No instruction relaxation is applied.

## Reproduction and limits

Run from the root. The MIT/Apache-2.0 indexmap 2.10.0, hashbrown 0.15.4 and
equivalent 1.0.2 releases come from trees in the repository, so no Cargo cache is needed.
The [version evidence](../RE-002-node115-indexmap-version-link/README.md)
supports this indexmap choice. The manifest uses edition 2021, Cargo
release opt-level 3 and overflow checks. The verifier uses two fresh
target directories and checks complete STT_FUNC sizes against the decoded
.eh_frame ranges. No network access is needed.

```sh
python3 research/work-items/RE-004-node115-indexed-fee-credit/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/indexed-credit/Cargo.toml -- --test-threads=1
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_credit_distribution_115 tests.test_fees_closure_115
(cd research/work-items/RE-004-node115-indexed-fee-credit && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c1a250 --stop-address=0x3c1a50b artifacts/node/115/hl-node
```

The two bodies are relocation-qualified only. Names, the grouping of
unread row bytes and representation of untouched fields are inferred.
The local reporter writes to stderr. Its implementation and source
coordinates differ. The helper section sizes in the records also show
differences, including the user-row default constructor. No identity
credit for callees, map storage, diagnostics or full-component coverage.
The next question is how the 0x3c1ae50 distribution loop computes the
amounts for its two secondary calls.

## Replay across dependency revisions

Rebasing onto b8fd0b33e changed Rust symbol hash suffixes and LLVM
anonymous section hashes in both credit builds. The exact JSON check
rejected the replay even though both body digests, helper sizes, operand
destinations and all 694 mutation outcomes were unchanged. The saved
records retain the original spellings. Replay compares the symbol paths,
anonymous section numbers and first-occurrence identities within each
path, allowing only the 16-hex Rust and 32-hex LLVM hash strings to vary.
Two fresh builds still have to produce identical objects. This metadata
comparison adds no mask to the code.

## Offline rebuild (RR-03, #3929)

The crate patches its five crates.io packages to trees in the repository, at the versions already locked. With an empty `CARGO_HOME` the verifier used to stop
at `no matching package named num-traits`. Both function bodies, their comparisons and the callee sizes are
unchanged. [records.json](records.json) was rewritten because it stores the lock digest.

That rewrite also records one section as 2,911 bytes instead of 2,906: the local `ensure` helper behind
`0x3f14f20`. The old lock with registry packages gives 2,911 too, so the saved record was already out of date
and the verifier already failed before this change. The helper is not one of the compared bodies.
