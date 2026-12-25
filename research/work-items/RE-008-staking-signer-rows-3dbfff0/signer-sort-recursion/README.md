# RE-008 #3928 · Recursive sorting of projected signer weights

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference revision 83cda10fa1cc93263dd720f9b4072e3c93c4ac7e.
The sibling signer-sort-dispatch packet reached a quicksort slot from
four sites. This packet identifies the actual recursive specialization
and compares its pivot, scratch sort and diagnostic data.

## Reproduce

From repository root on Linux amd64 with the versions in offline.log.
The parent MIT Rust probe and bridge instantiate the sysroot sort. The
sibling replay supplies two fresh ThinLTO object builds, with no linking
or execution of the allocator probe. The differential harness uses the
system allocator and a locked release build of src/node115-staking.
Only independently built Rust harnesses execute.

```sh
make fde-index
q=research/work-items/RE-008-staking-signer-rows-3dbfff0/signer-sort-recursion
bash "$q/replay.sh" >work/recursive.log
cmp "$q/offline.log" work/recursive.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo test --locked --offline --manifest-path src/node115-staking/Cargo.toml --test snapshot_jailing --test signer_weights_115
```

## Evidence and comparison

ELF VAs, exclusive ends, checked against actual FDE fields. From
0x3e8e7a0 the four calls via 0x64ea318 share the target of the recursive
call at 0x42cc1af. The same object symbol is selected via the signer map,
driftsort_main and drift::sort relocations. At 0x42cc3cb the fallback
calls the very same drift specialization. 0x42cbf4e calls the median
helper with three direct recursive calls. 0x42cc3ea calls scratch sort.

| New shared rust-core candidate | raw | placed | fields |
| --- | ---: | ---: | ---: |
| quicksort 0x42cbe50..0x42cc444 | 1462/1524 | 1524/1524 | 16 |
| median3_rec 0x43594f0..0x43595cc | 200/220 | 220/220 | 5 |
| scratch 0x4381c00..0x43822c2 | 1698/1730 | 1730/1730 | 8 |

These are three complete compiler sections, no masks. Use S-4-P on
PLT32, PC32 and GOTPCREL fields with slot addresses for GOT references.
offline.log contains both raw bodies and every destination. The three
PC32 references select nine bytes at 0x7c95f1 and two distinct 24-byte
records at 0x64840d0 and 0x64840e8. Both source pointer relocations
resolve to the same 95-byte quicksort.rs path at 0x440d59, checked with
its terminator. The records differ at line/column 77/31 versus 71/23.
Swapping them fails byte equality. Changed instructions and first
destination +1 also fail for each body. Destination choices come from
target analysis. No prediction or original build provenance claim.

## Results and limitations

Both builds agree. 128 parent cases and four focused crate tests pass.
collisions.rs compares ValidatorLifecycleState::signer_weights with the
projection probe on 24 synthetic tree inputs from 20 to 2050 rows.
A maximum first weight forces the checked-total exit to keep subsequent
weights distinct. Alternating which half has profiles changes whether
the fallback or registered owner wins. Both paths agree with last-owner
insertion and reject first-owner insertion, including 64/65 output keys.
These are projection inputs, with no claim about reachable network sizes
or independent proof of scaling. No target execution.

make verify passed on the synced base. make catalogue-check still reports
stale research/catalogue/byte-coverage.json. No registry edits. Propose
the three ranges above only once as dependency comparisons. The 276 vs
295 byte wrapper mismatch, allocation, unwind, panic implementations,
libc bodies, whole caller chain and component identity remain open.
No gate requested. Next compare allocation and cleanup code generation
at 0x36f4e20 against the observed direct drift call and both unwind exits.
