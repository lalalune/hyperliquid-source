# RE-009 #3923 · Which queued worker drains the tree pairs during pruning?

Component abci, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base fe2c24cc1772af0f683e650f2b0ec2f0ca9a80bf.
The [tree driver](../RE-009-abci-begin-pairs/README.md) reaches a
different queued job from the [deque](../RE-009-abci-begin-queued/README.md).
Two dependency windows only. No gate change.

## Evidence

All coordinates are linked ELF VAs. [census.json](census.json) records
FDE ranges, instruction bytes, destinations, object fields, CFI and LSDA.
The step at 0x54b8710 references `prune_book_empty_user_states`.
Follow 0x54b87ff through 0x5b35340, 0x5942dc0 and 0x5428fe0.
On the null-first-pointer arm, 0x5b3d8e0 calls 0x5b39ef0. Its split
path calls 0x59ee150 then 0x59e0c70. That join takes the address
of 0x5665070 at operand +0xf6 and calls 0x5a553a0 at operand +0x47f.
The join, its inline job 0x54459e0 and the queued job all call 0x5b39ef0.

* At 0x5665070 the job takes and clears the pointer at +32. Null
  branches to +0x1ff (job.rs 119:46). The subtraction at +0x31
  checks for borrow and branches to +0x211 (plumbing/mod.rs 427:25).
  It calls the worker with EDX set to one. The result tag distinguishes
  success (1) from caught panic (2). Wake calls 0x5bc0de0.
* At 0x5a553a0 a pending capture resets the pair slice at +56/+64
  to pointer 8 and length zero. A zero result tag skips destruction.
  Tag 1 walks 40-byte list nodes and releases allocations scaled by
  20 bytes per element. The other populated tag uses an indirect
  destructor at +0xda and size and alignment from the vtable.
  The concrete panic payload and vtable remain unknown.

## Implementation and comparison

The [existing independent Rust probe](../RE-009-abci-begin-compact/compact.rs)
models a borrowed BTreeMap arm yielding pairs of references, with
filter_map producing 20-byte keys. The original field names remain
inferences. Select the compiled 1187-byte join by relocation-qualified
comparison, then follow its object references to both STT_FUNCs.
The cleanup symbol includes DrainProducer and FilterMapConsumer.
The compiled inline job also qualifies, and all three worker symbol
references agree. The worker itself differs (728 versus 980 bytes).
No join, inline job or worker credit here.

| Complete FDE, exclusive end | Raw equal | Outside RELA | Fields |
|---|---:|---:|---:|
| 0x5665070..0x566535b | 691/747 | 675/675 | 18 |
| 0x5a553a0..0x5a554ee | 322/334 | 318/318 | 4 |

Two builds give identical [object bytes](bodies.bin) and records.
PC32, GOTPCREL and PLT32 fields use four bytes and addend -4.
The generic TPOFF32 check reports `Unexpected TPOFF32 instruction`.
[verify.py](verify.py) separately checks all 28 bytes at +0x2a6,
including two intervening saves, the shared LOCAL_PANIC_COUNT symbol,
addends 0 and 8 and FS offsets -1120 and -1112. Replaying the observed
placement reproduces both bodies. This does not predict linker layout.
CFI and LSDA agree with personality bound to 0x5cad7b0.

One low-bit mutation per byte leaves 88 mask survivors and none after
placement. Searching every equal-length FDE finds a second job at
0x565ccf0. Substituting its worker 0x5b38120 passes masking and the
TLS check but fails placement. Two cleanup peers at 0x29f2090 and
0x563e1d0 share all four destinations. Only the pair referenced by
the pruning join is registered here. Full helper identity, whole ELF
layout and runtime behavior stay open. Next resolve the split and
growth calls in 0x5b39ef0.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12 and the
repository analysis dependencies. The begin-compact offline build
uses locked Rayon 1.10.0, rayon-core 1.12.1, tikv-jemallocator and
rustc 1.95.0 (LLVM 22.1.2), edition 2024, opt-level 3, overflow
checks, eight CGUs, PIE, ThinLTO, staticlib and saved objects.
Static only. See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-begin-tree-job
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/tree28fresh.log
cmp "$d/offline.log" work/tree28fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5665070 --stop-address=0x566535b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a553a0 --stop-address=0x5a554ee artifacts/node/115/hl-node
```

For initial registration run `bash "$d/register.sh"`, stage the packet,
then run `make catalogue`.
