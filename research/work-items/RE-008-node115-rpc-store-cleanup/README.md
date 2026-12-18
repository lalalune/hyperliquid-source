# RE-008 #3926 · What is released when RPC store allocation fails?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 12309aa160. All addresses are ELF VAs with exclusive ends.
Static partial identity evidence.

## Observations

The [RPC study](../RE-001-node115-rpc-store-update-dispatch/README.md)
ties 0x4faf560 to the "consensus rpc store" worker and identifies the
first store with transactions and the second with signed blocks.
The constructor allocates 824 bytes twice. Its LSDA call-site table
links the first allocation error at 0x4faf88a to landing pad 0x4faf986,
the second at 0x4faf89c to 0x4faf95d. Those pads pass rsp+160 to
0x4f30d40 and 0x4f31640 respectively. These are unwind edges. They
do not establish whether allocation errors actually unwind.

Both bodies release storage with stride 32 at +24 and branch on a
capacity niche at +56. The first selects a tree destructor or ring
cleanup with stride 40. Both paths use the same Arc slow slot at
0x64e4cb8. The second constructs a tree iterator on the stack or
releases a ring with stride 408. Both store bodies then release the
fields at +104 and +144. Their unwind paths retain the same ordering.

## Implementation and comparison

[store.rs](store.rs) uses a shared allocation layout with two count
words, a lock word, an 80-byte index and two opaque fields. The
32-byte key queue, Arc of a byte vector, header, lock and field
meanings are layout hypotheses. A vector and separate word could
also account for the queue. The header model adapts the MIT
[header index](../RE-001-node115-foundation-header-index/main.rs).
[alloc.rs](alloc.rs) reuses the MIT
[batch 17 allocator](../RE-008-node115-consensus-identity-batch-17/source/channels.rs).
The [payload rlib](payload.rs) provides upstream Arc specialization.
The probe takes addresses of drop glue for both allocations and two
collection users. Only Rust objects are compared.

| Whole FDE | Raw equal | Outside RELA | Placed |
|---|---:|---:|---:|
| Transaction store 0x4f30d40..0x4f30e0a | 160/202 | 158/158 | 202/202 |
| Block store 0x4f31640..0x4f31762 | 248/290 | 246/246 | 290/290 |
| Transaction tree 0x524e8d0..0x524e9ac | 196/220 | 196/196 | 220/220 |
| Transaction ring 0x5859db0..0x5859f3a | 369/394 | 362/362 | 394/394 |
| Block tree iterator 0x52514e0..0x5251583 | 135/163 | 135/135 | 163/163 |
| Block ring 0x585c920..0x585ca78 | 309/344 | 304/304 | 344/344 |

Six relocation-qualified bodies, zero raw-equal. Only the first two
are new. [census.py](census.py) follows both parents' object symbols
to the exact four collection bodies from the same compilation.
Only four-byte PLT32 and GOTPCREL fields with addend -4 are masked.
It checks symbol roles, target endpoints and RELATIVE slots, then
requires S + A - P to reproduce all bytes. CIE bytes except the
personality displacement, range, augmentation length, CFI except
zero padding and LSDA bytes agree. Frame linkage, relocated starts
and LSDA pointers are excluded. Two builds agree. Truncation,
extension and 1613 low-bit mutations fail. At O2 the two parents have
24 and 26 differences outside relocation fields.

## Reproduce

Linux x86-64, Python 3.12, pyelftools, GNU binutils, rustc 1.95.0.
[build.sh](build.sh) uses only the sysroot, upstream O0, downstream O3,
eight codegen units, three LLVM threads and overflow checks. No link
of the model, captured execution, signing or network.

```sh
d=research/work-items/RE-008-node115-rpc-store-cleanup
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/store-cleanup.log
cmp "$d/offline.log" work/store-cleanup.log
objdump -d -Mintel --start-address=0x4f30d40 --stop-address=0x4f30e0a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4f31640 --stop-address=0x4f31762 artifacts/node/115/hl-node
```

[Log](offline.log), [records](census.json) and [raw compiler bodies](bodies.bin)
retain the controls and differences. The common tail at 0x4f2cf20
is 533 bytes against the model's six-byte external handoff. Its
type and ownership remain open. The +104 release, deeper helpers,
allocator, unwind runtime, constructor and integrated component are
unmatched here. No virtual calls in either parent. No gate change.
Next resolve the two +176 and +352 calls into 0x4f34f60 within the tail.
