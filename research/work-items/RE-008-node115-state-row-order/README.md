# RE-008 #3926 · Ordering rows in the consensus state update

Consensus, Linux x86-64 node #115, ELF VAs with exclusive ends.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 30f55e80c9. Static, partial identity result.

## Observations

The [inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
listed 0x4d54540 as a caller-only lead. The caller FDE
0x2e11b00..0x2e13c3a loads 0x6451b70 at 0x2e12d53, a Location for
node/src/consensus/state.rs 495:13. At 0x2e132ab it supplies rsp+96
and rsp+240, calling the builder at 0x2e132b8. This binds a specific
state update specialization. It does not identify the original module
of the generic map implementation.

The builder copies 88 bytes before the call at 0x4d54589. Its callee
0x5b9fda0 distinguishes a ring with 128-byte stride from a tree.
At 0x5b9fe41 it reads two pointers at +72 and +80. The first output
row at 0x5ba0150 has a 20-byte key, two words starting at +24,
a presence word at +40, 24 payload bytes at +48 and a final double
at +72. At 0x53efccf the short sort supplies 20 to memcmp.
The raw-equal deduplication helper compares 16+4 bytes and exchanges
all 80 bytes on equality at 0x5b2cbe2.

[main.rs](main.rs) and [order.rs](order.rs) adapt the MIT
[heartbeat experiment](../RE-008-node115-heartbeat-order/README.md)
to the state iterator, two captures and 80-byte rows. Stable sorting
and swapping equal rows keep the last value per key. Lengths 0 and
1 bypass sorting. Length 21 selects the long sort. After deduplication
through 64 rows use a shrunk deque and 65 or more use a tree.
The two optional fields reproduce the layout including the niche
used in tree construction. Types, names and projection semantics
remain hypotheses. The external projection has no implementation here.

## Comparison and controls

| Full FDE | Raw equal | Outside RELA | Placed |
|---|---:|---:|---:|
| Builder 0x4d54540..0x4d546b3 | 344/371 | 339/339 | 371/371 |
| Dedup 0x5b2cb80..0x5b2cd34 | 436/436 | 436/436 | 436/436 |
| Tree 0x5164160..0x51642f2 | 368/402 | 366/366 | 402/402 |
| Shrink 0x58091e0..0x5809358 | 351/376 | 344/344 | 376/376 |
| Insertion sort 0x53efc20..0x53efd9b | 375/379 | 375/375 | 379/379 |

One raw-equal and four relocation-qualified only. Only the builder
is submitted. The other rows are its actual object callees. Both
insertion sort symbols share one object section and one target.
[census.py](census.py) reuses the heartbeat ELF readers. It verifies
complete STT_FUNC and FDE bounds and only masks four-byte PLT32 and
GOTPCREL fields with addend -4. S + A - P at the checked destinations
must reproduce all bytes. See [records](census.json), [unmodified
object bodies](bodies.bin) and [offline output](offline.log) for every
field, slot and raw difference. The builder's CIE except personality
displacement, range, CFI except four padding bytes and complete 28-byte
LSDA match. Frame links and relocated pointers are excluded.

Two object builds agree. All 1,964 low-bit mutations and both length
changes per function fail. Cutoff 63 changes only +0x88 outside RELA.
Keeping the first duplicate yields 608 and 256 bytes for builder and
dedup. Seven plain u64s preserve the value size but leave 27 unmasked
differences in tree construction.

## Reproduce

Linux x86-64, Python 3.12, pyelftools, Capstone, Cargo and rustc 1.95.0.
[build.sh](build.sh) checks the heartbeat packet and uses its locked
offline allocator, then emits objects at O3 with ThinLTO, 16 codegen
units, three LLVM threads and overflow checks. No model or captured
execution. Run from the repository root.

```sh
d=research/work-items/RE-008-node115-state-row-order
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/state-row-order.log
cmp "$d/offline.log" work/state-row-order.log
objdump -d -Mintel --start-address=0x4d54540 --stop-address=0x4d546b3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b9fda0 --stop-address=0x5ba01a4 artifacts/node/115/hl-node
```

The collector measures 1,621 versus 2,298 bytes. Long sort at
0x64eb258 → 0x4f3e5f0, allocator, deeper helper implementations,
helper unwind tables and integrated placement remain open here.
No virtual call in the builder. No gate change. Next isolate the
timestamp and context lookup that feed the projection in the caller.
