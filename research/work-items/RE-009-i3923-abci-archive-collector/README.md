# RE-009 #3923 | What does the ABCI archive collector establish about row layout?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Reference 393a0a1a4f. Static only.

## Observations

The archive owner at 0x38c40f0 calls 0x3d71420 from 0x38c4361. The
[archive heights packet](../RE-009-node115-abci-archive-heights/)
compared the collector as an unregistered helper. Its two registered
closures stay there. This packet rebuilds the collector and isolates
two independent layout constraints with compiled controls.

* The loop advances by 32 at 0x3d71459 and 0x3d714f9. Its first and
  subsequent predicate calls at 0x3d7146b and 0x3d7150d both resolve
  to 0x38dddb0. The first hit allocates 32 bytes with capacity four.
  At 0x3d71530 and 0x3d71535 the reserve path sets size and alignment
  to eight. The empty case writes pointer 8 and length zero at
  0x3d7156f and 0x3d71577.
* Two builds using [probe.rs](../RE-009-node115-abci-archive-heights/probe.rs)
  give identical ET_REL bodies. The collector is the sole match among
  87 complete 444-byte FDEs. For [0x3d71420,0x3d715dc), 417/444 bytes
  agree raw and all 416 bytes outside seven compiler relocation fields
  agree. Only the four bytes of each PLT32 or GOTPCREL operand with
  addend -4 are excluded. Reapplying the checked destinations gives
  444/444. Each changed destination and each single fixed-byte mutation
  is rejected. CFI and LSDA match. The personality address 0x5cad7b0
  remains a binding assumption.
* Adding one trailing u64 keeps height at +24. Only four fixed bytes
  change in the collector (+60, +90, +220, +252 decimal), and the
  566-byte predicate still matches. Moving height to +0 and keeping
  32-byte rows preserves the entire collector but breaks the predicate.
  Both controls preserve both function lengths. See [raw comparisons](census.json),
  [compiler body](bodies.bin) and [replay](offline.log).

## Inference and limits

This is consistent with collecting references to rows whose decimal
height is present in the name set. The collector alone identifies a
stride, leaving field placement to the predicate. The descriptor's
contents remain unknown. Only the alloc specialization is registered
under ABCI, tagged rust-alloc. Replaying the owner handoff, predicate,
projection, reserve and grow checks adds no windows for them. Allocator
bodies, upstream directory enumeration, the full owner, dynamic linking
and whole-component identity remain open. No gate change.

## Replay

From repository root, Python 3.12.3, Capstone 5.0.7, Linux x86-64 rustc
1.95.0 (59807616e), LLVM 22.1.2. Reuse the locked archive harness, with
edition 2021, -O, overflow checks, ThinLTO, 16 codegen units, three LLVM
threads and saved compiler objects. No probe or node execution.

```sh
p=research/work-items/RE-009-i3923-abci-archive-collector
objdump -d -Mintel --start-address=0x3d71420 --stop-address=0x3d715dc artifacts/node/115/hl-node
python3 -B "$p/verify_collector.py" >work/collector.log
cmp "$p/offline.log" work/collector.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --save only for initial capture. To register on an unregistered
base run `bash "$p/register.sh"` followed by `make catalogue`.
