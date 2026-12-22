# RE-011 #3918 · System transfers into the account reader and execution loop

Which bytes from the two iterator arms of 0x434bda0 reach the account key,
calldata and pre-execution context write through 0x38c0510 and 0x4344040?

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed main e19bacc9b70d89f3363025e9c1c03c364461c88c.
The supplied lalalune #3918 acceptance question remains valid on this tree.
research/progress.json still leaves evm identity false. docs/PROGRESS.md
reports 570 windows and 931,697 compared bytes, so the supplied counts are
stale. No hosting query or independent check of issue metadata. The seed
catalogue is empty. I used work/index/node-115-fde.tsv and actual call operands.

[Ownership](../RE-011-node115-evm-function-ownership/verdicts.tsv) already
labels the encoder and [state readers](../RE-011-node115-state-read-callers/README.md)
lists the lookup. [Paired iterators](../RE-011-i3918-paired-iterators/README.md)
covers cleanup. The new result links the item fields through both fixed
encoder branches to the key, distinguishes the recipient from that key,
and bounds the conditional context write on the path into 0x433e7a0.

## Observations

Offsets in this table are decimal from the original item, before the
eight-byte tag. At 0x434c43c the first iterator steps 56 bytes, stages
56 at rsp+0x690 and copies 192 to rsp+0x5c8 with tag 0 at +0x5c0.
The extra bytes are not attributed to that item. At 0x434c517 the second
steps 192 and stages and copies 192 with tag 1. One route through
0x434c5c0 -> 0x434ca50 joins the first at 0x434ca6b. The call at
0x434ca7b takes RDI=stack+0x7c0 and RSI=stack+0x5c0.

| Output offset | tag 0 | tag 1 with zero qword at item+40 |
|---|---|---|
| 0,8,16 | 0,1,0 | 68,buffer,68 |
| 24 | 30000 | 200000 |
| 32 | item 0..32 unchanged | 32 zeros |
| 64 | 20 copies of 0x22 | item 128..148 |
| 84 | item 32..52 | item 148..168 |
| 104 | 0 | 1 |

Ranges exclude the end. Tag 1 with null slot takes 0x38c0598 -> 0x38c070a.
The buffer contains a9059cbb, twelve zeros, item 168..188, then all 32
amount bytes reversed by four bswaps and reversed limb placement.
The selector and packing support ERC-20 transfer. Tag 0 fits native value
transfer. Gas, sender and destination are inferred names. A nonzero slot
instead reaches call [r8] at 0x38c05f2 and the dynamic branch stores selector
6ddde35e at 0x38c0869. Its join assigns kind 2 and loads the saved input
+0x70 as gas. Callback identity and dynamic payload remain open.

0x434cacb passes that output as RSI. The wrapper copies +64..84 twice.
0x43440c9 calls 0x3d48970 with RSI=original R8+32 and RDX=&stack[0x550].
The existing fp-evm Table<Address,Account>::get reconstruction has 330/370
raw equal bytes. Replay checks both hashes and recounts raw equality.
The other copy at stack+0x210 survives to the SIMD check. Value and destination
are addressed separately at 0x43441ae and 0x43441b2.

The five observed signed offsets from 0x7c9bdc dispatch to distinct indirect
calls. offline.log gives index order and ELF RELATIVE targets. These are
revm-context leads in the owned inventory, without a source identity claim.
All five restore R14 from the saved context and converge at 0x4344452.
Six pushes, return address and 0x7c8 frame put caller [rsp] at +0x800.
Sites 0x434c10e and 0x434c8cd supply 1, 0x434cacb supplies 0.
PCMPEQB against 0x450f20 and 0x451390, PAND and PMOVMSKB require all
20 key bytes to be 0x22. A nonzero stack byte or that exact key writes
1 at context+0x143. Otherwise the prior byte survives. 0x43444b4 calls
through 0x64e6e38 to 0x433e7a0 with RSI=context and ECX=1. Return tag
1 goes through 0x43546d0 before clearing at 0x4344506, other tags clear at
0x43445b6. No meaning assigned to this byte beyond those writes.

## Evidence

Change types: non-ui

Test results: From repository root with the indexed target, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32, GNU readelf 2.42 and rustc 1.95.0
(59807616e), run

```sh
python3 research/work-items/RE-011-node115-i3918-b/replay.py
(cd research/work-items/RE-011-node115-i3918-b && sha256sum -c MANIFEST.sha256)
```

Replay builds only independent MIT model.rs with
`rustc +1.95.0 --edition=2021 -O` under work/. Initial make doctor completed.
make verify passed artifact and import checks then stopped at the existing
tools/elf_index.py packet digest mismatch. Full checks centralized.

Proof of change: Static constant propagation over decoded fixed paths models
successful allocations and frees. Caller and wrapper use focused operand
checks and a separate lane calculation. 27 synthetic records cross two
stack values and two prior states, including counterfactual combinations,
zero/max/ramped amounts and each single-byte key deviation. Changing
the decoded recipient immediate affects only calldata [16,36). Changing
the tail comparison constant suppresses the exact-key write.

Runtime logs: [offline.log](offline.log) records the offline run. No captured
execution. This checks selected projections, not the entire CFG, allocator,
intervening effects, unwind paths, DB results or authenticated blocks.
No normalization, new whole-function window, registry candidate or gate change.
