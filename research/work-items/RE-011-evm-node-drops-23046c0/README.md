# RE-011 #3918 | Which transaction type does 0x23046c0 release?

EVM and rust-core, Linux x86-64 node #115. Static comparison against
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base ba7c4626f7. Partial result, no gate request.

## Evidence

ELF virtual addresses, exclusive ends. The previously unattributed
0x23046c0 in RE-011-i3922-evm-rpc-owned-inventory has three direct
parents. The block drop at 0x230bc40 releases the header through vtable
offset 32 and adds 0x330 to the block pointer on both paths. It jumps to
0x23046c0 at 0x230bc6b and calls it on unwind at 0x230bc7d. The same
0x330 adjustment precedes the calls at 0x230e708 and 0x230e8cb from
0x230e6e0 and at 0x232e6a1 and 0x232e6ec from 0x232dff0. The last
parent also calls the signed transaction drop at 0x232e773 and the
block drop at 0x232e7b2.

The body releases three adjacent vectors. The first call at 0x23046c7
goes to 0x2303080, which walks 336-byte entries and calls 0x23001a0
at 0x23030b0 and 0x2303110. At +24 the two paths call 0x2311f50 for
768-byte headers. At +48 a signed capacity test skips zero and negative
values, including the missing option. Positive capacity scales by 48
for withdrawals. Both deallocation operands bind to 0x64df4a0,
RELATIVE to 0x635de30. The node and wire block bodies can generate
identical outer text when these vector drops are outlined. The child
symbols and stride distinguish the 336-byte signed model from the
304-byte wire transaction.

| Inferred drop | Full FDE | Raw equal | 4-byte fields | LSDA bytes |
|---|---|---:|---:|---:|
| Block | 0x230bc40..0x230bc90 | 64/80 | 4 | 28 |
| Body (new) | 0x23046c0..0x230473d | 101/125 | 7 | 28 |
| Transaction vector | 0x2303080..0x2303142 | 170/194 | 6 | 28 |
| Header vector | 0x2311f50..0x2312020 | 192/208 | 4 | 28 |
| Signed transaction (new) | 0x23001a0..0x23002ea | 250/330 | 21 | 64 |
| Signed 1559 | 0x22fb2f0..0x22fb3e1 | 201/241 | 10 | 32 |
| Signed 2930 | 0x22fb3f0..0x22fb4e1 | 201/241 | 10 | 32 |
| 4844 | 0x230fe00..0x230feb2 | 166/178 | 3 | absent |
| 7702 | 0x230fec0..0x230ff76 | 170/182 | 3 | absent |

At 0x23001a7 unsigned tags above 3 take the 7702 path to 0x230fec0.
The four signed offsets at 0x5e9d4c resolve in order to 0x23001bd
(legacy bytes), 0x2300206 (2930), 0x23001e0 (1559) and 0x23001ed
(4844). The two 241-byte drops have distinct source types and branch
targets. The 4844 and 7702 arms test the Once state at +0x148 and
+0x138 after the inner call. The panic string at 0x5eb26c and Location
at 0x642de88 match, including the absolute pointer relocation via
0x442e47 to the rustc futex.rs path, line 91 column 18.

## Implementation and comparison

roots.rs takes pointers to the drop specializations in the independent
RE-011-node115-evm-block-node-176cc20 harness with the transaction
model from RE-011-evm-tx-collect-1768fe0. Retaining the per-variant
drops changed the exploratory 908-byte inline dispatch to 330 bytes.
The clean builds use the harness lock, tikv-jemallocator 0.6.0,
opt-level 3, overflow checks and ThinLTO. No target execution.

All 1507 bytes outside 68 actual object PC32, PLT32 and GOTPCREL
fields agree. Addends are -4. The raw count is 1515/1779. Only the
two new rust-core extents contribute coverage, 351/455 raw and
343/343 outside 28 fields. Seven existing windows are linkage checks.
census.json retains raw bytes, FDE and CIE records, all relocations,
the unlinked jump table and four object addends, helper bindings and
direct E8/E9 xrefs decoded from enclosing FDE starts. The comparison
checks the CFI and LSDA bytes separately from CIE offsets, initial
PCs, LSDA and personality addresses. Replays permit bijective compiler
symbol hash renaming and the object CIE reference offset after checking
the actual CIE. bodies.bin is compiler output. links.py independently
decodes signed operands and all eleven direct child edges.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3, pyelftools 0.33, GNU
binutils 2.42 and Capstone 5.0.7. Run at repository root. census.py
runs two clean cargo +1.95.0 rustc --offline --release --locked
-j5 builds with -- -Csave-temps -Ccodegen-units=1 in work/.

```sh
D=research/work-items/RE-011-evm-node-drops-23046c0
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/census.py" >work/node-drops.log
cmp "$D/offline.log" work/node-drops.log
python3 -B "$D/links.py"
objdump -d -Mintel --start-address=0x23046c0 --stop-address=0x230473d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x23001a0 --stop-address=0x23002ea artifacts/node/115/hl-node
```

offline.log records the 270 and 450 byte wire controls from this
configuration, shifted table rejection, changed opcode, short and
long body, missing and duplicate relocation failures. Use --register
only on a tree without these two entries, then make catalogue.

## Limits

Type attribution is inferred. These are static cleanup paths. The
indirect Bytes vtable functions, allocator and panic implementations,
full linked layout, indirect callers and the EVM denominator remain
open. Next compare the enclosing cleanup at 0x230e6e0, particularly
the vectors at +0x378 and +0x390 and the container at +0x3a8.
