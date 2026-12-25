# RE-009 #3923 · Owning iterator cleanup, five copies

ABCI inventory v2, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, ends exclusive.
RE-002-node115-rust-core-drop-glue reported that the compiled code kept
capacity in a register at 0x2931280. Can Rust reproduce the actual reload?

## Evidence

| FDE record | Range | Call site | Tree drop | Slice drop | Row |
| --- | --- | --- | --- | --- | ---: |
| 0x115a1c8 | 0x2931280..0x2931372 | 0x28ace79 | 0x2484180 | 0x24b0c20 | 80 |
| 0x115a310 | 0x2931790..0x2931882 | 0x28ad8b9 | 0x2483f20 | 0x24b2000 | 80 |
| 0x115a520 | 0x2931d00..0x2931df2 | 0x28ae20a | 0x2480960 | 0x24b2fa0 | 96 |
| 0x134bcf4 | 0x53dab20..0x53dac12 | 0x5376f29 | 0x5252bc0 | 0x57ddf80 | 80 |
| 0x134be3c | 0x53db030..0x53db122 | 0x5377969 | 0x52546f0 | 0x57df480 | 80 |

At +11 the DWORD tag is compared with 2. A different tag selects
the tree tail jump at +84. Otherwise the wrapped sequence path loads
length at +32, capacity at +8 and head at +24 in the object. It calls
the same slice destructor twice on the normal path, using 80-byte or
96-byte address arithmetic. The bytes 48 8b 43 08 at +130 reload capacity.
In the landing pad the second slice may still need destruction.
The five LSDA site records, CFA and CIE agree on every copy under
unwind_compare_115. The 96-byte source body is the last FDE of its object,
so its CFA program carries four extra DW_CFA_nop padding bytes; the replay
accepts only zero padding there and stores its length as `cfa_padding`.
Personality binding remains open (symbol rust_eh_personality vs 0x5cad7b0).

Each enclosing body (0x28ac490, 0x28aced0, 0x28ad910, 0x5376540, 0x5376f80)
independently references its own tree drop once and its own slice drop three
times as well as the listed cleanup. The four 80-byte copies are two pairs:
0x2931280/0x2931790 reach 0x24829f0 and 0x24fc670, 0x53dab20/0x53db030 reach
0x52505f0 and 0x585c6e0. At 0x24b0cc0 the latter call is followed by a
capacity times 96 deallocation path; at 0x24b3048 the 96-byte copy uses
capacity times 112. These edges support a nested collection. The old ABCI
owner attribution is a lead from callers. All sites are recorded as rust-core
dependencies only.

## Inference and limits

An owning BTreeMap iterator or a VecDeque iterator over 80-byte or 96-byte
pairs gives the compared code. Map models a nested tree or deque.
The u64 keys, 20-byte inner key, string and payload fields are layout
witnesses. The target types, original compiler options and full
callers remain unknown. The witness helper builds have unequal lengths
(tree 232 vs 336 or 322, slice 148 vs 292 or 276). No credit for the helpers,
vtable identity, allocator or final linkage. The two test cases
exercise empty and wrapped deque storage and a partially consumed
tree in the independent Rust build. No captured executable runs.

## Comparison and replay

With eight code generation units and ThinLTO, optimization level 3
produced 230 bytes and kept capacity in a register. Level 2 reproduced
242 bytes twice for both row sizes. The copies match 210 (first three) and 213 (last two) of 242 bytes raw and
210/210 outside eight four-byte RELA operands with addend -4. PLT32 offsets
85, 115, 126, 196 and 232 bind tree, slice, slice, slice and unwind
resume. GOTPCREL offsets 165, 224 and 238 bind deallocation twice
and panic in cleanup. Placement at each observed destination gives
242/242 bytes. This is a consistency check. Only compiler output is
stored in bodies.bin: the 80-byte-row body at 0 (four windows) and the
96-byte-row body at 242 (one window). Among 120 same-length FDEs the first
body matches exactly the four 80-byte copies and the second exactly
0x2931d00. census.json records all raw differences and fields. Replay checks
1,050 fixed-byte changes and 40 masked redirects.

From the repository root, with the locked allocator cached, run

```sh
p=research/work-items/RE-009-node115-abci-owned-iterator-drop
bash "$p/run.sh" >work/iterator-drop.log
diff -u "$p/offline.log" work/iterator-drop.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2931280 --stop-address=0x2931372 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2931d00 --stop-address=0x2931df2 artifacts/node/115/hl-node
```

Use run.sh --write for initial capture and make catalogue after registration.
See offline.log for tool versions and replay.py for compiler flags. As in the
byte restore packet, anonymous symbol hash spelling is compared by equality
class. No gate requested. Which inner value type reproduces the 292-byte
slice destructor and distinguishes its final cleanup target?
