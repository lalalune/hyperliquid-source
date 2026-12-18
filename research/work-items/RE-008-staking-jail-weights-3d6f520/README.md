# RE-008 #3928 · Which jail votes reach the weighted sort?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 94bd1f6ec2. Static ELF virtual addresses. No node execution.
The new window covers 0x3d6f520..0x3d6fbdd, between the
[vote drain](../RE-008-staking-take-votes-3676a30/README.md) and
[ordering](../RE-008-node115-part-staking-07-proof/README.md).

## Observations

In 0x3c3c260..0x3c3cfb1 the call at 0x3c3c7cc returns an optional
map. On a hit the caller constructs an owning iterator at rsp+40,
writes R15 at rsp+112 and calls 0x3d6f520 at 0x3c3c890 with output at
rsp+144. The collector reads the captured reference at iterator+72.
Tag 2 takes a ring row at head times 32, advances the head with wrap
and decrements the remaining length. The other arm calls 0x3905a40
and indexes separate arrays of 20-byte keys and 12-byte values.
The first value word participates in the iterator end test at
0x3d6f5a5 and 0x3d6f5fa.

Each key is looked up in the captured map. The tree uses 20-byte
memcmp at 0x3d6f693 and 0x3d6f983. The ring calls 0x4553fd0 at
0x3d6f708 and 0x3d6fa08. A failed first ring lookup branches back
to 0x3d6f53e. A hit loads the word at row+24. No zero-weight test
intervenes. At 0x3d6f746 the first hit requests 96 bytes. The stores
at 0x3d6f761..0x3d6f774 establish the first output row at offsets
0, 4 and 16. Subsequent rows use stride 24 and grow through 0x43bd910.
Empty output has capacity and length zero and pointer word eight.
Normal teardown consumes residual tree nodes or frees ring storage.
Two exception paths call the same 0x3d8ce70 drop.

## Interpretation and Rust comparison

[probe.rs](probe.rs) consumes address/time rows in input order. It skips
missing weights, retains present zero weights and emits (time, weight).
The signed nonzero first word models a layout niche. Calendar encoding,
invalid input handling and the weight builder remain open. The caller
performs sorting after this stage.

| FDE start | Size | Raw equal | Placed equal | Codegen units |
| --- | ---: | ---: | ---: | ---: |
| 0x3d6f520 collector | 1725 | 1654 | 1725 | 5 |
| 0x4553fd0 deque search | 459 | 439 | 459 | 5 |
| 0x43bd910 reserve | 142 | 130 | 142 | 5 |
| 0x3d8ce70 iterator drop | 90 | 82 | 90 | 5 |
| 0x3905a40 tree step | 938 | 906 | 938 | 4 |

Only the collector is newly registered. Four of five FDEs agree after
placement in the five-unit build. Its tree step has 769 differences
outside the eight four-byte RELA fields and differs in CFI. Rebuilding
the same Rust with four units matches the tree step separately, including
the two navigate.rs locations (600,48) and (198,39), with path at
0x43a956. No joint build claim.

[census.json](census.json) preserves complete object bytes, symbols,
destinations, target hashes, frame records and the failed comparison.
[bodies.bin](bodies.bin) contains only the placed collector. No masks
for matches. Each placement uses a zero RELA field and addend -4.
The collector has ten PLT32 and nine GOTPCREL fields. Direct destinations
are constraints from the observed calls. Repeated references must agree
on the compiled symbol, including the step from the drop. Dynamic slots
are checked against RELATIVE addends or the memcmp import. The frame
comparison excludes CIE personality displacement, FDE header through PC,
LSDA displacement and trailing CFI zero padding. LSDA checks compare
the object length at the target pointer, 68 bytes for the collector,
20 for the tree step. No virtual dispatch identified in the collector.
Allocator, panic and unwind bodies, finish_grow at 0x43bd550, import
implementations, final linkage and component coverage remain open.
No gate change. Next compare the active weight builder at 0x4224b30.

## Reproduction

Run from the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33 and rustc 1.95.0 (59807616e). The checker copies the
repository L1Map into temporary directories, uses the wave 2 jailing
lock for tikv-jemallocator and repeats both ThinLTO builds. It runs
the independently compiled tests with the default allocator.
The code, lock and compiler inputs are recorded in the checker and census.

```sh
p=research/work-items/RE-008-staking-jail-weights-3d6f520
python3 -B "$p/census.py" >work/jail-weights.log
cmp "$p/offline.log" work/jail-weights.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c3c7cc --stop-address=0x3c3c895 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d6f520 --stop-address=0x3d6fbdd artifacts/node/115/hl-node
```

[Offline log](offline.log) includes wrapped ring, internal tree, empty
input, misses, last-byte key differences and weights spanning the sign
bit. Allowing a zero first time word changes the extent to 1762 bytes.
The checker rejects wrong destinations, kinds, symbols and addends,
shifted and shortened targets and a bit-zero flip at every placed byte.
