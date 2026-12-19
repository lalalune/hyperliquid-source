# RE-001 #3906 · Does a missed event lookup demote a sparse tree?

Foundation, Linux x86-64 hl-node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 384836c2c7. This packet covers one base L1Map method in the
foundation inventory. The key and value models come from the bridge
reader. No credit for dependencies, callers, or a second copy.

## Observations

The caller at 0x2922b10 loads RDI with stack +8, RSI with the map
pointer and RDX with stack +0x270 before calling 0x2dc9ca0 at
0x2922ce0. It compares the result's first dword to 2 and branches
back to 0x2922c20 on equality. This is the only E8 rel32 caller found
by scanning .text and checking boundaries from enclosing FDE starts.

The FDE at 0x11a5810 spans [0x2dc9ca0,0x2dc9fe8) in ELF VAs.
The tree search at 0x2dc9ce9 tests its tag at 0x2dc9cee. A miss
leads to the same absence code at 0x2dc9d2b as the tag-2 test
after 0x26dfaf0 returns a row. Execution checks the tree sentinel
and compares the length at +24 against 32 at 0x2dc9d3d. A length
of 31 takes the demotion path, 32 skips it. The branch applies even
after a miss. At 0x2dc9d57 and 0x2dc9d5f the detached tree pointer
and length are cleared before collection. A compact lookup calls
0x24c8690 instead. At 0x2dc9dfa the index times 128 plus the index
times eight selects a 136-byte row. The value begins at +64.

## Compiled interpretation

[event.rs](event.rs) specializes [base L1Map](../../../src/node115-base/src/l1_map.rs)
with the six-variant EthEventId and a 72-byte vote state layout from
[bridge](../RE-008-alt-order-tuple-decoders/harness/l/src/bridge.rs)
and [UniqueKeyState](../RE-008-alt-order-tuple-decoders/harness/l/src/lib.rs).
It retains both returning and discarding callers. The layout, comparator
and tag test support the model. The removal alone does not prove the
wire names or validator identities. The threshold belongs to this
row size. The [304-byte vote removal](../RE-001-node115-validator-removal-2dcabb0/)
has no corresponding tree-to-deque conversion.

Two builds with rustc 1.95.0 and 16 codegen units give 805/840 bytes
equal raw, 804/804 outside nine four-byte relocation fields. Applying
their resolved destinations to a temporary copy gives 840/840.
[bodies.bin](bodies.bin) retains the unplaced function. No other
indexed FDE among 27 of length 840 qualifies. Each low-bit flip
and both one-byte shifts fail with destination checks. The CIE,
CFI instructions and 40 LSDA bytes at 0x28245c agree. The source
frame ends with four additional padding bytes.

[The verifier](event.py) checks eight PLT32 fields and one GOTPCREL
field, all with addend -4. Unwind resume reaches the PLT at 0x63f0a50.
The cleanup panic slot at 0x64df4c0 resolves to 0x1680cab. No other
data or vtable reference occurs in this method. Five helper bodies
qualify, including tree search 0x1d65d20, removal 0x26dfaf0, ring
search 0x24c8690, wrap copy 0x24e31f0 and optional-state cleanup
0x2decb90. Collection at 0x237ddd0 is 774 versus 870 bytes and
tree drop at 0x24751d0 is 194 versus 209. A separate four-unit build with
`--cfg drop_roots` retains state and map destruction. Its tree drop
qualifies against all 209 bytes after accounting for fields. Collection
remains a call binding only. Recursive data and helper closure, final linking and
foundation identity remain open. Next test the collecting iterator
with a retained by-value tree walk. No gate change.

## Reproduce

Run from the repository root on x86-64 Linux with Python assertions.
The existing validator removal builds supply two clean, offline,
locked jemallocator dependency trees. No executable is run.
[offline.log](offline.log) retains input hashes, versions and raw
comparison output. [census.json](census.json) includes the negative
helper results and full relocation and frame records.

```sh
p=research/work-items/RE-001-node115-event-removal-2dc9ca0
v=research/work-items/RE-001-node115-validator-removal-2dcabb0
for i in 1 2; do bash "$v/build.sh" work/event-$i; done
bash "$p/check.sh" work/event-1 work/event-2 >work/event-repeat.log
cmp "$p/offline.log" work/event-repeat.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

To regenerate, append `--write` to the check command, then use
`python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
and `make catalogue`.
