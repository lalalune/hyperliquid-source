# RE-001 #3906 · Distinguishing spot and perpetual trigger map readers

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 8ef6b64b6ac257b27f91697208fafb7a5a3ffd01 with the
foundation-json-time unwinding comparator. Static analysis only.

## Evidence

The foundation-owner-evidence functions.tsv map-reader rows and the
serde-name-arrays sites.tsv pair at 0x646e2d0 did not distinguish
markets. The following half-open ELF VAs have separate .eh_frame FDEs
and four separate post-ThinLTO Rust symbols.

| visitor | direct call VA | inferred layout | bytes | raw equal | outside fields |
|---|---|---|---:|---:|---:|
| 0x3738b00..0x3738f51 | 0x32be015 | spot untriggered | 1105 | 1030 | 1029/1029 |
| 0x3741560..0x3741951 | 0x313d9e5 | spot trigger | 1009 | 939 | 937/937 |
| 0x374a4c0..0x374a911 | 0x33369b5 | perpetual untriggered | 1105 | 1030 | 1029/1029 |
| 0x374dbf0..0x374dfe1 | 0x324efe5 | perpetual trigger | 1009 | 938 | 937/937 |

Each path in offline.log is a sequence of eight direct calls decoded from
complete FDEs. In 0x2fd7260 the Books call at 0x2fd864f tests and fills
the slot at rsp+0x220 (+0x13ca and +0x1427). Its missing-field path
checks this slot at +0x3759 and loads spot_books at 0x2fda9c7.
In 0x3072f70 the Books call at 0x3073247 shares the caller with the
PerpDex diagnostic at 0x3073b3e. Both chains reach a different pair of
readers through user state (0x31a8300 and 0x3157750 respectively).
The market attribution is inferred from these chains, independent of
the order of object sections.

All four name Oid at 0x7a1549 and call 0x2f4f140. The TriggerOrder readers
call 0x30480b0 and 0x32e8ad0, which reference the same two-element diagnostic.
The UntriggeredOrder pair passes the s,t name array and calls 0x2f3aaa0
and 0x2f3b480. The array alone does not establish the arm payload mapping.
The growth targets at 0x43bc670 and 0x43bc130 pass 208 and 224 respectively
in r9d. At +0x1a the visitors compare the map length against floor(1 MiB /
row size), 0x13b1 and 0x1249 respectively. The values cap initial capacity.
The duplicate-key path references 0x79dce8 and 0x30466c0 in all four.

## Implementation and comparison

src/lib.rs specializes the repository's MIT RE-008-alt-exchange-book-rmp
market trait to use an optional size, a hypothesis from the S field in
RE-004-node115-order-record-writers. The associated type is a layout
representative. This does not establish that every use of Sz is optional.
src/main.rs drives the two markets and their surrounding layouts. The
control plain.sh restores the plain size type in a temporary crate.
Both plain visitors per market have the right instruction extent but
rows of 200 and 216 bytes. See plain.log for non-relocation differences.

Of four selected visitors, zero match raw, four qualify and zero are
unmatched. 3,937/4,228 raw bytes match and 3,932/3,932 bytes match outside
74 four-byte PC32, PLT32 and GOTPCREL fields with addend -4. There are
only two distinct unrelocated bodies. Each market has its own compiled
instantiation, upstream path and distinct value and builder bindings.
Each of the four opposite-market swaps passes the masked comparison and
fails the destination check. No inference of additional copies.
bodies.bin contains compiled code only. census.json preserves hashes,
field offsets, names, slots, destinations, LSDA bytes and helper checks.
GOT slot 0x64df508 imports memcpy. Other GOT calls use the target's
relative relocations. CIE and FDE comparisons omit the personality pointer,
CIE offset, initial PC and LSDA pointer, checked separately. LSDA bytes
match. Shifted windows, opcode changes and all 74 changed displacements
are rejected by the combined checks.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0
(59807616e1fa2540724bfbac14d7976d7e4a3860, LLVM 22.1.2), c++filt 2.42,
Python 3.12.3 with assertions, Capstone 5.0.7 and pyelftools 0.33.
Use fresh directories. Cargo.lock and build.sh pin vendored offline
dependencies, ThinLTO, opt-level 3, overflow checks, v0 symbols and
saved objects. No captured or compiled target is executed.

```sh
p=research/work-items/RE-001-node115-foundation-rmp-trigger-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/trigger11-$i"; done
python3 -B "$p/replay.py" work/trigger11-1 work/trigger11-2 >work/trigger-replay11.log
cmp "$p/offline.log" work/trigger-replay11.log
bash "$p/plain.sh" >work/plain-replay11.log
cmp "$p/plain.log" work/plain-replay11.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

The initial replay used --write. All four visitors are unregistered
controls in this packet. Main already counts them in
RE-008-node115-vendored-p02-decoders. Its optional timestamp model
produces the same two compiled body hashes as the optional size model
here. Both fit the row widths. The comparison cannot distinguish the
two fields. That packet uses PerpMarket representatives for all four
rows. This packet distinguishes the market paths through direct calls.

## Results and limitations

Unregistered diagnostic comparisons qualify for Oid, the custom error
constructor, OrderCore and Vec cleanup. Builder code is 508 vs 509 bytes
or 447 vs 450. Growth is 94 vs 100. The enum readers are 638 vs 710.
Both 5,344-byte TriggerOrder readers still differ outside relocations.
Related BookUserState and MultiSigSigners probes produced 1,508 and
1,258 bytes versus 1,434 at 0x3734590 and 1,415 at 0x374c9f0.
No credit for helpers, full data closure, vtables, final linking, behavior
or whole-component identity. No gate change. Next isolate the TriggerOrder
reader's first non-relocation divergence and test a field-local optional
size in OrderCore.
