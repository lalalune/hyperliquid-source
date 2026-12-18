# RE-005 #3912 · VoteGlobalAction r at 0x511ebd0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base 99ca2fd252. One Serde dependency window under foundation
vendored-crates, consistent with [vote l](../RE-005-vote-l-511b3a0/).
No parent, collector, writer, first-party or gate credit.

## Observations

The VoteGlobalAction FDE at 0x53bf840 has an arm at 0x53c0586 which
advances the payload by eight. It loads VoteGlobalAction and the single
letter r, passes 16 in ECX and calls 0x511ebd0 at 0x53c05b2.
The [replay](census.py) checks the parent switch and literals and follows
the matching call in both candidate objects. Only one callee in each
build qualifies for the full .text FDE [0x511ebd0, 0x511f00f).
The other candidate is 772 bytes.

The [object](bodies.bin) agrees in 1,015 of 1,087 positions raw and all
1,007 positions outside 20 four-byte relocations with addend -4. The
linked symbol extent, CIE and CFI match. Neither frame has an LSDA.
The [record](census.json) resolves two key writes to 0x510d230, escaping
to 0x50a3510 and eight reserves to 0x5963a10. Those bodies qualify
individually, as do the three panic paths through GOT slots. Remaining
references include memcpy, the unreachable message, three serde_json
file locations with matching line and column, and collect_seq at +552.
Path prefixes can differ. No vtable dispatch was found.

The call at 0x511edf7 selects 0x502db90 and immediately tests RAX.
At 0x502deb7 the collector passes lengths 66 and 32, calls 0x4e1c140
at 0x502ded3 and tests RAX. The same-build 260-byte serialize_raw
qualifies there. The [earlier independent collector](../RE-002-i3929-json-collect-seq-p10/)
qualifies over the full 2,030 bytes with 25 relocations. We recheck
all 25 destinations including its iterator at 0x513a2f0. This supports
the RE-010 L1Map of 32-byte hashes and booleans. The domain and original
type names are unknown.

## Controls and limits

The same-build collector also has 2,030 bytes but differs at 61 fixed
positions. Its iterator call starts with ff 15 at +341 where the target
uses e8. The local collector is excluded. Deeper helper relocations,
external memcpy, exact linking and the full caller remain open.

The [build](build.sh) keeps the l and x wrappers, uses Project from
[map collectors](../RE-005-map-collectors-50548f0/) and the outlined
Tree iterator from the earlier collector. Rows::next is inlined.
In the [types build](types.patch) the outlined hex writer resides in
unit 1, with the collector and wrapper in unit 2. In the [lib control](lib.patch)
all three share unit 0. Its longer candidate shrinks to 1,067 bytes and
loses the post-collector error check. Placement and input path both vary,
so this does not establish original module structure. The [log](offline.log)
checks two independent target directories at fixed input path, both
off-by-one lengths and a one-bit corruption at every byte, including
the destinations of the masked fields.

## Reproduce

From repository root on Linux x86-64 with fresh output paths, rustc
1.95.0, LLVM 22.1.2, GNU nm 2.42 and Python 3.12.3. Locked offline
RE-010 harness, checked overflow, ThinLTO, 13 dependency units and
three final units. No execution of captured or linked binaries.

```sh
p=research/work-items/RE-005-vote-r-511ebd0
bash "$p/build.sh"
python3 -B "$p/census.py" work/mov71{types,repeat,lib} > work/mov71types/replay
diff -u "$p/offline.log" work/mov71types/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Add --write --register to the census command to regenerate evidence
and register the window, then run make catalogue.
