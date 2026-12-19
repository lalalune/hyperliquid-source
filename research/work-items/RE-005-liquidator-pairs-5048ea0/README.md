# RE-005 #3912 · Liquidation pairs at 0x5048ea0

Action-wire dependency. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 2911f2cf6a with the RE-005-json-fields-506f7b0 readers.
What does the pretty JSON field liquidator_to_assets iterate over?

## Observations

All addresses are ELF VAs. The writer [0x51a70a0, 0x51a71bf) selects the
20-byte field at 0x91e6af and calls [0x5074800, 0x50749c8) at 0x51a7186.
At 0x5074914 the deque path sets tag 2. The common path stores nine
qwords and calls [0x5048ea0, 0x50495ee) at 0x5074953 with the cursor at
rsp+8. The [record](census.json) captures both call sequences.

The collector copies 72 bytes. When the first word equals 2 at +0x40,
it divides two pointer differences by 48 and sums the lengths. Otherwise
it reads the last word. This controls immediate closing of an empty array.
At +0x10a exhaustion of the first slice switches to the second. At +0x12a
a second equality test detects exhaustion. One row advances 48 bytes and
uses offsets 0 and 24. The alternative at +0x155 calls the B-tree iterator
at 0x5133d90. It returns key and value pointers with a null key on exhaustion.
Each pair starts an array. At +0x334 the writer passes sizes 42 and 20 to
0x4e1c140 and tests the result. At +0x3ed it calls 0x5035b50 on the second
element, then sets the formatter flag without another error test.

## Interpretation and limits

[The probe](probe.rs) uses a VecDeque or BTreeMap pair iterator with a
20-byte address written as prefixed hexadecimal and a BTreeSet of u32
values. This supports an address-to-sorted-asset-set projection in JSON.
The bytes cannot distinguish domain wrappers or establish uniqueness
checks before serialization. The build takes the address of the inner
collector. Removing that reference lets the compiler inline the set path
and grows the outer body to 3,372 bytes. This is a compiler partition
hypothesis. The original source and build graph remain unknown.

Two clean locked builds agree on the full 1,870-byte STT_FUNC and FDE.
1,791 bytes agree raw and all 1,774 outside 24 compiler relocation
fields agree. Only four-byte PC32, PLT32 and GOTPCREL fields with addend
-4 are masked. The [replay](census.py) checks each destination, 16 CFI
rows and absence of LSDA. It rejects both one-byte length changes and
a bit flip in every byte, including displacements.

The 538-byte iterator, 16 reserve calls to 0x5963a10 and two overflow
panic bodies qualify locally. The GOT load at +0xeb selects memcpy for
five indirect calls. The subtract and add sites resolve to ser.rs lines
1989 and 1979, column 9, with different path prefixes. Two local helpers
differ. The raw wrapper has 84 bytes against 260 and the set collector
1,344 against 1,378. The [log](offline.log) verifies separate compiled
witnesses from [hex](../RE-008-node115-consensus-number-fields/) and
[asset sequence](../RE-005-i3912-asset-sequence/), plus the two callers.
No new helper, twin, first-party or gate credit. No vtable dispatch was
observed. Deeper relocations, external memcpy and whole ELF layout remain
open.

The registry uses placed operands for the set writer at 0x5035b50
after 84bae5372e. The replay also checks the unplaced Rust body from
0x45f8db0 against both FDEs using its own compiler relocations. The
witness hash in the log identifies this unplaced code. Neither set
writer receives additional credit here.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, rustc 1.95.0,
LLVM 22.1.2, locked offline RE-010 harness, ThinLTO and seven final
codegen units. The [build](build.sh) uses stock serde and serde_json.
No probe or captured executable runs.

```sh
p=research/work-items/RE-005-liquidator-pairs-5048ea0
for n in first repeat control; do bash "$p/build.sh" work/liq81$n "$n"; done
python3 -B "$p/census.py" work/liq81{first,repeat,control} >work/liq81first/replay
diff -u "$p/offline.log" work/liq81first/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Append --write and --register to the census command to regenerate the
record and register the one window. Then run make catalogue.
