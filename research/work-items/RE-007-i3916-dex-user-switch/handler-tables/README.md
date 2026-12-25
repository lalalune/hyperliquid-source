# RE-010 #3920 DEX registry handler copies and table destinations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `b1b25b1e681c2f7c54d2bff8a395f4aa134bf619`, component dex-registry.
Static observation. The sibling selector-dispatch packet covered the first
three arms. This compares the containing FDEs and resolves the remaining
indexed jumps for four entries at each site.

## Evidence

All addresses are linked VAs. Each .eh_frame range decodes to 766 instructions
spanning 4,040 bytes. [offline.log](offline.log) records body hashes, all raw
difference offsets against the first copy, field bytes and resolved references.

| Start | Exclusive end | State base offset | Raw equal vs first | Table group |
|---|---|---|---|---|
| 0x2c4d2f0 | 0x2c4e2b8 | 0x7c0 | reference | 0x60ae3c |
| 0x55b8420 | 0x55b93e8 | 0x7c0 | 3853 | 0x927930 |
| 0x55b93f0 | 0x55ba3b8 | 0x1330 | 3871 | 0x927960 |

At +0x5fd the false AL branch goes to +0x700, stores error 0x36 and
outer tag 15, subtracts three and guards the index against 3. The other
path subtracts three and indexes directly. The four entries checked there
correspond to selectors 3 through 6. No claim about invalid inputs.
Each table contains signed little-endian i32 offsets from its own start.
The third jump uses RDX and RSI, the first two use RAX and RCX.

| LEA offset | Table relative to group | Destinations relative to handler, indices 0 to 3 |
|---|---|---|
| 0x609 | +16 | 0x619, 0xac8, 0x97c, 0xa7b |
| 0x719 | +0 | 0x729, 0xcac, 0xe5b, 0xc8e |
| 0xc71 | +32 | 0xc81, 0xcac, 0xe53, 0xc8e |

## Implementation and comparison

The 36 entries all resolve to instruction starts. Truncation, bit flip and
first-pair exchange failed in all nine tables (27 controls). The comparison
zeros 57 four-byte fields per body, leaving 3,812 matching bytes. These fields
include 26 direct calls, 20 GOT calls, three shared data references, three
table references and five layout operands. The latter at +0x21, +0x6e,
+0xf2, +0x10f and +0x9f7 equal the state base offset plus 0x3da, 0, 16,
8 and 0 respectively. Layout differences are meaningful. All 20 indirect
calls agree by slot and RELATIVE destination, including three row lookups
and three user writers per copy from selector-dispatch.

At 21 direct sites the destinations differ, forming 12 distinct triples.
No alternative body is raw equal to its first-copy counterpart. Three
triples have unequal FDE lengths, so the log omits their aligned counts.
The +0x3d9 helper measures 23556/23748/23828 bytes, +0xba7 measures
383/436/436 and +0xc56 measures 585/648/648. Next compare the +0xba7
callee arguments and return use before assigning equivalent semantics.

This is a target-to-target comparison only. Rust builds, helper equivalence,
vtable contents, cleanup semantics and whole-ELF identity remain outside
this result. No window registration or progress gate requested.

## Reproduce

From repository root on Linux with Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. Only the log under work is written. No target execution.

~~~sh
p=research/work-items/RE-007-i3916-dex-user-switch/handler-tables
python3 -B "$p/compare.py" >work/handler-tables.log
cmp work/handler-tables.log "$p/offline.log"
sha256sum -c "$p/MANIFEST.sha256"
~~~
