# RE-012 #3921 position range byte

Info API on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 5127890067b3fb6f3defb5689aee966bad783981. Before this
change the selection projection and RE-007 range implementations were
separate. MIT src/node115-position-integer/tier.rs now maps a selected
mark and size with a supplied table to the final byte at output +0x88.

## Reproduce

From root run `python3 research/work-items/RE-012-position-integer-115/tier/check.py`
and compare stdout to offline.log. Versions, SHA, GNU readelf -wf and -rW,
objdump -dw -Mintel original ELF VAs and Rust input hashes are retained.
Direct rustc --edition=2021 with local rlibs only. No captured execution.

## Evidence

Size from position +16 and mark from the 96-byte row +32 survive in
stack +0x40 and +0x60. After signed mark/product guards, 0x2c8020b
takes unsigned magnitude of size and multiplies by mark. The unsigned
high half must be zero on this domain. The low half can reach 2^63.
Above 2^63-2 the upper tag becomes 2 (unbounded), otherwise 0 (included).
Lower tag 2 always starts at the beginning. Call 0x2c80266 uses the
table pointer from stack +0xd0 after slot 0x64e6dc0 resolves to 0x3c43150.

Full wrapper 0x3cd80d0 selects flat length for an unbounded end or
0x4550ee0 for an included end. Caller takes the last row of span two
if present, else span one, subtracting 40 then adding 8 and 24.
Tree sentinel takes 0x35c14a0 or initializes null endpoints. Full
0x3913c60 at call 0x2c802b8 returns null on equal edges, otherwise
climbs through parent +0x160 and index +0x1c0 when needed. RDX is the
value base plus 32 times predecessor index even when the updated cursor
descends. Thus +24 addresses the same byte as flat +32. See existing
RE-007-node115-margin-{range,tree-range} for the two searches.
0x2c802d3 supplies 50 on absence. DL survives the optional copy via
EBP or stays live on the empty-name branch to 0x2c804b3.

## Results and limitations

6232/6232 agreements at each optimization level against a linear prefix
oracle using the target MUL flags. Includes wrapped duplicates, internal
keys, zero byte, empty views, signed minimum and MAX key. Six compiled
mutations differ on 42, 70, 1344, 80, 2184 and 636 cases. Stable validated
tables and successful intervening operations assumed. Included u64::MAX
models an unbounded end by selected value only. Invalid bounds tag-zero
return cannot arise with these bounds. Table construction, cursor mutation,
diagnostic ABI and wire meaning remain open. No compiler byte comparison,
masks, registration or gate. Next resolve the signed and unsigned lanes
stored before the byte.
