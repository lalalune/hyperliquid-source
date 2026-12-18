# RE-011 #3918 | MessagePack EvmState writers

Component evm. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base e1bf4c8c95. Do both EvmState writers dispatch the empty
database variant before the block hash map?

## Static observations

Coordinates are ELF VAs. Each full .eh_frame interval has one direct E8
scan hit. Both callers pass r15 in rsi and r14 in rdx and return through
a slot at rsp+8. census.json retains caller bytes and extents, literal
contents, helper FDEs, object symbols, masks, original text and frames.

| Caller | Call | Interval, end excluded | Raw | Outside relocations |
|---|---|---|---|---|
| 0x29a67c0 | 0x29a6868 | [0x275dbc0, 0x275ddf4) | 525/564 | 524/524 |
| 0x5673ff0 | 0x56740bd | [0x518d280, 0x518d4e2) | 571/610 | 562/562 |

Writer byte +11 selects a two-field map or array. Both key guards test
that byte against one. The first path calls 0x2278880 at 0x275dc7c with
EvmDbSerde (10 bytes), index zero, NoEvmDb (7 bytes), length zero.
The second calls 0x57ce100 with one at 0x518d321, passes NoEvmDb to
0x57cf860 at 0x518d340, then selects map or array with length zero at
0x518d35c or 0x518d395. The outer named keys are evm_db and block_hashes.

Both read the first word of the second field at +0x1b20 and compare
against 0x8000000000000000. On equality a null pointer at +0x1b28
yields the empty iterator. Otherwise the count comes from +0x1b38.
On the other arm three shifts by six form the two slice boundaries,
including the empty case. The iterator passed at 0x275ddba to 0x2232a20
or at 0x518d4ab to 0x52ad800 spans 72 bytes. On successful collection
the outer result word is 0x8000000000000004.

## Interpretation and comparison

state.rs models a BTreeMap or VecDeque of 64-byte key/value pairs, with
a wrapper around its iterator. The field types follow the reader model in
RE-011-alt-evm-decoders. The first 0x1b20 bytes are opaque. The writer
and fallible tracing sink adapt MIT RE-011-i3918-evm-vec-price-2331e60.
The sink observes dispatch only. The cfg switch models a separate variant
call versus inlining, with the same field and error behavior in both.
A plain boolean key guard changed four bytes at offsets 119, 120, 297,
298 in the second body. Explicit conversion to u8 followed by comparison
to one reproduces both tests. This does not establish original syntax.

Two independent builds per configuration agree. bodies.bin contains the
unaltered STT_FUNC sections in table order. Zero raw matches, two
relocation-qualified FDEs, 1096/1174 raw equal, 1086/1086 outside only
15 PLT32 and seven PC32 fields (four bytes, addend -4). Each symbol maps
to a distinct destination within each writer. All seven literals match.
The 80-byte and 64-byte frames match except CIE references and initial
PCs. No LSDAs. No vtable operands in these two bodies.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33
and rustc 1.95.0. The comparator compiles state.rs as tx.rs using
rustc +1.95.0 --edition=2021 tx.rs -O -Ccodegen-units=1 --crate-type=bin
--emit=obj with --cfg outlined for the first row. Only the independent
--test variants execute.

~~~sh
D=research/work-items/RE-011-evm-state-rmp-275dbc0
python3 -B "$D/census.py" > work/state-rmp.log
cmp work/state-rmp.log "$D/offline.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_evm_tx_rmp_structs_115
make verify catalogue-check
~~~

Use --write --register and make catalogue to regenerate from the base.
offline.log records layout and trace tests for both modes, every write
failure, empty and wrapped deque, empty and singleton tree, and rejection
of wrong count, marker spelling, field offset, guard, extent, opcode
and missing or overlapping relocation masks.

The tests do not establish complete encoded bytes. The helper algorithms,
map ordering and contents, data ownership behind the marker, CIE,
link placement and full component denominator remain open. No gate change.
Next compare the iterator consumers 0x2232a20 and 0x52ad800.
