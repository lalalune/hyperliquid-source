# RE-005 #3912 · Gas auction parameters inside the buffered vote

Component action-wire, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the two previously unmatched parameter calls in
[RE-010-node115-gas-auction-change](../RE-010-node115-gas-auction-change/)
be distinguished and reproduced? One new relocation-qualified function,
818 bytes. No gate change.

## Reproduce

From the repository root at 3c416e953e plus this packet on Linux x86-64.
Use rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0,
Python 3.12.3 with pyelftools 0.33 and GNU binutils 2.42.

```sh
p=research/work-items/RE-005-i3912-gas-params
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/clean28a
bash "$p/build.sh" work/clean28b
python3 -B "$p/census.py" work/clean28a work/clean28b >work/replay28.log
diff -u "$p/offline.log" work/replay28.log
python3 -B -m unittest tests.test_gas_auction_change_115 tests.test_action_wire_i3912_direct_serializers_115 tests.test_action_wire_compiler_windows_115
```

Each build uses a fresh directory. The original RE-010 locked harness
(fda266cdb2) supplies serde 1.0.229, serde_json 1.0.154, rmp-serde 1.3.0,
rmp 0.8.14 and tikv-jemallocator 0.6.0. The scratch copy adds writers.rs
and instantiates compact JSON in the binary. The additional Base and Other
calls control sharing of growth and field helpers. They are probe contexts.
The build uses release opt-level 3, overflow checks, ThinLTO, one dependency
codegen unit, three or two final units and saved objects. No compiled probe
or captured binary is executed. To regenerate add `--write` to the census
command. Use `--register` separately to run register_census_delta for the
action-wire shard, then `make catalogue`, `python3 tools/byte_window_overlaps.py`
and `make verify catalogue-check`.

## Evidence

All addresses are original ELF VAs. The two 267-byte parent writers
both match outside object relocations. Each loads GasAuctionChange at
0x451900 and the D and E literals at 0x9249ed and 0x9249ee. Their
PLT32 calls at +73 reference different parameter symbols. The checker
follows each symbol and rechecks the target displacements.

| Caller site | Parameter FDE (exclusive end) | Raw equal | Equal outside fields |
|---|---|---:|---:|
| 0x53afdd9 | 0x53a8470..0x53a87a2 | 721/818 | 718/718 |
| 0x53afee9 | 0x53a7cd0..0x53a80a3 | 867/979 | 864/879 |

In the first FDE, the writer requests 320 bytes, refers to the 22-byte
GasAuctionChangeParams name at 0x925050 and appends four fields. At
0x53a84c3 and 0x53a8607 it reads one word each at input offsets 16
and 24. Both go to 0x50a3140. The s and m calls go to 0x4fece90 and
0x4ff0d60. The sibling uses the same two single-word calls and different
s and m writers at 0x4ff0110 and 0x4feffe0. The source model interprets
d and i as optional nonzero u64 values wrapped in Unvalidated when
present. Zero represents absence. The s field permits a present zero,
and m is unconditional. The meanings of the letters remain unknown.

## Implementation and comparison

The three-unit build inlines Content SerializeStruct::serialize_field
in a disposable serde copy. Count passes the optional nonzero word by
value to a shared writer. The two other fields use an outlined helper.
The two-unit build uses stock serde and direct Option fields for d and i.
Its parameter writers are 779 and 987 bytes and receive no credit.
Following their symbols reproduces all five distinct field helpers
outside relocation fields, including both pairs of s and m callees.
These dependencies are cross-checks only.

The positive body in bodies.bin is the unchanged complete STT_FUNC.
census.json records its hash, masks, operands and calls. All 25 masks
are four-byte PC32, PLT32 or GOTPCREL fields with addend -4. The checker
validates the five literals, direct calls, relative GOT slots and their
pointees. It uses full symbol identities during traversal and strips
path-dependent hash suffixes in the report. The growth and three drop
destinations qualify in the same build. The count and s helpers differ
in size there, and m differs at equal size. The separate checks do not
prove one linked graph. No vtable operand was observed. Allocator and
unwind runtime internals, transitive helpers and final placement remain
open.

Both clean builds reproduce the results. The positive function has
12 matching CFI rows and an identical 88-byte LSDA covering 13 sites.
The checker rejects truncation, extension and an XOR of one at every
byte including displacement changes against the recorded destinations.
No whole function here is raw-equal. The sibling retains 15 fixed-byte
differences in the range +440..+455. Its error path stores the word
at output +8 before the vector copy to +16. The candidate performs
the copy first. The two 16-byte sequences are recorded in census.json.
Next isolate how the result conversion affects that store order.
