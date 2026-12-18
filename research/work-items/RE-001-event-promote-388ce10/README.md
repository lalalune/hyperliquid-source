# RE-001 #3906 · Ring promotion at 0x388b2b0, 0x388c290, 0x388ce10 and 0x3895e10

Foundation dependency rust-alloc. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reference ea08a19031 and the sibling
[ring collector comparator](../RE-001-ring-rows-3884c80/census.py).
Which key layouts explain the distinct small sorts and the four
deduplication markers in these BTreeMap collectors?

## Reproduce

From the repository root with fresh build names. [build.sh](build.sh)
uses Rust 1.95.0 on Linux x86-64 with the sysroot alone, the checked-in
jemalloc ABI probe, overflow checks, optimization, embedded bitcode, v0
symbols and a ThinLTO driver. The account builds use 12 codegen units and
the bridge builds use six. The proposal and optional vector use eight.
The proposal also has a six-unit control. The linker is true. No generated application
or captured executable runs. [offline.log](offline.log) records tools,
source hashes, FDE sizes and results.

```sh
p=research/work-items/RE-001-event-promote-388ce10
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" events-a
bash "$p/build.sh" events-b
python3 -B "$p/census.py" work/events-a work/events-b
for pair in '3cd84a5 3cd84f9' '3895e10 3895f9e' '37029f0 3702b06' '38ed270 38ed2f9' '43721f0 43722af' '3596350 3596cd5' '3cd9fef 3cda041' '388c290 388c443' '4370430 4370550' '36e7de0 36e7ee7' '38ebdd0 38ebe93' '3d95770 3d9584b' '3c37d87 3c37de0' '3ccbd11 3ccbd62' '388b2b0 388b43c' '388ce10 388cfb1' '4376510 4376647' '4362b10 4362d01' '3542b60 35433ff' '3701250 3701364' '36e1c00 36e1ce8'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append `--write` to regenerate the retained comparisons. Initial registration
uses `python3 -B "$p/register.py"` followed by `make catalogue`.

## Observations

ELF VAs with exclusive ends. The account and event callers skip promotion for zero RAX
or unsigned length at most 63. The guard at 0x3c37d87 leads to the call
at 0x3c37ddb with stack offsets +296 and +96. The guard at 0x3ccbd11
leads to 0x3ccbd5d with +96 and +16. The proposal caller requires nonzero
RAX and unsigned length at least 64 at 0x3cd9fef. At 0x3cda03c its
arguments use +224 and +48. The last caller has the same tests at 0x3cd84a5 and
calls at 0x3cd84f4 with offsets +96 and +16. All four copy four words and reset the
old container to (0,8,0,0).

| Collector | FDE record | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| 0x388b2b0..0x388b43c | 0x1217768 | 362/396 | 360/360 |
| 0x388c290..0x388c443 | 0x1217a10 | 391/435 | 387/387 |
| 0x388ce10..0x388cfb1 | 0x1217bec | 383/417 | 381/381 |
| 0x3895e10..0x3895f9e | 0x1219398 | 365/398 | 362/362 |

All four collectors handle empty input separately, skip sorting one row and
use a cutoff of 21. For lengths 2 through 20 the account and proposal paths
call 0x4376510 and 0x4370430 once respectively. The event path calls 0x4362b10 in a loop stepping 104 bytes. The optional vector
path calls 0x43721f0 once. Larger
lengths use 0x64e9488, 0x64e90b0, 0x64e8fb8 and 0x64e94b8, resolved to 0x3701250,
0x36e7de0, 0x36e1c00 and 0x37029f0 in table order.
The first collector shifts length by five and requests a 336-byte leaf
with count at +98. The proposal and event paths request 1776 and 1160 bytes with counts at +1770 and +1154.
The optional vector path requests 456 bytes with count at +450.
All four use alignment eight on allocation failure.

## Implementation and comparison

[lib.rs](lib.rs) retains BTreeMap::from_iter over VecDeque::IntoIter.
The first layout follows the 20-byte memcmp at 0x43765a5 and the byte
comparison at +20. Explicit field order keeps the two-way tag after
the array. At 0x388b360 the collector stores 3 at stack +116. A boolean
in the same position reproduces the collector, but the bulk loader
becomes 2223 bytes. With the two-way enum, all 2099 bytes outside 27
fields of 0x3542b60..0x35433ff agree. This distinguishes the two
compilation hypotheses without uniquely identifying the original type.

[proposal.rs](proposal.rs) uses the seven fields suggested by
[the proposal reader](../RE-001-foundation-proposal-object-372d060/)
and a 32-byte key. The row stride is 160. Two strings precede a
ring-or-tree vote map in the value. At 0x388c341 the code loads
0x8000000000000001 for the marker at stack +96. The eight-unit build
matches 0x38ebdd0 and its calls to 0x3d95770. The sort at 0x36e7de0
uses a different cleanup at 0x36cee50, whose address alone is checked.
With six units the collector expands to 1066 bytes.

The event layout follows the [bridge entry caller](../RE-011-node115-bridge-identity-batch-25/probe.rs)
and [event model](../RE-008-alt-global-votes/harness/l/src/bridge.rs).
The comparison at 0x4362b24 tests words at +0 and +8, the event tag
at +56, the index at +16 and the hash at +24 in that order. Six event
variants give a marker of 7 at stack +152. Adding a seventh changes
only byte +192 of the unlinked collector to 8. Both sort paths match
the six-variant build.

[optional.rs](optional.rs) models an unsigned word key and a record
with an optional vector and another word. At 0x437224a the sort uses
unsigned order. At 0x38ed2b4 the cleanup has excluded both a high-bit
sentinel and zero capacity. At 0x38ed2bc it scales by 24 before freeing
the inner allocation. The outer stride is 40. A plain vector changes
only byte +176 of the collector, changing the marker loaded at
0x3895ebe from 0x8000000000000002 to 0x8000000000000001. The optional
model also reproduces 2317/2317 bytes outside 30 fields of the bulk
loader at 0x3596350. Its cleanup edge to 0x34a8f70 and the driftsort
cleanup edge to 0x36d06a0 remain open beyond their destinations.

[census.json](census.json) retains raw targets, helper bytes, controls,
caller sequences and field resolutions. [bodies.bin](bodies.bin) holds
the concatenated unlinked roots. Two builds agree on complete STT_FUNC
and FDE comparisons, with only 39 nonoverlapping four-byte PLT32 or
GOTPCREL fields excluded across the roots. The verifier checks addends,
symbol names, destinations, GOT resolutions, dynamic imports, CFI and
applicable LSDA. Object FDEs at 0x388ce10, 0x3596350 and 0x3701250 have four extra
trailing DW_CFA_nop bytes. The loader also checks PC32 assertion data
and source Locations. Each root rejects flipped bits at every position,
a one-byte shift, truncation, extension and direct redirection of the
indirect sort call.

## Results and limitations

Four new dependency windows. The eight sort entries, three cleanups
and two bulk loaders are supporting comparisons only. No caller, helper,
first-party or gate credit. For proposals the converter at 0x3dd19b0
emits 872 versus 934 bytes, bulk loading at 0x3590a10 emits 2898
versus 2961 and the ballot step at 0x3908d80 emits 958 versus 938.
The vector converters at 0x3dcad40 and
0x3dd8520 emit 432 versus 639 and 530 versus 1024 bytes. The bridge
bulk loader at 0x353ed40 emits 2442 versus 1585. The last vector converter at 0x3dd0450 emits 478 versus 1095 bytes. Raw misses are
retained. Transitive calls, data and vtable closure, original crate
boundaries, CIE placement, allocator identity, runtime and whole-ELF
identity remain open. Next check whether a second caller of bridge
deduplication keeps its iterator step out of line.
