# RE-001 #3906 · Owned vote trees converted to L1Map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8d57955c48 and [parallel collectors](../RE-001-parallel-map-3c6d480/).
Can a small Rust build reproduce both generic map conversions left
open by [the tracker start packet](../RE-011-i3917-bridge-tracker-start/)?
Only those conversions are counted. No credit for their callers or helpers.

## Observations

Addresses are ELF VAs with exclusive ends. Each direct call was decoded
from the start of its caller's FDE.

| Caller | Site | Conversion | FDE | LSDA | Raw equal | Outside fields |
|---|---|---|---|---|---:|---:|
|0x3688f90|0x368904c|0x3bcbb10..0x3bcbc78|0x1240b9c|0x2f63c8|325/360|320/320|
|0x3689150|0x3689229|0x3bcc840..0x3bcc9bc|0x1240d70|0x2f654c|342/380|336/336|

Both transfer an owned iterator to a vector collector and compare the
count to 2 and 21. For 2 through 20 entries the first jumps directly
to deduplication (0x3bcbc32 to 0x3bcbb92). The second calls insertion
sort at 0x3bcc972. At 21 and above the calls go through 0x64e9258 and
0x64e92d0 to 0x36f1bd0 and 0x36f5040. The count after deduplication
selects a deque through 64 entries. Larger counts use tree construction
with 64- and 96-byte strides respectively. The one-row initializations
in the cited callers only need the short path.

## Inference and controls

[lib.rs](lib.rs) independently specializes FromIterator over BTreeMap.
Each value is modeled by two 32-byte L1Maps. The inner key and vote
types stand in for the tracker layout. The outer key is either unit or
a record with an address and a word. The unit comparison explains the
missing insertion call. For the other key, 0x436dacb and 0x436dacf
form addresses at row +8 for a 20-byte comparison. At 0x436dadf a
word comparison uses the previous row's start. The named record yields
the full 466-byte insertion helper outside fields. A tuple with the
same two fields still matches the outer function but its insertion
helper has just 432 bytes. This distinguishes layouts. The exact domain
types and semantics of the inner maps remain open.

Two builds give identical complete bodies and relocation records. Zero
of two are raw identical, two agree outside all 21 four-byte PLT32 or
GOTPCREL fields (addend -4). Totals are 667/740 raw, 656/656 outside
fields. [census.py](census.py) checks the expected call symbols,
destinations, sort slots, cleanup slot, resume stub and personality.
The CFI agrees allowing placed pointers and trailing alignment nops.
Both 56-byte LSDAs agree exactly. The checks reject short, long and
shifted bodies, one bit flipped at every byte, and a call redirected
from the sort slot to its contents. Eight codegen units give 1152
and 1744 bytes. Sixteen reproduce the target including indirect sort.

[census.json](census.json) retains full target bytes, control bodies,
fields, helper comparisons, caller sites and unwind records.
[bodies.bin](bodies.bin) holds the unlinked functions. Of 15 helper
comparisons eight agree outside their own fields, six differ in extent
and 0x3d028f0 differs at offsets 22 through 30 of 192. Exact helper
bindings beyond the first level, data, vtables and linked identity
remain unproved. No gate change. Next compare the payload dedup at
0x3d98b40 (702 vs 748) with more precise vote destruction.

## Reproduce

From the repository root on Linux x86-64 with fresh output names.
The [build](build.sh) uses only rustc 1.95.0 and its sysroot, checked
overflow, ThinLTO on the driver and the existing jemalloc shim. The
linker is true. No captured binary or probe runs. The original flags
are unknown. See [offline.log](offline.log) for hashes and output.

```sh
p=research/work-items/RE-001-vote-map-3bcbb10
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" votes89c
bash "$p/build.sh" votes89d
rustc +1.95.0 -Vv
sha256sum "$p"/{lib.rs,driver.rs,build.sh,census.py} research/work-items/RE-001-parallel-map-3c6d480/census.py research/work-items/RE-001-node115-l1map-sampler/jem.rs
python3 -B "$p/census.py" work/votes89c work/votes89d
for pair in '3bcbb10 3bcbc78' '3bcc840 3bcc9bc' '436da00 436dbd2'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```
