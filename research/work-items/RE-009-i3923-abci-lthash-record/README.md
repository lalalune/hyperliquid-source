# RE-009 #3923 · What does the +72 branch of each ABCI LtHash store record?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component abci, source base 1ea4c907f5. ELF virtual addresses throughout.
Only the three in-lane stores are ownership subjects. The record functions
outside this range are dependencies of those stores.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 (59807616e), libclang. From repository root with the locked
archives cached as in the [write link](../RE-009-i3923-abci-lthash-write-link/),
start with two fresh directories directly under work/. Our runs reused the
two independent dependency builds from that packet and repeated the final
link with the modified source for each. This is static only. No output ELF
or captured program runs. Undefined imports are allowed.

```sh
b=research/work-items/RE-009-i3923-abci-lthash-write-link
p=research/work-items/RE-009-i3923-abci-lthash-record
mkdir -p work
python3 -B "$b/build.py" work/abci25a
python3 -B "$b/build.py" work/abci25b
python3 -B "$b/optional.py" work/abci25a work/abci25b
python3 -B "$b/paths.py" work/abci25a work/abci25b --optional >work/baseline.log
cmp "$b/optional.log" work/baseline.log
python3 -B "$p/relink.py" work/abci25a work/abci25b
python3 -B "$p/check.py" work/abci25a work/abci25b >work/record.log
cmp "$p/offline.log" work/record.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture added --save to check.py. [records.json](records.json)
retains build commands, hashes, FDEs, complete native, linked and object
bodies, object relocation fields, calls and LSDAs. The checker uses the
previous ELF readers. Object fields qualify object to link only. No
mask, padding or truncation applies to the target comparisons.

## Evidence

| Row | Store | Clock → record call | Record dependency → emitter | Native / previous / new store size |
| --- | --- | --- | --- | --- |
| Account | 0x3d49a60 | 0x3d49d90 → 0x3d49dbb | 0x452a200 → 0x38dd130 | 1925 / 1847 / 1845 |
| Code | 0x3d48af0 | 0x3d48e10 → 0x3d48e40 | 0x452a3e0 → 0x38dc850 | 1916 / 1891 / 1889 |
| Slot | 0x3d49270 | 0x3d49616 → 0x3d49660 | 0x452a5c0 → 0x38dcca0 | 2021 / 1912 / 1910 |

The three store edges originate at 0x3c29062, 0x3c28d10 and 0x3c28a6b.
In each store the first word at table+72 is compared with zero. JS
skips both calls and joins immediately after the direct call. Otherwise
the clock slot 0x64e0990 resolves to 0x1629690. Its three normal result
writes at 0x1629746, 0x1629748 and 0x162974c produce 12 bytes. See the
[clock analysis](../RE-012-time-producer-115/) for the calendar inference.
The same stack address passes in RSI with table+72 in RDI and a separate
row in RDX. The clock and record calls share a nonzero cleanup pad in
all six stores across the two images. [offline.log](offline.log) gives
the individual intervals and pads.

The three record dependencies copy 8+4 bytes from RSI and reach slot
0x64e0f80 → 0x1546570. The next check is different from the store
check. Subtracting the word at record+72 from zero overflows only for
2^63. On overflow the node skips emission and frees the returned path
only for a capacity other than zero or 2^63. Otherwise the node tests
the returned capacity against 2^63. Equality skips replacement and
still emits. With a new path, 0x64e0020 → 0x14c3b30 produces 80 bytes.
The old value goes to 0x4533f40. A 44-byte instruction sequence installs
the new value after normal return and again on the exceptional path
before _Unwind_Resume. Both copies agree byte for byte with the Rust
copies in all three pairs. Each 21-byte LSDA protects the old-value
release with a nonzero pad. The offsets differ between images.

The normal replacement updates record+152, +168 and +169. The helper's
[date and hour logic](../RE-008-abci-step-observer-record-115/) supports
interpreting this as daily or hourly file rotation. The hour may be
uninitialized in daily mode. After the row-specific emission returns,
the saved time goes to +156 through +167. Nonzero +170, nonzero global
through 0x64e0f88 → 0x64ffe50 and a present writer select 0x14c3950
then 0x1533e80. A nonzero result reaches 0x14c4d00. The flush inference
agrees with [route writer release](../RE-009-node115-route-writer-release/).

## Implementation and comparison

[record.rs](record.rs) replaces three external callback declarations
with separate Rust functions. The previous Option of Vec probe tested
overflow on zero minus the outer word. An explicit signed field now
gives the observed JS and direct callback edges in all three linked
stores. Zero and 2^63−1 enter, 2^63 and 2^64−1 skip. The previous
test would enter for 2^64−1. That pattern is outside the ordinary
capacity domain and its reachability is unknown. At the *inner* early
return Rust folds the two capacity exclusions to a signed nonpositive
test. These agree for valid capacities and the absent sentinel only.

Both three-unit ThinLTO builds agree on ELF SHA-256 and all recorded
results. Each record function is 469 bytes versus 477. Among three
stores and three dependencies, zero raw-equal, zero relocation-qualified,
six unequal extents. No new windows, twin credit or gate change. Two
clock controls and four store plus five callback mutations per row
per image reject changes to branches, stack displacements, field stores,
call destinations and flag slots. The node checks repeat for each link.

## Limits

The 176-byte record fits between table+72 and the lanes at +248.
Its exact type, the first word's domain, opaque bytes, ownership and
the global's synchronization remain inferred. Named imports model
external operations. The emitters, flush helpers and writer destructor
lack linked body equivalence. Neither the row payload nor path contents
nor final placement, CFI or the component denominator are closed.
The previous packet's other matches do not transfer to this new link.
Next follow the row argument through the three emitter calls to check
the key order and value pointer consumed by their serializers.
