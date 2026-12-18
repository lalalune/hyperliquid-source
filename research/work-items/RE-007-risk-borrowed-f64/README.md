# RE-007 #3916 · Borrowed binary64 writer in two outcome records

Risk allocation, shared rmp-serde dependency. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b39d22e8cb plus the RE-007-risk-settled-rmp build. Static only.
Can the four calls in this shared writer be placed from other code?

## Evidence

ELF VA 0x4199450..0x4199636 is one complete 486-byte .eh_frame FDE.
Direct calls from 0x3c03348 and 0x3c05057 write the f fields at +168
and +112 in the two records. This also explains the destinations seen
in RE-010-i3925-vaults-borrowed-f64. The neighboring owned writer
0x4199380 (205 bytes) is already registered and receives no new credit.

At 0x419947a the store selects marker cb. After advancing length by
one, the unsigned comparison at 0x4199493 takes the fast path if more
than seven bytes remain. The second growth path checks length overflow
at 0x41994a7. At 0x41995e6..0x41995f6 the raw bits from xmm0 are
byte-swapped and written, then length increases by eight. There is no
numerical conversion of the binary64 value. The success tag is
0x8000000000000004. Marker growth failure clears r12d at 0x4199513.
Payload failure retains 1 from 0x41994a1. Both reach the error stores
at 0x41994b0. This distinguishes the two write phases. The interpretation
as the borrowed rmp-serde 1.3.0 serialize_f64 follows the matched Rust
symbol and its callers. Original compiler inlining decisions are unknown.

## Reproduce

From the root with Python 3.12, pyelftools 0.33, binutils 2.42 and
Rust 1.95.0. First follow RE-007-risk-settled-rmp through the two
locked offline release builds and synthetic tests. Those commands
use src/node115-risk-settled-rmp and its lockfile, ThinLTO, overflow
checks, 16 codegen units and scratch copies of rmp and rmp-serde.
The write_f64 inline attribute in prepare.py avoids the direct call
to that function seen in the earlier array trial. No node execution.

```sh
p=research/work-items/RE-007-risk-borrowed-f64
python3 -B "$p/replay.py" work/sr8c-a work/sr8c-b >work/f64-replay.log
diff "$p/offline.log" work/f64-replay.log
objdump -d -Mintel --start-address=0x4199450 --stop-address=0x4199636 artifacts/node/115/hl-node
sha256sum -c "$p/MANIFEST.sha256"
python3 -B "$p/register.py"
make catalogue
make verify catalogue-check
```

## Implementation and comparison

Both builds give the same compiler bytes, fields and relative readelf
CFI rows. The rows agree with #115. The unplaced object in bodies.bin
matches 474/486 raw and 470/470 outside four PLT32 fields. records.json
includes hashes, offsets, names, CFI and displacements resolved to VAs.
Append --write to replay.py to regenerate both files.

Use the independent write_u16 FDE 0x3d51d10..0x3d51e9d and the field
roles in RE-002-node115-rmp-encode-link. Its two finish_grow calls agree
on 0x43bd550 and its two do_reserve_and_handle calls on 0x43bd910.
Match by symbol role, since their order differs in the f64 writer.
Applying S - 4 - P at +184, +269, +353 and +476 gives 486/486 raw,
no mask. Switching either helper to the other passes a mask-only test
but fails full comparison at each call. A low-bit change in each byte,
truncation, extension and a one-byte shift also fail. See offline.log.

One shared dependency window only. No credit for first-party bytes,
additional callers, allocator semantics, LSDA, linked data, vtables or
whole-node equivalence. No gate change. Next test the related direct
integer writer 0x3d517e0 against the same allocator witnesses.

## Placing both first-party callers

The f64 instance also lets us test the entire direct call chain. This
check uses the same builds and Capstone 5.0.7. It does not change the
two existing unplaced registrations.

```sh
for i in a b; do
  python3 -B "$p/place.py" work/sr8c-$i >work/direct-$i.log
  diff "$p/placement.log" work/direct-$i.log
done
```

Use key addresses from the JSON record writers 0x3c033f0 and 0x3c050b0.
Filter the RIP-relative LEAs to the expected key alphabet. Taking every
nearby data reference also collects a newline and an unrelated string.
The two newtype names come from the buffered record at 0x3c04aa0.
For each call, search complete FDEs starting in [0x3bf6950,0x6400000)
except the two measured bodies. Compare outside each compiled helper's
own RELA. Require exactly one candidate after
testing its callees. The search does not rank by distance.

* The SideMap shape admits four 368-byte bodies. The nearest one
  (0x419b4d0) failed. Only 0x41a2f00 calls the same matching 272-byte
  TaggedName writer (0x3c057a0) twice. This selects +179 in OutcomeSpec.
* For +449 the 232-byte None writer matches both 0x4199820 and
  0x52f0080 outside two call fields. Placing finish_grow and reserve
  from the u16 witness selects only 0x4199820, agreeing with
  RE-002-node115-rmp-shared-link.
* For +408 the 219-byte newtype helper from the caller build fails
  against the 177-byte deployer. It calls the formatter again on
  the _ExtStruct branch. Its complete shape matches four other FDEs.
  Only 0x419f260 calls the direct string writer 0x41c6110. Its two
  formatter calls select slot 0x64e4d08, with R_X86_64_RELATIVE addend
  0x2eabb50. The slot and writer are independent of the deployer.

For the shorter shape use the compiled body and three RELA fields
of the buffered sibling 0x41a2540 from RE-010-alt-action-serializers
(comparison.json, bodies.bin, source src/node115-alt-trading-action-serialize,
as of 25197b1045). The sibling also supplies the pooled 14-byte
"expected tuple" at 0x7c807b. Its compiler bytes give 166/177 raw
and 165/165 outside RELA at each of six candidates. Place the GOT
slot, direct string writer and literal at +98, +109 and +159.
Only 0x41a3e10..0x41a3ec1 matches 177/177. The buffered instance
differs at +110. Swapping in the buffered writer, the adjacent slot
or the long variant's identical text at 0x7c1925 passes a masked
check but fails full comparison. This reuses the alternate build
as a separate input. It does not make the caller build's 219-byte
function interchangeable or register any newtype window.

The 486-byte writer matched uniquely, binding +520 and +249. Place
OutcomeSpec first and bind its symbol in OutcomeEntry to that result.
The 31 independently selected fields yield 595/595 at 0x3c04e50 and
404/404 at 0x3c03250 with no masks. Changing each placement by a low
bit fails. placement.log records the input sites, candidate starts,
placements and final hashes. These results depend on the observed
literal pools, the alternate build and the bounded FDE search. They give no new caller credit.
