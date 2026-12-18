# RE-001 #3906 · Spot book untriggered order readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 452ac0d3a9 and the adjacent
[untriggered map comparison](../RE-001-node115-untriggered-map-27ffea0/compare.py).
Static only. Which map readers are reached from the spot book field when
the perpetual book readers have the same instruction shapes?

## Evidence

ELF VAs, half-open FDEs. [The ownership table](../RE-001-node115-foundation-owner-evidence/functions.tsv)
lists both as foundation map readers. Each dispatch edge is a direct call.

| Format | Dispatcher / site | Range | Raw | Outside fields |
|---|---|---|---:|---:|
| MessagePack copied bytes | 0x197ea70 / 0x197ef68 | 0x27f5810..0x27f5bcc | 889/956 | 888/888 |
| JSON array | 0x2d8d6c0 / 0x2d8d7b1 | 0x280e570..0x280e7f8 | 598/648 | 596/596 |

At 0x1851a2a the taken branch reaches 0x1858ac0, loading the ten bytes
`spot_books` at 0x5cb199. Fallthrough loads `Books` and calls 0x17bd5f0.
At 0x1d803d1 the JSON path branches to 0x1d890e1, which loads the same
field at 0x5d4815. The other arm tests the whitespace mask 0x100002600
at 0x1d80400. For a colon it branches to 0x1d81c79 and calls 0x1e38090
at 0x1d81c9b. Both paths reach readers referencing `user_states` at
0x1b6aa6d and 0x1f1a120. The four call chains in [offline.log](offline.log)
alternate FDE starts and call sites. The two controls start in readers
referencing the four fields and derive string for PerpDex.

Both spot visitors target 0x2d9e0c0, which compares keys 224 bytes apart
at 0x2d9e110. The byte path caps capacity at floor(1 MiB / 224) at
0x27f5833. Both reference `duplicate key` at 0x5f7454. The tuple readers
load distinct vtables 0x6434130 and 0x64214d8, both expecting size two.
The JSON reader calls 0x23fc6e0 at 0x1dc6094. That decoder references
`TriggerOrder` and `TrailingStopOrder` at 0x23fc861 and 0x23fc96e.
Together these support the SpotMarket attribution. The entire type and
its wire behavior remain inferred.

## Implementation and comparison

[The Rust harness](src/lib.rs) instantiates the shared SmallMap visitor
with Oid and UntriggeredOrder<SpotMarket>. Two clean builds each give
1,487/1,604 raw bytes and 1,484/1,484 outside 30 four-byte PC32, PLT32 or
GOTPCREL fields with addend -4. No raw-identical functions. The FDE
instructions and 76 LSDA bytes match. Six map_rows codegen units gave
999 and 659 bytes, ten gave 968 and 636, eight gave 962 and 635.
Only five of these settings produced both requested sizes.

The unrelocated object body hashes repeat the two PerpMarket shapes.
The Rust symbols and element, grow and build relocation symbols explicitly
instantiate SpotMarket here. Neither object is reused from the perpetual
probe. Both controls pass masking and differ in exactly three destinations.
The byte reader calls 0x264f170 versus 0x2650050. JSON calls 0x1dc5ef0
versus 0x1dd1840. Both use slot 0x64e6890 versus 0x64e67c0 (same pointee
0x43bc130) and builder 0x2d9e0c0 versus 0x2d9de90. These are two distinct
target extents and zero additional instruction shapes. No other extent
is credited here. An opcode mutation fails byte comparison. A redirected
memcpy passes masking and fails the destination check.

The two element symbols, vector drop 0x2778ed0 and OrderCore drop
0x27838c0 match outside relocations. The last compares 54/62 bytes raw
and resolves both deallocation sites to slot 0x64df4a0.

## Shared builder check

The five-unit build emits a 389-byte builder with an out-of-line vector
drop on duplicate keys. A separate four-unit build of the same source
reproduces 0x2d9e0c0..0x2d9e2ed, including its inlined drop loop. Both
call sites in the registered candidates name this exact Rust symbol.
[builder.py](builder.py) checks both calls, all eleven displacements,
the CFI and LSDA, and rejects a flipped 64-element threshold. Two builds
give 515/557 bytes raw and 513/513 outside the fields. The four-unit
build is for the callee only. This result does not establish a single
joint build.

The duplicate scan compares consecutive Oids at +0x50 and takes the
equal arm into the cleanup at +0x60. At +0x105 the builder selects the
deque path for counts at most 64, and the BTreeMap path above 64.
At +0x1c9 the sort splits at 21 elements. The insertion sort at
0x26c8a00, deque shrink at 0x24d0c60 and vector cleanup at 0x2de0120
also match outside relocations. The control builder at 0x2d9de90
passes masking but changes the FromIterator, driftsort and deque
cleanup destinations. The collector remains open, as do full linkage, CIE/personality and vtable contents. The builder and helpers
are outside this lane and receive no registry entries. No gate change.

## Deque cleanup

At 0x2d9e2da the four-unit builder calls 0x2de5730..0x2de578c on the
exception path. Resolve its Rust relocation symbol in the five-unit
build, where both this drop glue and its callee are present. The wrapper
lies below the shared census search floor of 96 bytes. Its 92 bytes
give 76 raw equal and 76/76 outside four fields. The direct call at
0x2de5737 reaches 0x24fc7a0..0x24fc8ed, with 321/333 raw and 321/321
outside three fields. The wrapper LSDA (12 bytes) and both FDE instruction
streams match. The callee has no LSDA. All five allocator references in
these bodies use slot 0x64df4a0, pointing to 0x635de30.

The two loops advance by 224 at 0x24fc820 and 0x24fc890. Both compare
the dword at row offset 8 with 2 and use shifts of 3 and 5 for the two
deallocation sizes. Changing either stride to 225 fails comparison.
These checks bind the cleanup through the builder. A shared drop routine
alone cannot distinguish market types. The wrapper and loop are supporting
evidence only.

## Sorting and scratch storage

The four-unit builder's indirect call through 0x64e81a8 resolves to
0x36f2d20. A separate twelve-unit build supplies that symbol, its sort
and the cleanup of the scratch vector. [sort.py](sort.py) follows the
Rust relocation names from the builder, verifies target destinations
and compares the complete ELF FDEs below. It compares repeated vector
drop definitions once after checking equal source bodies and operands.

| ELF VA | Role | Raw equal | Outside fields |
|---|---|---:|---:|
| 0x36f2d20 | driftsort_main | 227/258 | 226/226 |
| 0x3e9b5a0 | drift::sort | 2045/2077 | 2045/2045 |
| 0x36d1500 | Vec drop glue | 76/92 | 76/76 |
| 0x3da58d0 | Vec element cleanup | 176/180 | 176/176 |

Both clean builds give 2,525/2,607 raw and 2,523/2,523 outside 21
four-byte PLT32 or GOTPCREL fields with addend -4. All four CFI streams
and the two LSDAs match. At 0x3e9b5f5 the sort compares the element
count with 4097. Changing that constant to 4096 fails comparison.

The two 258-byte functions at 0x36f2d20 and 0x36eefe0 agree under the
mask. The call at +182 distinguishes 0x3e9b5a0 from 0x3e85c10. Both
2077-byte callees also pass masking. Their four quicksort references
use different slots (0x64ea400 vs 0x64ea280) pointing to 0x42e9070
and 0x4246fd0 respectively. The control path starts from 0x23ac8c6
in the BTreeMap collector, via 0x64e55a0. Similarly, the 92-byte vector
and deque wrappers differ in the destination at +7. Neither the controls
nor these additional helper checks add any registered extent.

The twelve-unit collector emitted 401 bytes against 376 at 0x23ac770,
with additional cleanup code. The quicksort called from the main
sort path emitted 3190 bytes against 1541 at 0x42e9070. These remain
unmatched. The comparison does not establish a single joint build.

## Quicksort follow-up

A seven-unit build of the same source reproduces the sort at 0x3e9b5a0
and three additional callees. [quicksort.py](quicksort.py) binds all
four calls through 0x64ea400 to the same Rust symbol at 0x42e9070.
The sort routine is a control here and receives no second credit.

| ELF VA | Role | Raw equal | Outside fields |
|---|---|---:|---:|
| 0x42e9070 | stable quicksort | 1463/1541 | 1461/1461 |
| 0x435b990 | recursive median of three | 182/194 | 182/182 |
| 0x4382690 | small sort with scratch | 1610/1646 | 1610/1610 |

Two object sets give 3255/3381 raw, 3253/3253 outside 32 four-byte
PC32, PLT32 and GOTPCREL fields with addend -4. The comparator checks
recursive destinations, the fallback to the sort at 0x3e9b5a0, CFI,
the small sort LSDA and the target's memcpy import. It compares the
nine bytes at 0x7c95f1 and follows both object file relocations for
the Rust panic locations at 0x64840d0 and 0x64840e8. The path matches
all 95 bytes at 0x440d59 and the line/column pairs are 77/31 and 71/23.
Changing the comparison at 0x42e9092 from 33 to 32 fails, as does
changing the first byte in each body. Panic implementations remain
outside this check. These are supporting comparisons only, without
new registrations or a gate change. The twelve-unit mismatch above
remains a negative result.

## Reproduce

Linux x86-64 from the repository root, with binutils and pyelftools.
Rust 1.95.0, ThinLTO, opt-level 3, overflow checks, five codegen units for
map_rows and one for alt_state_decode. Neither probe nor captured image runs.

```sh
p=research/work-items/RE-001-node115-spot-orders-27f5810
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
for a in 1851a18 1858ac0 1d803c9 1d81c79 1d890e1 27f5810 280e570 2d9e110 2d9e2da 2de5730 24fc7a0 24fc820 24fc890 36f2d20 3e9b5a0 23ac8c6 42e9070 435b990 4382690; do
    objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+160)) artifacts/node/115/hl-node
done
```

Regenerate using `python3 "$p/compare.py" "$deps" --write` with either
five-unit release/deps directory. Register with the census command using --register,
then run make catalogue and python3 tools/byte_window_overlaps.py.
Next isolate the 376-byte FromIterator at 0x23ac770.
