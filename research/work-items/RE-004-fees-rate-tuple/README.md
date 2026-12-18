# RE-004 #3913 · FeeRateMapSerde tuple writers on node 115

Fees, Linux x86-64, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline c98a48bb5d. Which MessagePack operations do the two unresolved
rate-map calls from the [fees callee inventory](../RE-004-node115-fees-callee-owners/)
perform, and can a single build reproduce their direct helpers?

## Evidence

Change types: non-ui

Proof of change: [Original compiler output for both wrappers](bodies.bin),
[full object fields, target bytes, xrefs, helper bytes and unwind records](census.json).
The [ABCI analysis](../RE-001-i3929-w14n9-abci-newtype-cfg/) already described
the borrowed writer's control flow. This comparison includes the owned path,
the extra FeeTracker caller, both Rust specializations and all six unique
direct callees. It adds no helper credit. The wrappers instantiate
rmp-serde on the fee tuple and have unequal extents. No identity gate change.

Test results: Two builds agree on the extracted comparisons. All six helpers
match after binding 30 actual ELF fields, with 1,678 of 1,779 bytes equal
raw. The comparator rejects a low-bit change at each helper byte. The
independent Rust test checks 702 encodings and three groups of controls.

Runtime logs: [static comparison](offline.log) and [Rust test](tests.log).
Only the independent test executable runs.

## Observations

All addresses are ELF VAs. The census scans .text for direct E8 callers
and decodes from their FDE starts. At all nine sites the preceding five
instructions load FeeRateMapSerde at 0x929be6 into rdx, set ecx to 15
and pass a stack pointer in r8. Indirect calls are outside the scan.

| Writer and FDE | Parent | Sites |
| --- | --- | --- |
| [0x52f6ef0,0x52f71f4) at 0xf6635c | 0x54961f0 | 0x5496310 |
| same | 0x5497ae0 | 0x5497c85, 0x5497d19 |
| same | 0x5499a20 | 0x5499bb7 |
| [0x52f88e0,0x52f8b84) at 0xf6643c | 0x5496770 | 0x549686f |
| same | 0x54981f0 | 0x549838b, 0x5498412 |
| same | 0x549a430 | 0x549a5a5 |
| same | 0x56795d0 | 0x567971c |

The last parent loads fee_schedule at 0x567966b and rates at 0x56796d4.
Both writers test the ten-byte _ExtStruct name. That branch refers to
the 21 bytes at 0x9205ed spelling "expected i8 and bytes". The observed
15-byte names bypass it. Serializer bytes +0x1c and +0xc respectively
are compared to 2. At 0x52f6f3b and 0x52f892f the equal paths fetch the
first word before the array header. The other paths fetch it afterward.
Each emits 0x94 once, then uses payload offsets 0, 8, 16 and 24.

The owned path emits 0xcb and bswap inline three times and calls 0x4e38010
at 0x52f702d for the last value. The borrowed path uses 0x4e380c0 at one
of two first-element sites and at three subsequent sites. Both callees
contain the same marker and byte swap. The paths end at 0x5325140 and
0x5324f50. Eight owned growth edges reach 0x5963a10. Borrowed growth
has two edges each to 0x5963650 and 0x5963a10.

## Inference and comparison

[rates.rs](rates.rs) models four f64 fields with serde 1.0.229, rmp 0.8.15,
rmp-serde 1.3.0 and the locked [existing fee harness](../RE-004-node115-fee-day-parent-owned-rmp/harness).
TrialRates retains a ten-character alternative. The extra containers
exercise shared generic methods. They are compiler probes without asserted
node identities. Owned and borrowed Vec writers explain the layout split.
The value 2 corresponds to BytesMode::ForceAll in this model. A non-byte
first element leads back to array serialization. Field economics, signs
and validation before serialization remain outside the comparison.

[checks.rs](checks.rs) tests requested capacities 0 through 38, three byte
modes and both writers. The three input vectors include signed zeros,
subnormals, finite extrema, infinities and NaN payloads. Expected bytes
follow the observed markers and big-endian word order. Exchanging two
positions or omitting one changes the result. _ExtStruct returns the
observed error without writing. These tests do not run the target.

At seven codegen units, owned is 425 versus 772 bytes and borrowed is
487 versus 676. The owned object calls serialize_element four times.
The borrowed object keeps an array-length call and four write_f64 sites.
The target duplicates the first load across the two paths. No alignment,
padding or normalization is applied to the wrappers. Changing the tuple
to a four-element array in a default-unit trial gave 425 and 498 bytes.
A 16-unit trial at LLVM inline threshold 425 gave 693 and 476 bytes,
losing an end-helper match. Seven units reproduced all six helpers.

| Helper | Raw equal | Fields |
| --- | ---: | ---: |
| write_f64 owned 0x4e38010 | 168/174 | 2 |
| write_f64 borrowed 0x4e380c0 | 405/417 | 4 |
| SerializeTuple end owned 0x5325140 | 295/324 | 8 |
| SerializeTuple end borrowed 0x5324f50 | 457/489 | 9 |
| reserve 0x5963a10 | 132/142 | 3 |
| finish_grow 0x5963650 | 221/233 | 4 |

Each helper is a complete STT_FUNC and FDE. PLT32 and GOTPCREL fields
are four bytes with addend -4. The verifier checks names, offsets and
target destinations, places the observed displacements in scratch memory
and compares every byte. The owned write_f64 is a separate specialization
in the build. Its direct edge is present only on the target side. The
other five have references from the rebuilt wrappers. The six helpers
already have dependency registrations. Six RELATIVE slots, the memcpy
GLOB_DAT and _Unwind_Resume PLT jump slot are checked. The linked import
implementations and the four length writers inside end remain outside scope.

Four simple FDEs agree outside the CIE and PC fields at +4 and +8 and
their 24-byte CIEs agree. For both end helpers, the CFI programs agree
after the LSDA reference at +17 excluding trailing DW_CFA_nop bytes.
The owned FDE is 80 versus 84 bytes and borrowed 84 versus 80.
The two exception tables agree at 0x3a3554 and 0x3a3544. Their personality
bindings, enclosing wrapper unwind differences, whole-image layout and a
complete fees denominator remain open. Next test whether the first tuple
element's conversion before the header explains the duplicate target paths.

## Reproduce

Use Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5.0.7 and
pyelftools 0.33. Begin at the repository root with fresh work/fees-rate-tuple.
The locked offline builds use ThinLTO, opt-level 3, overflow checks,
saved object files and seven codegen units on the binary crate.

```sh
p=research/work-items/RE-004-fees-rate-tuple
bash "$p/build.sh"
python3 "$p/census.py" >work/fees-rate-tuple/replay.log
diff -u "$p/offline.log" work/fees-rate-tuple/replay.log
bash "$p/test.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write to census.py to regenerate bodies.bin and census.json.
