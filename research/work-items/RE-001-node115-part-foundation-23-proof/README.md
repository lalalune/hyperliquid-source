# RE-001 #3906 foundation 23 | physical ring key probes

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on 62418c8485ffdd7c8a6c9a5378e2dde96647c981 plus this patch.
The initial make doctor and make verify passed on 84def82733 before Boat
fast-forwarded. No catalogue or milestone changes.

## Gap and implementation

The dependency-free no_std lib.rs probe validates sorted logical slices up
to capacity 32. Its input_only_driver.rs uses std to emit status and index.
The adversarial and sealed_corpus tests cover that API. It cannot represent
sparse physical reads, and rejects even valid capacity 33. Keep its refusal
contract. New MIT probe_physical in src/node115-wrapped-u64-search/lib.rs
takes a fallible offset reader and a record width. tests/physical.rs checks
one-read reuse, missing storage and geometry refusal. Sorting and stable
keys are caller premises. None for bad geometry, byte-size overflow or missing
storage is our API decision. Capacity times stride fitting usize also bounds
twice capacity. The search needs no allocation or payload access.

## Observations and interpretation

offline.log includes Capstone slices and two call instructions decoded from
their enclosing FDE starts. E8 at 0x2eedcf9 reaches 0x2ee0640 (289 bytes),
and 0x368afc0 reaches 0x4551810 (283 bytes). Both already appear in
RE-001-node115-foundation-map-search. No additional registerable bytes.
The verifier reads actual .eh_frame ranges, checks complete linear decoding,
direct branch closure and absence of calls, then requires the visited set
to equal all 92 and 89 instruction starts respectively.

Following RE-001-wrapped-u64-search-115, RDI supplies capacity, backing,
head and count at offsets 0/8/16/24 and RSI points to the needle.
The new harness reuses its native.Machine and elfview plus the repository
decimal_scaled_u64 static interpreter. Trace observes checked memory accesses
after initialization, when stores are forbidden. Only live key qwords exist.
No captured code runs. The independent Rust driver receives inputs alone.
Each layout matches 1,285 exact RAX/RDX and ordered backing-relative key
offset traces without masks. Capacities sampled through 129 include 33, 56
and 65. This extends the earlier result-only comparison.

For a wrapped one-element tail and a larger query, JE at 0x2ee069a or
0x4551869 skips the final reload. R10 still holds the pivot. At capacity
33, head 65, length 2 and maximum query the only offset is 0 and insertion
index is 2. For five equal keys above the query the contiguous loop reads
slots 2,1,1 then 0. This supports retaining the rounded-up half on either
branch. Private mapped copies double the loop scale by changing the shift
at 0x2ee0722 or multiplier at 0x45518ef. Both now read slots 4,2,2,0
and still return (1,0). The clean Rust trace distinguishes both corruptions.

## Replay from repository root

Use Linux AMD64, Python with Capstone, Rust 1.95.0 and the pinned artifact.
The verifier builds only independent Rust in a temporary work/ directory.

```sh
mkdir -p work
d=research/work-items/RE-001-node115-part-foundation-23-proof
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" >work/f23-replay.log
cmp "$d/offline.log" work/f23-replay.log
cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-wrapped-u64-search/Cargo.toml
python3 -B -m unittest discover -s tests -p test_wrapped_u64_search115.py -v
```

cargo.log and focused.log record seven tests each. Static finite observations
leave other geometries, malformed native inputs, caller invariants, descriptor
ABI, compiler identity of this implementation and full foundation open.
The trace concerns key reads only. Descriptor and query access order, hardware
speculation and instruction path coverage beyond the sampled paths are outside
the comparison. Full repository suite and integration remain with reviewer.

## Preserved input for earlier replays

The original [src/node115-wrapped-u64-search/lib.rs](lib.rs-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
