# RE-012 #3927 · Initial peer range collection

Linux x86-64 node-runtime #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4bb7ee18a16b40bd93c8d0d9cab4c1978f668a7a. Independent MIT source
src/node115-peer-queue/initial.rs. Rust sysroot and allocator retain
their upstream licenses.

## Evidence

Change types: non-ui

Proof of change: The earlier draw model started with a populated queue.
The new initial_queue copies the same ordered four-byte range used by
[refill](../refill/README.md), with independent storage before shuffling.
At image VA 0x2cc20ef the caller takes object+24 and +32, computes the
end pointer, and passes a stack result pointer to 0x2360050 at 0x2cc2103.
At 0x2cc2108..0x2cc2132 it transfers capacity and pointer into state+0xb8,
sets head zero and transfers length to +0xd0 before jumping to the draw path.

The callee subtracts the pointers and routes negative byte counts to
handle_error. Zero gives (0,1,0). Positive spans call _rjem_malloc for
the byte difference, with null routed to handle_error with alignment 1.
After division by four the copy uses eight-key vector iterations where
eligible, scalar tail and four-key groups. Both count words receive the
same length. The safe source assumes valid ranges. No malformed raw
pointer construction or allocation failures were exercised.

Test results: Both independent release builds agree on the full compiler
section and relocations. Before placement 293/305 bytes agree. All 305
agree after GOTPCREL placement at offsets 0x11, 0x25 and 0x12d using
slot minus four minus field VA. No masks. Loader relocations bind
0x64df498 to 0x141e264 and 0x64df480 to 0x6355830. The checker also
compares the two complete registered helper bodies. Three shifted slots
and three code mutations fail. 19 tests per profile cover sizes 0..257,
independent storage, duplicate keys and refill after exhausting the first pass.

Runtime logs: [offline.log](offline.log) contains the raw bytes, FDEs,
tool versions and source hashes (component lock first, harness lock second).
[test.log](test.log) omits timings. Only independent Rust tests execute.

## Reproduce

From repository root at this change with two fresh output directories,
using the existing offline locked allocator build from append-link.

```sh
q=research/work-items/RE-012-node115-peer-response-queue/initial-link
CARGO_BUILD_JOBS=4 bash "$q/../append-link/build.sh" work/init3927a work/init3927b
bash "$q/build.sh" work/init3927a work/init3927b
python3 -B "$q/check.py" work/init3927a work/init3927b | diff - "$q/offline.log"
bash "$q/../draw/test.sh" | diff - "$q/test.log"
cargo clippy --offline --locked --all-targets --manifest-path src/node115-peer-queue/Cargo.toml -- -D warnings
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Registration proposal and limits

One complete foundation rust-alloc candidate [0x2360050,0x2360181),
[linked.hex](linked.hex) decoded offset 0, length 305, body SHA-256
`255c027182cb93212e6b4b8450a1c19d47e6f333b4bed06c4764332cf4f8a7d5`.
The Rust ABI probe exports the iterator collector to preserve the result
pointer return. An exploratory internal map-copy probe gave 302 bytes,
omitting the three-byte return move. The retained probe uses copied().
Only its complete object function is compared, before executable section
garbage collection. The crate itself gains no allocator dependency.
This placement assumes GOT layout and the observed text VA (file offset
VA minus 4096). No private type spelling, caller identity, unwind equality,
transitive allocator closure or full gate claimed. Next trace the use of
the selected key after the current-key store at 0x2cc4e77.
