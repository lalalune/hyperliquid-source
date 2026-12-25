# RE-002 #11387 · Distinguish bucket capacity overflow and allocation failure

Foundation dependency analysis on Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 01ff3d52ef53869b37c1d87f747f74cd49b28025. Only this packet changes.

## Evidence

The [growth comparison](../parking-bucket-growth/README.md) previously
stopped at 0x64df498. [Offline log](offline.log) replays that chain
and follows the error discriminator at ELF VA 0x141e268. The size
overflow arm of finish_grow stores zero at result +8. The null
allocator arm stores alignment 64 there and byte size at +16.
grow_amortized returns these words in rax and rdx on failure.
grow_one passes them to handle_error in rdi and rsi. Zero rdi
calls capacity_overflow. Nonzero calls handle_alloc_error, which
swaps the arguments for the allocator handler. Its second swap
restores alignment first for rust_oom.

## Implementation and comparison

Complete target FDEs against saved Rust 1.95.0 ThinLTO probe objects,
per release and allocator. Signed S-4-P, no masks. Nine real fields
include seven GOTPCREL calls and two PC32 data addresses. The
independent linked probes also resolve all seven calls by symbol.

| VA | Symbol | Raw equal | Placed |
|---|---|---:|---:|
| 0x141e264 | handle_error | 13/21 | 21/21 |
| 0x141e280 | capacity_overflow | 17/29 | 29/29 |
| 0x1680e80 | panic_fmt | 40/44 | 44/44 |
| 0x141e251 | handle_alloc_error | 15/19 | 19/19 |
| 0x5c827a0 | __rust_alloc_error_handler | 16/19 | 19/19 |
| 0x5c9af00 | rust_oom | 23/26 | 26/26 |

Zero raw, six placed, zero unmatched per configuration. First and last
byte and field flips reject. The literal at 0x456d73 is exactly 17
bytes despite immediate 35. The 24-byte location at 0x63f3cf0 has
line 28 column 5. The object's R_X86_64_64 path reference corresponds
to a target RELATIVE addend 0x44a7ae. All 80 path bytes match the
rustc revision and alloc raw_vec path. Shifting each data read one
byte rejects. [Second build](second-data.log) moved the path by
-0x52 in both 0.9.12 probes. Its contents and location bytes agree.

## Reproduce

Use the two fresh build directories and prerequisites from the growth
packet, including the original upstream licenses. Static only from
repository root. Compare logs ignoring compiler symbol suffixes and
the separately checked probe path address only.

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-growth-errors
for n in d e; do
  python3 -B "$q/compare.py" work/table87$n >work/err87$n
done
for f in work/err87d work/err87e "$q/offline.log"; do
  sed -E 's/17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?/HASH/g; /^probe data /s/ 0x[0-9a-f]+$/ PATH_VA/' "$f" >work/error.check
  if [ "$f" = work/err87d ]; then cp work/error.check work/error.ref; fi
  cmp work/error.check work/error.ref
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Both parking_lot_core 0.9.10 and 0.9.12, with system or jemalloc,
share the failure machinery. No release selection, new registry
credit or gate. Calls reach rust_begin_unwind and the short backtrace
wrapper at 0x5c826c0 and 0x5c78370. Their bodies and subsequent hooks
remain outside this packet. Next isolate the constructor's one-byte
extent difference under alternative codegen partitioning.
