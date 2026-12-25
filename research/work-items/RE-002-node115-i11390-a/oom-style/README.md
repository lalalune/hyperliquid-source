# RE-002 #11390 · Backtrace selection and nested allocation failure

Foundation, rust-std and rust-alloc. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision df4231c5bc08d510195c616ebae483a6415111bf. ELF VAs.

## Evidence

Change types: non-ui

Test results: Repeat from repository root on Linux x86-64 with Python 3.12,
pyelftools 0.33, Capstone 5.0.7, GNU ar 2.42 and rustc 1.95.0
(59807616e, LLVM 22.1.2). Uses existing MIT OR Apache-2.0 libstd and
RE-002-node115-thinlto-std-vendor-census objects. No fresh sysroot build.

    set -eo pipefail
    d=research/work-items/RE-002-node115-i11390-a/oom-style
    mkdir -p work
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log includes complete raw and target bodies, symbol
roles, instructions, relocation parameters, LSDA call sites and synthetic
cases. No environment values read by the analysis. No target execution.
Replays oom-hook and its transitive local synthetic Rust probe.

Proof of change: The previous hook comparison left four style inputs open.
A nonempty setting can itself trigger the recursion diagnostic. On cache
miss 0x5c9af90 calls 0x5c81950 with an immediate-built RUST_BACKTRACE key.
The lookup holds an environment read lock while copying the value.
For positive strlen at 0x5c8199e the length survives in R14. If allocation
returns null, 0x5c819b8 branches to 0x5c81a35. EDI becomes one, RSI gets
the length, and 0x64df498 resolves to 0x141e264. This reaches the nonzero
alignment branch proven in vec-error. With the default hook still selected
and no intervening reset, the exchange sees one and skips acquiring the
backtrace lock again. The outer hook acquired it before asking for style.
If the error call unwinds, [0x5c81a35,0x5c81a43) lands at 0x5c81a45
and releases the read lock. Normal returns release it at 0x5c819f3.

## Implementation and comparison

ThinLTO style [0x5c9af30,0x5c9b02c) gives 235/252 raw, 252/252 placed.
Lookup [0x5c81950,0x5c81a7f) gives 249/303 raw, 303/303 placed.
No masks. S+A-P uses -4 except lookup +54 with +4 for ENV_LOCK+8.
The published lookup still has a shim reference at +94. Skip that
reference only when pairing symbol roles, compare every ThinLTO byte.
The published 314-byte style extent also fails direct comparison.
Reject single-byte corruption, the base lock byte, the wrong error slot
and an identity style table.

| Synthetic input | Cached byte on successful exchange | Hook index | Destination |
|---|---:|---:|---|
| Other present value including empty | 1 | 0 | 0x5c9ae44 |
| Exact full | 2 | 1 | 0x5c9ae78 |
| Missing or exact 0 | 3 | 2 | 0x5c9aeac |

The missing sentinel is 2^63. Empty has zero length and pointer one.
The fast path subtracts one modulo 256 and accepts results below three.
After a lost zero-to-value compare-exchange, 0x02010003 maps observed
1..3 to the same indices. Values above three yield index 3, jumping
straight to unlock at 0x5c9aecd. Zero is a table boundary control,
unreachable as a failed strong comparison against zero. All 256 byte
values and ten synthetic lookup cases checked by static projection.
No invalid cache state or actual race asserted.

## Results and limitations

No additional registered text or data claimed. No gate. The import
implementations, contention helpers, actual lock interleavings and
whole-node identity remain unverified. Next check the wake predicate
and both lock helpers at 0x5c844a0 and 0x5c847a0.
