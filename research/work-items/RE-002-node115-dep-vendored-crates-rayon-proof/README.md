# RE-002 #3929 · Rayon indexed right jobs on node #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`. All code and data addresses
below are unre-based ELF VAs. Which native jobs connect rayon-core's inline
dispatch to Rayon's indexed producer/consumer split?

## Observations

The vendor inventory and build provenance packets agree on eight files, first
vendor marker at file offset 0x430896 and no path version. Scanning .rodata and
joining exact path starts to R_X86_64_RELATIVE addends gives 55 location
records at 18 distinct coordinates. [Offline output](offline.txt) includes
the candidate expressions at those coordinates and the full comparison bytes.
The earlier RE-002-node115-rayon-link pool comparison uses rayon 1.10.0 and
rayon-core 1.12.1. Its scheduler windows don't establish these three jobs.

The local 1.10.0 candidate in src/node115-risk-spot-keyed-refresh/vendor
reports VCS 7543ed40c9a017dee32b3dc72b3ae819820e8366. All 125 recorded file
hashes verify and its declared package checksum agrees with that probe lock.
The 1.12.1 candidate in src/net-utils/vendor reports VCS
7df6d5b8493a5fdb257565cab26dacdfe08ec8aa. Only job.rs is independently
pinned here for core. Both upstream crates retain MIT/Apache-2.0 terms.
No archive was re-fetched. No coordinate requires a fork. Unobserved edits,
other releases with identical sites, the private Cargo graph and build flags
remain unresolved.

| Entry | EDX=1 call | EDX=0 call | Helper | Cleanup |
|---|---|---|---|---|
| 0x35c5730 | 0x35c8b8d | 0x3b86b8f | 0x3ec1b80 | 0x36d5b50 |
| 0x35c57e0 | 0x35ca00e | 0x3b87f9f | 0x3ebdd10 | 0x36d45c0 |
| 0x35c5ba0 | 0x35c9042 | 0x3b8704f | 0x3ec1350 | 0x36d9c30 |

For these 15 functions the verifier checks indexed extents against the actual
.eh_frame pcrel sdata4 start and range. It decodes each caller from entry
through the direct call, checking the immediately preceding flag assignment.
Each 175-byte body tests the first job word and branches to +0x74 on zero.
Otherwise it subtracts the pointee of word 1 from that of word 0 and branches
on borrow to +0x83. The two cold paths load locations 0x6465560
(rayon-core job.rs 102:32) and 0x6468de8 (Rayon plumbing/mod.rs 427:25).
The GOT destinations load the corresponding unwrap and subtraction panic
messages. The normal path zero-extends DL, calls the helper at +0x54 and
cleans up at +0x64. The out-of-line path at +0x92 also calls that cleanup.
Each helper halves RSI and references slice/mod.rs 843:40 and
iter/collect/consumer.rs 97:13, the slice split and consumer index guard.

## Inference and comparison

This fits StackJob::run_inline forwarding the injected flag through
join_context's call_b to bridge_producer_consumer's right closure, passing
len minus mid and the migration bit. The flag alone does not prove stealing.
The MIT Rust probe models the observed 64-byte prefix and opaque tail with
stand-in types. Helper and cleanup signatures are hypotheses. It compiles
only to an object, leaving the two opaque operations external.

Rust 1.95.0 with checked arithmetic emits 172 bytes. The probe loads captures
before subtraction and uses different registers. The target checks subtraction
earlier. From the first helper call to end (probe +81, target +84 decimal),
58/91 bytes agree raw for each pair. The 55 bytes outside relocation fields
all agree. Mask only four bytes at each probe .rela.text.run offset
82, 98, 116, 122, 131, 137, 154, 162, 168 and the corresponding target
offsets three bytes later. These cover seven calls and two location LEAs.
The three targets agree over all 139 remaining bytes with that same mask.
No internal branch is masked. The mutation reverses JB to JAE at 0x35c574c
after authentication and must fail the CFG check.

Zero whole Rust matches, raw or normalized. No registerable whole window
or gate change. Next recover the concrete producer and result drop types
from the different helper/cleanup pairs and replay the full specialization.
Neither LSDA routing nor transitive callees, layout, global linkage or
runtime behavior are proved.

## Evidence

- Change types: non-ui, static reconstruction.
- Test results: Python 3.12.3, Capstone 5.0.7 x86-64 detail mode,
  pyelftools 0.32, rustc 1.95.0 (59807616e), LLVM 22.1.2.
- Proof of change: six call edges into three previously unlisted jobs,
  guarded arithmetic, helper split coordinates and distinct cleanup pairs.
- Runtime logs: [offline replay](offline.txt). No captured code executed.

From repository root with the #115 index (make fde-index if absent):

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-rayon-proof
python3 "$p/verify.py" > work/rayon-replay.txt
cmp "$p/offline.txt" work/rayon-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier runs `rustc +1.95.0 -O -C overflow-checks=yes --emit=obj -o <temporary>/probe.o <packet>/probe.rs`
under work/. No Cargo build or target execution is required.
