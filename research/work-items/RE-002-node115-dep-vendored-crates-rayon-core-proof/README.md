# RE-002 #3929 · Rayon stack job injection in node #115

Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`. Static analysis only.

## Observations

[Offline output](offline.log) lists 357 RIP-relative address loads in 339
FDEs referring to 274 callback FDE starts. Each callback has one JE (272)
or JO (2) to a 13-byte location load and indirect call. The two JO sites
follow NEG RSI at jobs 0x565dd80 and 0x56696e0, testing the signed minimum
sentinel. A JE-only hypothesis failed there. The four job.rs line 119 column
46 records have 63, 87, 118 and 6 references. All calls use 0x64df830,
RELATIVE to the catalogue's core Option unwrap_failed at 0x1680c10.

188 distinct callbacks each have one address load into RSI followed by
one or two MOV/LEA argument setups and a direct call to 0x5bbfe20
(Crossbeam Injector push). Independently, exactly these callbacks contain
the injected-worker assertion with the 54-byte message, registry.rs
location and panic call resolving to 0x1680e60. 94 use 521:21 and 94
use 546:17. These correspond to in_worker_cold and in_worker_cross
in the reference. Zero in the last two columns means the respective
pattern was absent. The other 169 loads establish references only.
The scan checks the actual PC-relative FDE start, range and CIE pointer,
full linear decoding and local branch edges. It does not cover arbitrary
indirect references, prove all blocks reachable or model exception flow.

### One previously unregistered caller and callback

At 0x4f09cd0 (478 bytes), the caller passes 0x5669040 (276 bytes) and
RSP+0x18 to the injector. Its stores at RSP+0xb8 and +0xc0 correspond
to job offsets +0xa0 and +0xa8. The executor clears +0xa8 before testing
the old pointer, reads through +0x450 on the success path, calls
0x5641e30, writes the result at offset zero and passes the +0xa0 word
to 0x565be80 (LatchRef set). The caller passes that same slot to
0x5bc0b40 (wait_and_reset), then reads RSP+0x18. A separate branch
calls 0x5bbebc0 (resume_unwinding). This supports a borrowed latch and
one-shot closure. The captured type, +0x450 field meaning, helper
0x5641e30 semantics and surrounding private operation remain unresolved.
The catalogue had starts for 146 of the 274 jobs at this base. Neither
example start was among registered windows. These are follow-up candidates
only. No whole new FDE or additional coverage credit is requested.

## Provenance and limits

The vendor inventory's five unversioned paths and build provenance's
0x430924 first directory offset and five occurrences agree with the ELF.
There are 53 RELATIVE-backed path/length/line/column records with 24
distinct coordinates. The inventory lists no rayon-core fork. A private
patch remains possible. The local src/net-utils manifest pins and patches
rayon-core to vendor/rayon-core-1.12.1, whose VCS metadata names
7df6d5b8493a5fdb257565cab26dacdfe08ec8aa. The prior
[Rayon link probe](../RE-002-node115-rayon-link/probe/Cargo.lock)
pins 1.12.1 with checksum
`1465873a3dfdaa8ae7cb14b4383657caab0b3e8a0aa9ae8e04b044854c8dfce2`.
Its 33,280-byte linked image agrees verbatim at 0x5bbbb60. The catalogue
also labels wait_and_reset with a 1.13.0 reference. These are compatible
reference builds. The original lock, feature graph, compiler flags and
fork identity remain unknown.

[Verifier](verify.py) pins the local job, registry and unwind file hashes.
It compiles the MIT OR Apache-2.0 StackJob and JobResult items with
original line numbers, unwind.rs and an independent atomic latch probe.
Upstream licenses remain in src/net-utils/vendor/rayon-core-1.12.1.
The probe uses rustc +1.95.0 --crate-type lib --edition 2021 -O --emit=obj
probe.rs. No Cargo graph is assumed. It checks the compiler's location
and symbol, then places PC32 and GOTPCREL fields with addend -4 at each
site. All 13 bytes agree without masks. The location choice comes from
the target and the GOT slot is fixed across sites. Only five opcode bytes
are independent of placement. The probe's shorter source path, latch,
closure and remaining relocations are outside this comparison. One bit
flipped in each byte of each target pair causes 3,562 rejections after
the digest check.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed during baseline inspection.
Doctor reported exact_rebuild_ready false. Boat's later sync failed on
an unrelated missing owners.tsv.gz LFS object. No sync files are included.
Run from the checkout root with work/index/node-115-fde.tsv present.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-rayon-core-proof
python3 "$p/verify.py" >work/rayon-check.log
cmp "$p/offline.log" work/rayon-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
