# RE-002 #11390 · The old Rayon result at 0x5641e30

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e558ef9e57044b574eaedf34351c5647cdc0fb97.
Foundation / rust-core. ELF addresses, exclusive ends.

The [cross-pool study](../RE-002-i11389-p15-rayon-execute-cross-triple/)
recovered the worker at 0x5663a50 but left its old-result drop open.
The [sysroot study](../RE-002-i11390-sysroot-dec25-w1/) recorded 439
and 470 bytes. This [model](app.rs) accounts for the full 352 bytes at
[0x5641e30, 0x5641f90). It compares only the compiler-generated
drop_in_place specialization.

## Which value is destroyed?

The [vendored worker](../../../src/net-utils/vendor/rayon-core-1.12.1/src/job.rs)
replaces an existing JobResult before signaling the latch. In the 407-byte
caller the closure starts at +0xa0. The instruction at 0x5663aab passes
the job base to the direct call at 0x5663aae. The stores at +99 overwrite
the first four words. The LSDA maps the call region [91,99) to +322,
which repeats the four stores. The old result occupies the first 160
bytes. The destructor receives the base, not the following closure.

The [replay](replay.py) compiles three constructors to observe the tags
in their first-word stores. None uses 0x8000000000000005, the returned
three-word tuple uses 0x8000000000000000 and a panic uses
0x8000000000000007. The worker loads the tuple tag at +62. In the
destructor the high-bit values for the five simple payloads skip the
owned buffer path. The panic path calls a virtual destructor at +158.
The LSDA routes an exception there to +299 for deallocation and resume.

## Why earlier layouts missed

The payload has an owned byte vector followed by another choice at
+24. The latter can own two vectors of 72-byte rows, a pair of
containers or a 0x1830-byte allocation. The pair follows the
[registered 96-byte row model](../RE-001-node115-foundation-l1pair-drop-variants/).
The unused words preserve extent. The actual application types and
original source order are unknown.

| Controlled change | Observed outcome |
| --- | --- |
| Move the owning variant last | 359 bytes, an extra comparison before the capacity check |
| Use 64-byte elements | 344 bytes |
| Shrink the allocation to 0x1820 | 352 bytes, identical unwind records, only byte +282 differs |

Two clean builds yield 332/352 raw agreement and 324/324 fixed bytes.
The five GOT fields address the sized allocator at 0x64df4a0. The
tail jump binds to the separately registered pair at 0x5644040.
The resume call uses PLT 0x63f0a50 and dynamic slot 0x64ee178.
Each four-byte field is destination plus addend minus field address.
All 352 placed bytes agree, with zero masked, normalized-only or
unmatched bytes. CIE, CFA, personality, LSDA and all three call-site
records agree.

The model's pair helper compiles to 60 bytes versus 362 in the node.
Its internal calls are outside this comparison. The verifier checks
the observed target against its existing registration. There is no
new caller or helper credit, link prediction or gate change.

## Reproduction

Run from the repository root with Python 3.14.5, rustc 1.95.0 and
the x86_64-unknown-linux-gnu target. Tested on macOS arm64.
The pinned allocator shim comes from the sysroot study. Both LLVM
inlining thresholds are 90. The probes and node never execute.
See [records](records.json) and [output](offline.log).

```sh
p=research/work-items/RE-002-i11390-job-result-drop
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_job_result_drop_115.py
```
