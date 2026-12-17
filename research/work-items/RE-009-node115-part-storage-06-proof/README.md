# RE-009 #3910 checkpoint discovery at the metadata path cutoff

Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent 2f595b75da23335a110a9ba310425353710f28f2. Worker part-storage-06.

## Evidence

Change types: non-ui

Proof of change: The new metadata_boundary.rs regression exercises eight real scanner
calls. Prior checkpoint-probes evidence covered repeated lookups and link
fixtures. This extends the link interpretation through both path adapters to
the imported filesystem calls and challenges it at the exact byte cutoff.
The existing Rust behavior passed without a production change.

Observed in trace.txt (ELF virtual addresses, no masks). The 2960-byte
scan FDE calls 1500a60 once and 1500d20 at two sites. Both predicates
resolve both probes via slot 64e0930 to 5c9c810. The unsigned branch at
5c9c82d takes lengths above 383 to 5c78cd0 with callback 5cad670.
The short path appends zero and compares the found index with the supplied
length. A mismatch writes tag 2. On the long route 141e960 records the
zero index at +24 with the allocation length as first word. Only the
INT64_MIN success sentinel overflows NEG, falling through JNO to the
callback. The other arm writes the same tag 2 and error pointer 64c2fb8.

Both normal routes pass -100 and zero flags to 5c9f780, which forwards
flags in EDX to statx. The mode word at buffer +28 is widened to result
+56, corresponding to rsp+0x48 for the second probe. Tag 3 selects stat64
on either route. The predicates mask with 0xf000 and compare with 0x4000
and 0x8000 respectively.

Inference under the Linux ABI and ordinary successful allocations is that
both routes follow the final link. A first-probe interior NUL fails before
the second probe or cache read. Repeated separators vary byte count while
keeping targets fixed. At 383 and 384 bytes the outer directory link and
marker file link admit height 42, a marker resolving to a directory fails,
and a NUL followed by x after a valid outer path yields Missing with zero
initializations. Use a short UTF-8 temporary directory such as /tmp.

lib.rs composes predicate.rs with the local startup-admission crate for
listing and the base build_mode and limited_display source modules for
cache and diagnostics. No dependencies changed. The catalogue already
covers the two predicates and both diagnostic FDEs. No seed items were
present. The scan at 4468e30 remains unregistered. Selected edges and
complete FDE decoding do not establish a compiler match, all vector search
paths, concurrent behavior, syscall availability or snapshot compatibility.
No captured code ran. No new registration or gate credit.

Test results: 13 passed per profile. Five independent one-bit mutations of
in-memory target bytes rejected. The crate-wide cargo +1.95.0 fmt
--manifest-path src/node115-checkpoint-discovery/Cargo.toml --check
reported existing differences including limited_display.rs, lib.rs and
discovery.rs line 249. An initial edit to discovery.rs failed make verify due to a pinned digest. Restored it and isolated the test in metadata_boundary.rs, which passes rustfmt.

Runtime logs: trace.txt and tests.txt. Replay from the repository root on
Linux AMD64 with Capstone 5.0.7, pyelftools 0.32 and Rust 1.95.0.

```sh
set -e
p=research/work-items/RE-009-node115-part-storage-06-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/storage06.trace
diff -u "$p/trace.txt" work/storage06.trace
export CARGO_TARGET_DIR=$PWD/work/storage06
rustc +1.95.0 -V
for profile in '' --release; do
    cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-checkpoint-discovery/Cargo.toml $profile -- --test-threads=1
done
```
