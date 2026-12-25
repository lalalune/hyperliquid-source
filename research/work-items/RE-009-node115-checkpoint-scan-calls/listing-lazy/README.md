# RE-009 #3910 · Checkpoint listing backtrace state and panic location

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ba7c199a9e9ed6f7e350fc1a3aa2456e87d234c3. All coordinates are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: [Heap](../listing-frames/README.md) and
[stack](../listing-conversion/README.md) comparisons stopped at the
LazyLock edge. The emitted symbol is identical at all three PLT32 sites.
Node calls at 0x14cb861, 0x14cbcf1 and 0x14c5551 converge on
[0x1553950,0x1553a8c). The sibling front method is included for table
coverage only. This differs from the [100-byte Option drop](../../RE-002-i11389-anyhow-backtrace-drop/README.md).

The word at +32 branches at +19 for zero and +24 for two. Zero
and three traverse 56-byte entries via +125 and +77 respectively,
two returns without traversal. Other words reach +187, where the
60-byte diagnostic at 0x467148 is passed with immediate 121 and
Location at 0x63fe038. Its file relocation selects the compiler's
86-byte futex.rs path at 0x442e47, line 91 column 18. This identifies
an internal Once invariant. No claim of reachability from a bad filename.
LSDA 0x179d90 maps +77 to +253 and +125 to +212. Both cleanup
loops skip the failed element, call the same frame drop and converge
at +279 for capacity-dependent release. Their secondary failures
select action 1 at +310 and +247 respectively.

## Reproduce

Test results: Linux x86-64, Python 3.12.3, rustc 1.95.0 LLVM 22.1.2.
From root with offline Cargo cache use the [listing build](../listing-frames/build.sh)
and its locked dependencies, ThinLTO, two codegen units. Both compiler
emissions agreed using cached dependencies. Prior listing replays passed.

    set -eo pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-calls/listing-lazy
    d=$(mktemp -d work/listing3910.XXXXXXXX)
    bash "$q/../listing-frames/build.sh" "$d" | diff -u "$q/../listing-frames/offline.log" -
    python3 -B "$q/lazy.py" "$d"/{a,b}/listing | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Runtime logs: [offline.log](offline.log) preserves both streams and all
RELA fields. One FUNC/FDE, zero raw functions, one relocation-only,
zero unequal. 268/316 raw bytes, 268/268 outside twelve four-byte
PC32, GOTPCREL or PLT32 operands. All 316 agree after placement.
180 exception bytes agree including shared CIE, FDE 0x1050a1c and
44 LSDA bytes. 171 raw data bytes agree including path terminator
and zero pointer before relocation. Both resolved pointers agree.
496 code and metadata mutations, four placement shifts, 171 data
mutations, three shifts and a different file pointer rejected.

## Limits

Controller candidate 0x1553950 is shared rust-std. Deduplicate against
dependency coverage. Observed placements, no independent link, target
execution, registry change or gate request. Next compare the frame
drop at 0x1538cb0 including its indirect allocator calls.
