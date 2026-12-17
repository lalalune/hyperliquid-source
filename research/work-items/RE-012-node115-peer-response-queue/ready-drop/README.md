# RE-012 #3927 peer queue ready read cleanup

Node-runtime caller, transport rust-core drop glue. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 194f688eb895673cda5a78c7319b6177812d5d9e. Static only.

## Reproduce

From root with versions in offline.log (GNU objcopy and objdump 2.42)

    q=research/work-items/RE-012-node115-peer-response-queue/ready-drop
    t=$(mktemp -d)
    python3 -B "$q/check.py" "$t" >"$t/offline.log"
    for f in ReadyBody.hex ReadyHeader.hex offline.log results.json; do cmp "$q/$f" "$t/$f"; done
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui
Test results: Two rustc --edition=2021 -O --crate-type lib --emit=obj builds agreed on both sections and relocation tables. See results.json.
Proof of change: Both existing transport sections had 119/141 raw equal positions. The peer queue Rust model produces those same object bytes and resolves all six relocations each, giving 141/141 per complete FDE without masks.
Runtime logs: offline.log records the static command output, caller mutations, raw sections and wrong timer comparison. No captured execution.

At ELF VA 0x2b687a7 the poll returns through stack storage. The +1
sentinel bypasses this path. Otherwise tag +0x270 selects body (5)
at +0x2b0 or header (3) at +0x278. Each helper requires two suspended
tags, decrements a driver reference and calls 0x2abc7e0 on both normal
and unwind edges. The body path separately frees nonzero capacity and
clears +0x271. See the instruction bytes and FDE rows in offline.log.
Code file offsets are VA minus 4096.

## Implementation and comparison

The input concatenates sibling queue-timeout-drop/outer.rs and
receive-drop/read.rs unchanged. This reuses the independent generic
layout, with the timer symbol bound to the ready caller's callee.
Using cancellation's 0x2ca0790 instead fails both bodies. Each single
byte position was also perturbed and rejected. GOT slots and resume
PLT binding are checked against readelf and objdump. The hex files
contain placed compiler output only.

## Results and limitations

Controller candidates for replacement of node115-frame-read-2aaa0e0
and node115-frame-read-2aa8ca0 only, keeping transport and rust-core.
No additional covered interval or gate. The helper roles are inferred,
their internals and LSDA equivalence are outside the comparison. Next
trace the post-cleanup result through 0x26fe940.
