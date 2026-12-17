# RE-001 #3906 foundation 39 — which EMA calls own cleanup?

Linux AMD64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source snapshot 8d937f7e7fdb51b859b17a612e625be1f04f3457. Addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The earlier RE-008-node115-latency-ema-projection/collector-hits
comparison left unwinding open. This replay follows the new Rust fixture
through project_rows and gather to the linked Vec specialization and
independently looks up both FDEs via .eh_frame_hdr. The builder calls
0x5b80ea0 at 0x4d55b90. Its collector ends at 0x5b810ce exclusive.
The #115 FDE at 0x13c12f4 points to 0x3f89a8. All 63 bytes of frame
instructions including padding and all 27 bytes of the exception table
agree directly. CIE comparison excludes the indirect personality displacement.
FDE addresses are decoded separately. No new .text bytes claimed.

Observed call-site ranges relative to collector start, end exclusive,
with action zero throughout

| Range | Landing | Calls |
|---|---|---|
| [0,304) | none | initial traversal, lookup and allocation |
| [304,335) | +521 | subsequent traversal and lookup |
| [382,409) | +519 | reserve |
| [409,558) | none | error handler, sized free and resume |

The gap contains no call. At +519 a jump reaches +521. The handler saves
RAX, skips the indirect call if [rsp] is zero, otherwise passes [rsp+8],
[rsp] shifted left five and zero through slot 0x64df4a0, then resumes
with the saved value. The Rust comparison supports interpreting this as
freeing capacity times 32 bytes on exceptional exit after the first hit.
The reserve route shares that cleanup. The first lookup has no such pad.
The earlier closure comparison and the observed branch at 0x5a328e4
motivate the negative denominator fixture. The crate returns Err and
the existing hits probe unwraps it. Only that independent build was run.

Runtime logs: offline.log includes the ten calls, linked symbol checks,
target disassembly and two corrupted copies of the actual LSDA. Zeroing
a landing changes two routes. Shortening the protected interval by one
loses the final byte of the lookup call. Raw linked text matches 522/558.
Only the final four displacement bytes at each logged call are recomputed
as destination or slot minus next PC. All 558 then agree. No masks.

Test results: Run from root with cached locked collector-growth dependencies,
Python 3.12, GNU objdump 2.42 and versions in offline.log.

~~~sh
p=research/work-items/RE-001-node115-part-foundation-39-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-latency-ema-projection/Cargo.toml --target-dir work/p39/tests
python3 -B "$p/verify.py" | diff - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

23 crate tests passed. Six valid cases and six final-key failures cover
the first hit and both sides of the first two growth boundaries.

## Scope and limits

lib.rs supplies Trackers and row projection. The fixture uses the existing
collector-growth dependency graph with default features off and tikv-jemallocator
0.6.0. The crate tests also exercise line.rs and number.rs with local
checkpoint-clock-text and vendored zmij. The key_input.rs and release.rs
ABI probes are separate from this path. No source or registry changes.
The 558-byte rust-alloc candidate duplicates collector-hits. The separate
141-byte producer candidate belongs to collector-linked. Neither gains
a second window. No inference of personality identity, actual #115 panic
policy, allocator internals, observed frees or gate completion. Next check
the caller's exceptional edge for ownership transfer out of this collector.
