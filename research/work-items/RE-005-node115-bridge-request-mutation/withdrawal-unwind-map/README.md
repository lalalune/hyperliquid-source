# RE-005 #3917 bridge withdrawal exception routes

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 641f18d0165dc3b0c2f46f4453835613056f0dc2. Static only.

## Reproduce

From repository root with versions and flags in trace.log:

```sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-unwind-map
python3 "$q/replay.py" | diff - "$q/trace.log"
```

## Evidence

Change types: non-ui

Test results: Two locked offline src/bridge release builds with the existing
RE-011-node115-bridge-identity-batch-1 Rust probe passed. make doctor passed.
Base make catalogue-check failed in byte_progress.py:390 with
"Comparison evidence must be hash-pinned" before this packet was added.

Proof of change: The earlier 403-byte code comparison did not compare
exception routing. From the authenticated caller at ELF VA 0x2c3f2c6
through slot 0x64e7ba8 to [0x44d83f0,0x44d8583), the probe now matches
the five call-site ranges. In particular 0x44d8509 (Result unwrap failure)
lands at 0x44d8568, saving the exception and calling the error drop
0x44e0810 with rsp+64 before resuming via 0x63f0a50. If the drop at
0x44d8570 unwinds, action 1 selects 0x44d857d (panic_in_cleanup via
0x64df4c0). Neither balance panic at 0x44d8524 nor Once at 0x44d855d
enters this cleanup. This distinguishes error ownership on these edges.

Runtime logs: trace.log includes raw object and target records. Both builds
match 40/40 LSDA bytes at 0x33c1e8 including padding. CIE and FDE match
92/92 after placement. Resolve three PC32 fields (personality reference,
text, LSDA), rebase the backward CIE distance and reduce the object FDE
length by four trailing DW_CFA_nop bytes. No other masks. The personality
slot resolves by RELATIVE to 0x5cad7b0. Changing the landing, action,
LSDA pointer or CFA instruction fails in both builds.

## Limits

No new text registration or gate. Link placement is supplied. Personality
implementation, destructor effects and runtime rollback remain open.
Next follow the Once callback through its own exception table.
