# RE-005 #3917 bridge withdrawal error stores

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c74ce938d3987d88092069f8cb6011c4940a1a84. Static observations and
independent Rust behavior for initialized synthetic buffers only.

## Reproduce

From repository root with Python, Capstone, GNU readelf and Rust versions
in trace.log, using the existing src/bridge/Cargo.lock:

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-error-stores
python3 -B "$q/replay.py" | diff - "$q/trace.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: WithdrawalLookupError in src/bridge/src/state.rs previously
exposed the tag and logical payload only. write_result now projects the
different write footprints into caller storage. ELF VAs and FDEs in trace.log.
0x44d7b21 retains output RDI in RBX. The unsigned rejection at 0x44d7b50
writes 0x154 plus RBP at +8. The request miss at 0x44d7d90 writes just
0x94. Both reach 0x44d7d95. The helper failure instead propagates all
112 bytes including overlapping positions 96 and 97. The sibling
withdrawal-entry replay verifies the slot, branch and full copy provenance.

Test results: Debug and release each agree on 1120/1120 bytes including
two distinct prior buffers. Three store mutations fail in addition to the
five inherited controls. Debug withdrawal_entry and withdrawal_lookup also
passed. Base catalogue-check failed in byte_progress.py:390 on unpinned
comparison evidence. No catalogue edits.

Runtime logs: trace.log records offline target instructions and Rust outputs.
No target execution, compiler identity claim, masks, registration or gate.
The empty collection miss is supplied as a path condition. Next resolve
the helper writes before forwarding without assuming zero padding.
