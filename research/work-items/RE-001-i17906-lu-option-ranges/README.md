# RE-001 #17906 · Option leaf range checks

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui
Proof of change: The two exact tests failed while evaluating partial copies of the ELF and range readers. The bin cleanup overlap control changed the pinned packet, so its identity rejection prevented a comparison with the neighbouring exhibit.
Test results: Both suites passed all 24 applicable tests with the artifact. The two absent-artifact tests passed separately. The positive packet checks include 21 HPA/secondary checks and 32 bin cleanup checks and controls.
Runtime logs: [offline.log](offline.log) retains the revision, checks and command summaries.

Each test now calls the live verifier. Its scratch ELF has one file-backed
PT_LOAD, spanning the final byte at file offset 0x10fff. Removing that byte
makes the span invalid. The first VA beyond the segment gives no mapping.
Explicit Boolean start or end fields in cleanup claims raise before an
interval is appended. Bare Boolean pairs still yield no interval.

For the pinned bin cleanup range, moving the end into another function is
retained as an identity control. With the original exhibit restored, a
synthetic prior starting exactly at the end passes. Moving it back by one
byte rejects the exact intersecting range and names the prior. No evidence
bytes or implementation ownership changed.

Run from the repository root.

```bash
t=$(mktemp -d)
mkdir -p "$t/tests" "$t/tools"
for k in opt_hpa_sec_leaves opt_leaves_bin_cleanup; do
    python3 -B -m unittest discover -s tests -p "test_node115_lu_$k*.py" -v
    cp "tests/test_node115_lu_${k}_identity.py" "$t/tests/"
    cp "tools/node115_lu_${k}.py" "$t/tools/"
    (cd "$t/tests" && python3 -B -m unittest -v "test_node115_lu_${k}_identity.IdentityTests.test_main_fails_closed_without_binary")
done
```
