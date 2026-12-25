# RE-010 #3920 HIP-3 pair and nested address sequence completion

Component dex-registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 3cab3f6b0b581eb53346f1fe2ff765db2f68aea0.

## Evidence

Change types: non-ui

Proof of change: sequence-edges stopped at a 346 versus 324 byte tuple
end. This independent comparison resolves the remaining five direct
calls across both end functions in the existing ThinLTO linked records
and checks all ten preplaced external edges including a tail free at
0x227e28c. The 346-byte build remains a negative result.

Static ELF VAs. The two successful header branches at 0x2292862 and
0x229288c store the same sentinel at stack +24. The value writer sees
signed negation overflow at 0x2299067, takes the jump at 0x2299070 and
passes the serializer to 0x2228ba0. Its inner sequence calls 0x227e1b0
which can append the array length then copy the staged payload. On
success the caller hands the original tuple to 0x22999e0. Overflow at
0x2299a01 selects success directly. No second tuple header is emitted.

Separately the generic non-sentinel tuple end takes a binary header
when count >=16 or a scanned byte has its high bit set. Otherwise it
writes an array header, including for empty payload. Header failure
skips the copy. These are properties of the compiled helper, with no
claim the HIP-3 pair reaches that generic fallback.

## Reproduce

From the repository root run
`python3 -B research/work-items/RE-007-node115-hip3-record-source/buffered-ends/check.py`.
Python 3.12.3 and Capstone 5.0.7. Static replay of the existing RE-002
thinlto-external-slots and rmp-encode linked Rust records, with their
original build provenance. No new build or captured execution.

## Results and limitations

Test results: [Offline replay](offline.log) includes seven complete
FDEs, input hashes for target ranges, linked bytes and all 24 operand
destinations. The two ends matched 607/622 already linked bytes and
622/622 after placing five rel32 operands with addend -4. Array and
binary header implementations matched all 640 already linked bytes.
No masks. All 28 entry and operand mutations failed equality.
These counts overlap registered dependencies. The static bindings
do not establish independent linker layout, dynamic implementation,
unwind or whole-ELF identity. No registration or gate requested.
Next compare the nested address loop using the observed text formatter.
