# RE-008 / #3928 · CValidatorState borrowed MessagePack writer

Staking Slice B, bx_wcpz3wf6_agent-3. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bd5a52d1bd971a5a5efec950870626347c65f455`. Can the unregistered
validator state writer be reproduced including the allocation error path?
Changes cover this packet, fp-staking, registry pins and generated outputs.

## Observations

In ELF virtual addresses, 0x3d35f0e references validator_to_state and
0x3d35f26 calls the string writer. The call at 0x3d36009 reaches the
collector at 0x418c940, whose call at 0x418ccc2 reaches this body.
The .eh_frame entry at section offset 0x1ac400 spans 0x3c397b0..0x3c399df.

* Byte +11 selects a count of three via map (0x3d4f6d0) or array
  (0x3d50270). Only the named form writes the keys through 0x41c6110.
* Calls at 0x3c3985a and 0x3c398a8 pass Time and row offsets +0, +12.
  The byte at +24 is read before the last key. The 0xc2 OR at
  0x3c398ef selects the false/true marker. For these inputs 0x3d52310
  returns its low input byte unchanged at 0x3d52320.
* The output vector is reached through the first pointer in the encoder.
  At capacity, 0x3c39979 requests growth to max(8, twice the length).
  A nonzero low result byte yields the error payload 0x2600000003.
  A second capacity check after marker conversion can call 0x43bd910.

## Interpretation and limits

The field names agree with the [staking visitor](../../../src/node115-staking-field-visitors/src/lib.rs).
The MIT probe adapts the [snapshot packet](../RE-008-node115-whole-staking-proof/README.md)
writer interfaces. The timestamps model 12-byte locations. Their internal
semantics and the full row stride are open. The header, string and time
functions are opaque, with synthetic fixtures for order and failure checks.
The marker model covers only fixed markers. The grow failure matches Rust
TryReserveError conversion to an I/O error. Tests do not force allocator
failure. The raw write initializes reserved space before setting length.

With 16 codegen units the same-length build tested a dword against one
instead of a byte against zero. A single unit with an extra word-vector
reserve caller kept the generic growth ABI. Separate header, time and marker
call sites keep their arguments unspecialized. These are probe settings.
No transitive helper identity, unwind equality, full denominator or gate change.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12, pyelftools 0.33, rustc 1.95.0.
Two independent builds agreed. Three pytest checks include two Rust fixtures.
The verifier rejects all 559 single-byte changes, symbol substitutions,
literal corruption, the 16-unit build and five source variants.

```sh
p=research/work-items/RE-008-i3928-staking-validator-borrowed-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -q -p no:cacheprovider -s "$p/test_validator.py"
objdump -d -Mintel --start-address=0x3c397b0 --stop-address=0x3c399df artifacts/node/115/hl-node
```

Proof of change: One previously uncovered FDE, zero raw-equal, one
relocation-qualified, zero unmatched. [records.json](records.json) gives
509/559 raw and 499/499 non-relocation bytes equal. [body.bin](body.bin)
holds the unmodified STT_FUNC. Ten PLT32 calls and five PC32 references
have four-byte fields and addend -4. The verifier checks 11 distinct
bindings in both directions and compares each complete object literal
to node rodata. No jump table. The verifier adapts the retired writer
object reader and reuses the batch-1 node reader.

Runtime logs: [offline.log](offline.log) records comparison, controls and
fixture results. All node checks were static.
