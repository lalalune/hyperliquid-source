# RE-011 #3918 selected rows for paired 0x0808 prices

Component evm. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference e4c86e43c865d6e347115b7055c6d019213b6a78.

## Reproduce

At this packet commit from repository root with the logged tools,
Capstone and the locked offline dependencies in src/evm/Cargo.lock

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-pair-selected-rows
bash "$q/replay.sh" >work/selected.log && diff -u "$q/offline.log" work/selected.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log copy this packet to the same path at the reference and
run bash "$q/check.sh". The debug assertion stops the baseline, with
a variable panic PID. No captured execution.

## Evidence

Change types: non-ui
Test results: 36 EVM tests per debug and release build plus prior admission, routing, context, rejection and complement streams. Standalone test imports can warn about unused helpers.
Proof of change: src/evm/src/precompiles.rs uses selected membership and spot reads for paired pricing and complements. src/evm/tests/spot_dense.rs checks missing selected inputs, non-singleton fallback and truncation.
Runtime logs: before.log has 80000 mismatches. offline.log has zero per build, source hashes, input hashes, ELF VA bytes, FDE and relocation evidence. Shared catalogue check returned 2 for README.md.

## Observations and interpretation

0x3c11754 calls 0x3c4a9b0 with the advanced state. At 0x3c4ab2c
and 0x3c4ab46 two calls to 0x469f430 precede the first result test
at 0x3c4ab4b. Their member pointers differ by 32. Each token at
member+24 indexes the array at inner+32 after a bound at inner+40.
Stride 344, count at +96 and singleton pointer at +88 agree with
the forward resolver. A non-singleton jumps to 0x469f4d8. Conversion
through 0x64e4ee8 to 0x3c06980 independently selects the other
membership after reading a spot at stride 32. See ../spot-paired-price
for aggregation and ../spot-complement for status bytes.

PriceRows separates missing capture bytes from a readable non-singleton.
Both snapshot interfaces require selected books, including the decoded
slice interface which previously fell back for a missing peer. The
standalone logical SpotReadState retains its fallback policy. The
snapshot adapter still rejects overflowing token slice sizes.

vectors.py validates both calls and field operands then uses the
target-derived 20000-case arithmetic stream. Each case tests direct
and encoded IDs through decoded books and context books. This stress
fixture deliberately overstates both lengths to 4096 (overlapping
logical extents) and omits an unrelated singleton payload. It tests
access dependencies only. Separate non-overlapping Rust fixtures
relocate one array to the end of the image at a time. Both IDs
succeed with the final selected qword intact and fail one byte short.

## Limits

This models accessible snapshot fields. It does not reproduce panic,
allocation, cleanup or all native error ordering. Dense map projections
still assume consistent hash indices. No compiled comparison, masks,
placement registration or gate claimed. Next trace candidate selection
in the native reverse map probe at 0x3ed2180.
