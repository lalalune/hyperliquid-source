# RE-011 #3918 Two-word inline precompile admission

Component evm, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2c805381113feb492106d1a1f7125d14f4204835. Scope is the decision
to issue a provider query in src/evm/src/fork_state.rs.

## Reproduce

From the root with the locked src/evm Cargo graph and offline toolchain
in offline.log, run

```sh
q=research/work-items/RE-011-i3918-precompile-routing/tuple-admission
bash "$q/replay.sh" >work/tuple.log && diff -u "$q/offline.log" work/tuple.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log apply only the tests/address_admission.rs change to base and run
`cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --test address_admission inline_tuple -- --nocapture`
capturing both streams. Timing and PID vary.

## Evidence

Change types: non-ui
Proof of change: 5376 mismatches on base, zero after in 18852 tuple dispatches per profile.
Test results: debug and release locked EVM tests passed.
Runtime logs: before.log and offline.log, only independent Rust executed.

The dispatcher-placement replay checks table relocations and FDEs.
offline.log retains selected ELF VA instructions and raw bytes.
Both callbacks gate on length and gas, then compare length against
31 and 63. At 0x38e07f9 the first callback checks each address prefix
as four bytes, three bytes and the low 40 bits of an unaligned load
at word offset 7. The second checks the same second word at 0x38e2fdc.
Its first word uses mask 0x454f90 selecting bytes 0..6 and 15,
combined with bytes 16..23 and 24..27 by zero comparisons. The
unsigned comparison and mask on rbp cover bytes 7..14. The dword
at offset 28 is byte-swapped at 0x38e3021.

Padding failures call 0x3898ab0 and 0x3898cd0. The referenced strings
at 0x79fb90 and 0x79fda0 identify (address,address) and (uint32,address).
Both helpers store tag zero on normal return, excluding the tag 12
success edge. The short and padding failure paths clear dil or cl
before 0x38e098b or 0x38e30b1 and reach overlapping stores forming
`Invalid input`. Assumes normal allocation and cleanup.

## Implementation and comparison

address_reads.rs decodes the index and address. Dispatch reuses the
existing address decoder twice for 0x0802. The provider receives the
unchanged input, including trailing bytes. The test varies every bit
in the pair, all short lengths, cap and gas boundaries, comparing
outcome and provider count against the observed payload ranges.

## Results and limitations

Semantic checks only. No compiled window, normalization, full helper
closure, whole ELF or gate claim. Next trace 0x080f after admission
through DEX selection and signed output encoding.
