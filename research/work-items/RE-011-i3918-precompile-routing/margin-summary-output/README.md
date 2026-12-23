# RE-011 #3918 Margin summary selection and output at 0x080f

Component evm, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d032b0fd2b33daa7382533c73e57dfc624779fd9. This extends the
tuple-admission result to a typed address_reads.rs adapter.

## Reproduce

From the root on Linux x86-64 with Python 3, binutils and the locked
src/evm Cargo dependencies, run

```sh
q=research/work-items/RE-011-i3918-precompile-routing/margin-summary-output
bash "$q/replay.sh" >work/margin.log && diff -u "$q/offline.log" work/margin.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log add only tests/margin_summary.rs to the base crate and run
`cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --test margin_summary`
capturing both streams.

## Evidence

Change types: non-ui
Proof of change: missing typed entry on base, now 268 output comparisons and 8 ordering controls per profile.
Test results: offline locked debug and release EVM tests in offline.log.
Runtime logs: before.log and offline.log. Only independent Rust ran.

The log records FDEs, relative relocations, versions and selected
instructions with raw bytes at ELF VAs. edges.py uses the section
header to translate VAs to file offsets (subtract 0x1000 in .text).
An initial probe using VA as offset failed the opcode assertion.
The replay checks two direct calls and one RIP-relative slot, then
flips one displacement bit per call in memory and requires rejection.

At 0x38e30d3 the decoded u32 indexes a vector. Out of range routes
tag 0x156 to 0x46de430 before output charging. The row stride is
0x510. The call at 0x38e3146 passes row+0x60 and a 20-byte key.
0x4716be0 returns null for an empty collection, compares all 20
bytes at singleton offset 0x80 and uses a 0x98 stride for hits.
The multiple-entry path delegates the index search and bounds checks
the result. At 0x38e3159 null selects 0x64fda80 after initialization.
The summary call through 0x64e6d20 resolves to 0x3beb980.
Its four qwords at rsp+0x10 through +0x28 become big-endian tails
at output offsets 24, 56, 88 and 120. Arithmetic shifts by 63
supply padding for the outer two words. Inner padding is zero.
The second gas check adds 0x1468 to 33 times input length.

## Implementation and comparison

src/evm/src/address_reads.rs reuses encoded_read. The typed adapter
selects a DEX and account or fallback, then packs the four values.
src/evm/tests/margin_summary.rs independently models the stores by
offset and shifts, walking every bit in each lane plus zero, signed
maximum and all ones. Checks cover malformed input, maximum index,
equal-to-count index, missing account, trailing input, cap and both
gas phases including state access before output exhaustion.

## Results and limitations

Names and state roles are inferred. Assumes stable slices and normal
helper returns. Caller supplies lookup, initialized fallback, summary
arithmetic and error formatting. Generic provider wiring remains open.
No compiled comparison, masks, whole-ELF closure, registration or gate.
Next resolve the summary helper's empty-account path at 0x3beb980.
