# RE-011 #3918 inline address admission before provider access

Component evm, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Does the fork_state
dispatcher call state for short or noncanonical single-address words?

## Reproduce

From the repository root with the locked local dependencies and tools
listed in offline.log, run the following static and Rust-only checks.

```sh
q=research/work-items/RE-011-i3918-precompile-routing/address-word-admission
bash "$q/replay.sh" >work/address.log && diff -u "$q/offline.log" work/address.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log use only the new test on the base and run
`cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --test address_admission -- --nocapture`
with both streams captured. PID and time vary.

## Evidence

Change types: non-ui
Test results: 200 EVM tests per profile including the separately repeated admission test. Debug and release passed.
Proof of change: 4096 wrong outcomes or provider counts on the base, zero after in 18888 dispatches per profile.
Runtime logs: before.log and offline.log. Only the independent Rust ran.

The sibling dispatcher-placement replay checks the address table,
RELATIVE addends and FDE ranges. The four rows in offline.log give
suffix, slot and half-open ELF VA extent. Selected objdump excerpts
show the input cap and gas comparison before the length test against
31. At 0x38df711, 0x38e1845, 0x38e7d63 and 0x38e3dc0 the first
dword must be zero, as must the OR of bytes 4 through 6 and the low
40 bits loaded starting at byte 7. The latter covers bytes 7 through
11 on this little-endian target. The success tag is 12. Non-success
branches at 0x38df7cd, 0x38e1920, 0x38e7e23 and 0x38e3e82 lead
to overlapping stores at offsets 5 and 0 forming the 13 bytes of
`Invalid input`. The Error interpretation follows read-dispatch-outcomes.
This assumes normal allocation and helper returns.

## Implementation and comparison

src/evm/src/fork_state.rs reuses the address_reads.rs decoder after
gas admission. The provider still receives all original bytes on
success. tests/address_admission.rs probes lengths 0 through 31 and
flips each bit of a complete word with several trailing lengths.
Padding mutations must suppress provider access, while payload bits
must survive. A sentinel provider error distinguishes a real call.
The cap and one-below preflight control take precedence.

## Results and limitations

This is a semantic comparison with static branch expectations. No
callback byte match, mask, linked helper, allocation or whole-ELF
claim, registration or gate. Next check the two-word inputs at
0x0802 and 0x080f.
