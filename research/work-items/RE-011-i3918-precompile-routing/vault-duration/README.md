# RE-011 #3918 • Duration conversion on vault user hits

Component evm. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6809e8dd17ab1d30fe1e281a802d21f17c193950 had no duration
conversion for the 0x0802 time callback.

## Reproduce

Repository root, cached Cargo dependencies, tools in offline.log

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-duration
bash "$q/replay.sh" >work/duration.log && diff -u "$q/offline.log" work/duration.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads/vault_duration.rs exported in address_reads.rs matches the complete conversion called at ELF VA 0x44acf18 via 0x64e0f70.
Test results: src/evm/tests/vault_duration.rs exercises 2048 exact half-nanosecond ties, carry, precision, negative values, exponent boundaries, saturation and nonfinite fallback in dev and release.
Runtime logs: offline.log contains both object comparisons, static target disassembly, relocations and test outcomes. No captured execution.

On a user hit the parent loads a double from payload+120 and
recombines RAX seconds and EDX nanoseconds. Negative inputs and
exponents at least 0x43f enter the retry at 0x15ed96e. That path
multiplies by one million and calls through 0x64e1890. The relocated
body at 0x63efe40 uses the sign bit and the predecessor of 0.5,
then truncates by exponent, consistent with round. Nonfinite rounded
results leave XMM2 zero. The range check and clamp precede unsigned
conversion. The quotient and remainder produce seconds and multiples
of 1000 ns. Normal conversion tests the halfway bit and low bit at
0x15edac7 and 0x15edb4d. Duration is inferred from these operations
and matching compiler output.

## Implementation and comparison

The initial direct clamp with integer branches emitted 525 bytes.
A floating range contains check emitted 549. Expressing the observed
out-of-range branch before conversion gives two identical 545-byte
rustc -O standalone text sections. FDE [0x15ed960,0x15edb81)
matches 521/545 raw and 545/545 after S-4-P, no masks. PC32 offsets
19,85,103,131,164 address 0x4599a0,0x459090 twice,0x459360,0x458d58.
All 32 distinct constant bytes agree. Offset 25 is round GOTPCREL.
Text file offsets are VA minus 4096, constant offsets equal VA.
Each of 577 individual low-bit changes fails equality.

## Results and limitations

Suggest controller review of this FDE as a shared helper candidate.
Check attribution and overlap before registration. No whole gate or
additional coverage claimed. Final linkage and independent compiled
identity for round remain open. Next connect the nested user timestamp
to this duration and the parent's signed nanosecond cap.
