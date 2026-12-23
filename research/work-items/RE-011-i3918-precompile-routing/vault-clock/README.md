# RE-011 #3918 · Vault clock displacement

Component evm, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 388b2fddf884b02569c07efd2739095ea37362f8 converted the
duration but lacked its clock effect in src/evm.

## Reproduce

From repository root with cached dependencies and versions in offline.log

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-clock
bash "$q/replay.sh" >work/clock.log && diff -u "$q/offline.log" work/clock.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads/vault_clock.rs exported via address_reads.rs independently implements the 0x44acf75 call and its capped input.
Test results: src/evm/tests/vault_clock.rs passed in dev and release, including 112 wide-integer cases and leap and saturation boundaries.
Runtime logs: offline.log records static ELF VA disassembly, relocations, hashes and offline results. No captured execution.

At 0x44acf1e the caller forms u128 nanoseconds, clamps either a
nonzero high half or a low half above signed maximum and splits by
one billion. GOT 0x64e0f78 selects [0x162a9a0,0x162ab02). The
signed helper adjusts fractional negative inputs toward zero. With
initial nanos at least one billion, zero whole offset and a sum
below two billion it can return directly at 0x162aa93. Other paths
normalize the fraction then separate whole days using 86400.

## Implementation and comparison

Two standalone rustc -O -C overflow-checks=yes builds of add_clock
match 306/354 raw, 354/354 after S-4-P, no masks. Text file offsets
are VA minus 4096. Six PC32 panic locations map by source order to
24-byte records starting 0x6405830 and six GOTPCREL calls map by
add/sub overflow kind. All 354 single-byte low-bit controls rejected.
The earlier 366-byte attempt branched on the offset sign before loading
the clock. Loading first and testing both conditions eliminated that split.

## Results and limitations

Placement is conditional on target layout. Panic file/line data differ
by construction. Panic bodies, wrapper byte identity, integrated linkage
and invalid clock fields are outside this result. Existing foundation
node115-ovf-vendor-162a9a0 covers this helper. No registration or gate.
Next connect user lookup, clock and checked date rollover.
