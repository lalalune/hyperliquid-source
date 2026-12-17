# RE-005 #3912 Evm broadcaster child and detection paths

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Started at da781d2c9c2977b619709cf449bebaccd886dc86 and tested on
62093a1469a6071d0364ec3e142564d6344d6568. Independent MIT Rust extending
the address-status-placement projection.

## Reproduce

From repository root on Linux x86-64 with assertions active run
`bash research/work-items/RE-005-node115-delayed-action-wire/evm-status-placement/test.sh`.
tests.log records versions, source and dependency hashes, two clean
object builds, relocations and disassembly. Only the local check runs.
The custom LLD layout disables RELRO to separate the GOT and other
sections for static comparison. Never load these comparison objects.

## Evidence

Change types: non-ui

Proof of change: earlier projections delegated Evm to a single operation.
joined.rs separates binary and string errors inside the full ELF VA
[0x298c640,0x298c76b) called at 0x22ec5e5. The serializer byte at +10
selects a 32-byte binary write or a 66-byte lowercase prefixed string.
Both return tag 4 above the high bit on child code 2. Other tested codes
return the high bit and both child words. The string route checks the
feature cache through 0x64dfa60 and calls through 0x64dfa68 on zero.
Bit 9 selects the accelerated encoder. This SSSE3 attribution is supported
by rustc's feature macro, the linked sysroot detector and the catalogue's
const-hex entry at 0x2a31790.

Runtime logs: target.log records static model traces for 150 cases across
binary, cached scalar, cached accelerated and both cold routes. Inputs
cover all byte values, all-zero and all-ones arrays. probe.py supplies
cache reads, cold detector results, accelerated output and injected errors.
It checks actual child arguments and call order. Native checks use host
feature detection and compare observable results against every trace,
without forcing the host down each internal route. The accelerated Rust
helper provides scalar-equivalent behavior. Its bytes remain unmatched
in this build. Both builds also pass the prior 32 full delayed records
and 224 injected errors with the new child wired into the caller.

Test results: initial.rs with a shared pair conversion produced 317
bytes. A tagged outcome per branch and paired nibble writes give 299.
Moving the GOT base back 48 bytes accounts for preceding entries.
Placing the sysroot xgetbv callee resolves three detector differences
at offsets 765 through 767. Both builds match all 299 Evm bytes, all
234 caller bytes and the 1674 and 13 byte sysroot bodies with zero
masks. All 299 byte corruptions and five section shifts fail equality.

## Limits and registration

result.json proposes only the Evm FDE, conservatively marked dependency
given generic fixed-byte serialization and const-hex behavior. Exact
upstream type and version remain unresolved. The prior caller and
foundation code receive no new credit. Both GOT slots resolve to the
target destinations. Live cache contents are unknown. The comparison
link leaves unrelated externals including Address formatting unresolved.
No claim for full gates, whole binary, or production execution.
Next bound the binary writer at 0x25e8220 including its marker errors.
