# RE-005 #3912 Address status and broadcaster join

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Started at b4d7c4c6b6dd543284f7405f563ce77d536cfe28 and checked at
8ca986a4ee39e1fa9174dadeed6ec3aafc2dd515. Independent MIT Rust based
on the adjacent broadcaster-variant-placement projection.

## Reproduce

From repository root on Linux x86-64 with Python assertions active run
`bash research/work-items/RE-005-node115-delayed-action-wire/address-status-placement/test.sh`.
tests.log records hashes, versions and both runs. Only native Rust checks
execute. The shared objects are static comparison artifacts. The custom
section layout produces a linker RWX warning and is never loaded.

## Evidence

Change types: non-ui

Proof of change: the earlier Address helper asserted the name and
delegated the whole operation. address.rs now implements the observed
two paths in [0x2277b70,0x2277c4b) and the status join at ELF VA
0x22ec5a1. target.log records exact FDE bounds, bytes and static model
results. Both paths pass a zeroed 42-byte destination, 20-byte input
and zero trim flag to the formatter. Only the normal path calls the
string writer. Exact _ExtStruct yields tag 2 above the high bit and
a pointer to the 14 bytes at 0x5f3c3c. The broadcaster always passes
Address. The alternate name is tested at the helper boundary only.

Runtime logs: test.sh replays the prior delayed trace and the 54
direct cases covering three address patterns, six names and three
child outcomes. Static injection skips only the failing string call.
check.rs compares initialized words and translates the diagnostic
pointer after checking its content. The original caller passes all
32 envelopes and 224 errors in each build. Serializer failure controls
are synthetic. No captured execution.

Test results: two clean rustc builds with GNU ld placement match all
219 bytes and the prior 234 caller bytes together, zero masks. Each
individual byte flip and three shifted sections break equality.
The initial infallible key experiment omitted the error edge (199
bytes). An initial wildcard linker selection included unrelated
formatter data and failed the diagnostic equality assertion. layout.ld
restricts literal inputs to variant.o. The slot at GOT +0x50 resolves
to 0x2eabb50 in both ELFs via R_X86_64_RELATIVE.

## Limits

result.json flags this generic serializer as a dependency candidate
conservatively given the impl-serde / MessagePack behavior. Original
ownership and crate versions remain unresolved. No credit requested
for the prior caller, formatter, string writer, unrelated sections or
full gates. Next check Evm binary and human-readable child errors
at 0x298c640 and their propagation through the same caller.
