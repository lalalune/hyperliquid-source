# RE-009 #3923 ABCI linked history collector

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision e511432e6295c37c13c8cd0db02840834d9b02f6.

## Evidence

Change types: non-ui
Test results: From the repository root run
`bash research/work-items/RE-017-node115-digest-vote-admission/linked-history/check.sh`.
Both history tests passed in debug and release, including wrapped rings,
tree iteration and limits 0 through 5. Clippy passed. All 16 independent
call displacement mutations failed verification.
Runtime logs: offline.log records versions, ELF VAs, complete bodies in hex,
hashes, symbol sizes, call bytes, dynamic relocations and test output.
Only reconstructed Rust tests run. Neither ELF under comparison executes.
Proof of change: ../history-prefix had an 803-byte relocatable object
with a shim and indirect tree calls. ThinLTO with the allocator identified
by the registered #115 malloc and sdallocx bodies now gives two direct
tree calls and removes the shim. The locked allocator is confined to
this comparison. The probe takes the existing Rust function address.

## Observations and limits

0x28b45dd calls 0x2376960..0x2376ca2 (see ../history-prefix for caller,
tree and reserve attribution and five registered helper matches).
Both FDEs have two direct tree calls, one direct reserve, two GOT
handle_error, one GOT malloc and one GOT sdallocx call. The last direct
call targets a PLT jump. In #115 0x63f0a50 jumps via 0x64ee178 to
_Unwind_Resume@GCC_3.0. The comparison checks import name, with version
recorded separately. Call order in memory differs for reserve and the
second tree call. Equal counts by role do not prove equal CFGs, helper
implementations, exception metadata or allocation behavior.

The empty descriptor contains capacity zero. With the first item saved,
zero remaining budget selects four. Otherwise the unsigned minimum of
remaining budget and length is incremented with saturation and values
below five select four. Thus for valid exact hints and representable
allocations the observed capacity is max(4,count) when nonempty.
The tests previously checked contents and addresses only.

Controller alternative for the same rust-alloc window as ../history-prefix:
792 linked bytes versus 834, extent-mismatch only. No masks, aligned
comparison, additional credit or gate. Compare specialization of the
reserve call next. The linked probe's reserve is 111 bytes versus 142.
