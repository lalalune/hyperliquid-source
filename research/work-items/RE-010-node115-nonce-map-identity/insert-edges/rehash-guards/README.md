# RE-010 #3914 — in-place rehash cleanup in nonce admission

Component l1-shared, Linux x86-64 #115, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bb7c2f27a2c6fe2f66e925b8c7418d3ae4166bb2. Static observations
and a conditional interpretation of the guard. Changes confined to this packet.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e). The parent edges.pair and lookup-find/replay.py use the
RE-001-node115-l1shared-low-nonce-lookup/probe lockfile, offline release
ThinLTO, four codegen units, overflow checks and both vendor remaps.
Only ELF parsing and builds, no captured execution.

    g=research/work-items/RE-010-node115-nonce-map-identity/insert-edges/rehash-guards
    python3 -B "$g/guard.py" >work/guard.log && diff -u "$g/guard.log" work/guard.log

## Evidence

Change types: non-ui
Test results: Two builds gave identical comparison reports. All 572 one-byte mutations rejected including every displacement byte on both sides.
Proof of change: Previously the nonce comparison stopped at the unequal reserve_rehash extents. Following the insertion slot 0x64e6290 to 0x3ee0ed0 and the cleanup call at 0x3ee165e selects the in-place guard FDE [0x3ddcee0,0x3ddcffe). The compiled PLT32 relocation names a section, so resolve its addend and require the matching full Rust symbol at the resulting address.
Runtime logs: guard.log contains raw static bytes, addresses, relocation operands, path and coordinate matches, linked text hash and controls.

## Implementation and comparison

One complete hashbrown 0.15.2 symbol, 238/286 raw equal, 238/238
outside six PC32 Location and six GOTPCREL panic displacements of four
bytes each. All twelve destinations checked separately. One normalized
match, zero raw or unmatched. Existing w20 dependency coverage, no new
registration or gate.

Both callers write zero to stack +0x20, eight to +0x28 and the table
pointer to +0x18 at reserve +440. With that guard at +0x18 the load
at 0x3ddceee and test skip the indirect callback at 0x3ddcf6a. The
branch to 0x3ddcf83 recomputes growth left at table +16 from mask
and item count, checking subtraction at 0x3ddcfa8. This is conditional
on the observed guard layout. No exception table or landing pad
reachability claim. The caller remains 1954 versus 1953 bytes. Next
check allocation guard cleanup shared by the swap and unwind paths.
