# RE-001 #18115 · Does the fallback slot reset the leader timer?

Consensus on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source 9660214610e86e8cce2d3a5e5d7a625023a49f9c. The parent proved
the isolated selection. This connects it to advance_round on a normal
timer path, extending RE-008-node115-round-progression/highest-qc-proposer
with the original three stakes and an explicit trace of every lookup.

From the repository root with GNU binutils 2.42, rustc 1.95.0, locked
offline dev library and default target directory, run

```sh
d=research/work-items/RE-008-node115-consensus-crate-map/i18115-zero-fallback/leader
bash "$d/check.sh" | diff -u "$d/result.log" -
```

result.log includes the actual FDE, focused objdump bytes at ELF VAs,
RELATIVE addends, source hashes and harness stdout. Only reconstructed
Rust executes. No normalization of bytes. Symbol annotations omitted.

At 2e1994b a stale certificate exits via 2e1997c. Otherwise +ae0
receives saturating successor of RSI. The sentinel at 2e19970 skips
the first two queries for a QC. With a TC the saved R14 and its
saturating successor feed 2e199ac and 2e199d2. At 2e19e85 RDX instead
reloads +ae0. RCX always comes from +760, fixed to zero here. See
the parent for the independent event ranks and slot 401 modulo 6030.

At 2e19e90 non-2e results branch away. MOVDQU compares bytes 0..15
of the key at rsp+9 against state+bc0 via PCMPEQB. The EAX load
zero-extends the last four bytes before MOVQ. MOVD zero-extends the
local tail. Thus lane i below four checks both i and i+16 after PAND.
The other twelve tail lanes always match. Only mask ffff reaches
2e19edc. Assuming ordinary time arithmetic and normal helper returns,
the indirect reset at 2e19f3f precedes the +ac0 store.

Eight inputs times 23 local keys passed, including a one-bit change
at each of 20 positions and all three genuine addresses. With old
round 400 and TC 401 the middle lookup returns 1 but the timer picks
3. With old round 399 and TC 400 only the final lookup returns 1.
Early filtering would flip eight reset decisions across four cases.
The harness supplies synthetic certificate fields directly and starts
with disabled timers. No verification of certificate validity, error
payloads, native timer helpers, whole-function equivalence, byte
registration or gate. Next check the same residue at block validation.
