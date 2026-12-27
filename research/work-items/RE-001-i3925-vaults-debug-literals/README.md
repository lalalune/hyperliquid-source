# RE-001: Node #115 vaults Debug::fmt literal placement (#3925)

- **Component ID**: vaults (issue #3925, Vaults and subaccounts)
- **Target**: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- **Windows**: 0x44dbab0 (vaults_mod::UserState Debug, 165 B) and 0x44e5c60 (Ownership Debug, 221 B)
- **Gate request**: none. identity stays false.

## Claim status

- **Observation**: 6 of the 14 residual PC32 slots in these two windows are placed: 4 field-name literals in 0x44dbab0
  (last_deposit_time 0x7d0947, vault_entry_time 0x455b20, ownership 0x7d092a, net_ledger_change 0x7d0934) and the
  DebugStruct finish literals in 0x44e5c60 (" }" 0x46e92e, "}" 0x46e84c). Raw-equal bytes go from 129 to 145/165 and from 193 to 201/221 (+24 B).
  Both windows stay relocation-qualified.
- **Inference**: slot-to-literal roles come from the relocations of the clean-room object (source_slots.json, rebuilt from
  RE-007-node115-stream-e2-debug-byte-matches/main.rs with rustc +1.95.0). A literal is bound to a VA only when its bytes occur
  exactly once in target .rodata. The finish literals are bound from held-out non-vaults raw-equal std windows
  (relocations null). Every witness that loads " }" (len 2) into rsi pairs it with exactly one "}" (len 1) VA, and all of them agree (28 at freeze; rebuild.py requires at least 28). The sysroot's prebuilt rustc_demangle, whose bodies became raw-equal later, loads its own copies (0x944c18, 0x944bbc) and is left out.
  In 0x44e5c60 a slot is a finish literal when the source body follows it with mov edx, 2 or mov edx, 1.
- **Unresolved**: 10 slots remain. In 0x44dbab0 that is the UserState name (24 occurrences in .rodata) and 4 field Debug vtables.
  In 0x44e5c60 it is the Ownership name (3 occurrences), "fraction" (37 occurrences), "basis" (4 occurrences) and 2 vtables. The f64 Debug
  vtable has a byte-identical twin at 0x646a1c0, so it is not unique, and the basis vtable points at the unregistered 0x46dcd10.

## Reproduce

    (cd research/work-items/RE-001-i3925-vaults-debug-literals && sha256sum -c MANIFEST.sha256)
    python3 -B research/work-items/RE-001-i3925-vaults-debug-literals/rebuild.py --check
    python3 -B research/work-items/RE-001-i3925-vaults-debug-literals/rebuild.py --recompile --check
    python3 -B -m unittest tests/test_vaults_i3925_debug_literals_115.py

--recompile needs rustc +1.95.0 (about 1 minute). --apply rewrites the two research/byte-windows.json entries.
It wraps the earlier entry as prior_candidate, and it is idempotent.

## Controls (asserted by rebuild.py)

- Every placed field equals the target bytes, and zeroing the placed fields restores the prior source body exactly.
- Shifting any placed destination by +8 fails byte_progress.compare under the remaining relocations.
- Flipping bit 0 of the first placed displacement fails byte_progress.compare.
- Unique-literal binding uses only target .rodata bytes. The finish-literal binding uses only non-vaults raw-equal windows.
  No vaults .text displacement is read before the predictions are fixed.

## RE-001 #3925 · Recheck on b14743e9c16

Reproducing Ownership +176 and +197 stopped at `len(pairs) == 1`.
Four additional raw-equal windows load the two-byte suffix alone.
All four load 0x46e92e. Treating a missing second load as a different
address pair prevented placement. Now only full pairs count toward
the minimum of 28, and every spaced suffix must still agree with them.

[Offline controls](suffix.log) take the complete pair in 0x167f7c0
and the four partial witnesses. For each listed instruction, replace
its RIP displacement in memory with 0x639300 minus the next PC.
That address also contains hex 20 7d. In all four cases the disagreement
rejects the binding. The frozen placements and comparison are unchanged.
