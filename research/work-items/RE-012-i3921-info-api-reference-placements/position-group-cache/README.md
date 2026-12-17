# RE-012 #3921 Info API occupied group cache through position prices

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7eebfd24746adaf8159dc7427892e4a0865a5d73. Independent Rust in src/info-api/src/position.rs and position/{cache,caller,context,isolated}.rs. Unchanged locks and dependencies.

## Evidence

Change types: non-ui
Runtime logs: [target and Rust checks](offline.log), [baseline and failure](before.log), [focused checks](tests.log).
Proof of change: project_cached resolves occupied entries without a supplied financial value. Existing callback interfaces remain available. A fallible lookup occurs before the group bound check. Zero quantity bypasses it and nonzero modes skip it.

ELF VAs with text file offsets VA minus 4096. At 0x2c7fdd2 the state route takes record +8 as R14. At 0x2c7fe4d the quotient by 10000 becomes the group. Mode zero passes those as RSI and RDX at 0x2c80013. The call at 0x2c80023 returns a pointer whose word is loaded before the group check. This supports interpreting the container as a per-call group cache. Its lifetime and invalidation are unknown.

For rings 0x24c5280 splits at capacity, compares unsigned keys at stride 16 and returns zero on a hit. Then 0x2db69b3 sets the occupied tag and 0x242277f wraps the logical index to read +8. For trees of at least 32 entries, 0x2db6a5e searches keys +8, length +186 and child pointers +192. On equality 0x24226e5 selects value +96 with stride 8. Assume valid sorted unique maps and immutable user-specific snapshots. The three callees have complete FDE disassembly in offline.log. The caller excerpt ends at 0x2c80041.

Test results: opt 0 and 3 compare synthetic logical maps against product, balance, margin and price bits or local stops. All eight ring heads, both tree separators, all three children, signed limits, poisoned external word, mixed saved positions, tree accounts and isolated bypass. Corrupt count, head, child, height, node length and bad pointer controls. The original fixture reused a mutable buffer for a flat control and changed case 508 before comparison. replay.py now copies that input. Range digest bit flips are rejected.

## Reproduce

From repository root with work/ present. Versions and hashes in offline.log. before.sh checks the baseline API with the same Rust driver. Only independent Rust executes.

```sh
p=research/work-items/RE-012-i3921-info-api-reference-placements
bash "$p/position-group-cache/before.sh"
python3 -B "$p/position-group-cache/replay.py" | diff - "$p/position-group-cache/offline.log"
bash "$p/position-accounts/tests.sh" position-cross-tree/replay position-cross-ring/replay position-context/replay position-accounts/replay position-isolated/replay
make verify catalogue-check
```

GroupCacheConversion marks the small-tree conversion at 0x2db67df. GroupCacheMiss marks the unresolved computation at 0x2422723 and subsequent insertions, including possible conversion on a large ring miss. These are local limits. No placement or gate requested. Next trace 0x2c65980 with ECX 1 and recover the missing value before modeling cache writes.
