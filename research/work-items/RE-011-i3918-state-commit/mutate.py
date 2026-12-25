"""Faults in src/evm that state_hashes_match_115 must report. Restores the file after each."""
import subprocess
from pathlib import Path

STATE, JOURNAL, HASH = (Path("src/evm/src") / n for n in ("fork_state.rs", "journal.rs", "lt_hash.rs"))
MUTATIONS = [
    ("an emptied account keeps its slots", STATE, "        self.clear_account_storage(addr);\n", ""),
    ("no search for slots without a record", JOURNAL, "                // Also without a record:",
     "                if acc.orig.is_none() && !acc.created { continue; }\n                // Also without a record:"),
    ("no code hashed as zeros", STATE, "{ &KECCAK_EMPTY } else", "{ &[0; 32] } else"),
    ("equal code counted twice", STATE, "if !self.contracts.contains_key(&code_hash) {", "{"),
    ("the old element stays in", HASH, "self.each_lane(&lanes, u16::wrapping_sub);", ""),
    ("lanes little-endian", HASH, "a.copy_from_slice(&lane.to_be_bytes());", "a.copy_from_slice(&lane.to_le_bytes());"),
]
TEST = "cargo test --offline --locked -j 4 --manifest-path src/evm/Cargo.toml --test transaction_execution_115 state_hashes".split()
found = 0
for name, path, old, new in MUTATIONS:
    keep = path.read_text()
    assert keep.count(old) == 1, (name, keep.count(old))
    try:
        path.write_text(keep.replace(old, new))
        r = subprocess.run(TEST, capture_output=True, text=True)
    finally:
        path.write_text(keep)
    out = r.stdout + r.stderr
    assert r.returncode == 0 or "test result: FAILED" in out, (name, out[-1500:])
    found += r.returncode != 0
    count = next((x for x in out.splitlines() if x.endswith(" failures")), "")
    print("%s: %s %s" % (name, "detected," if r.returncode else "NOT DETECTED", count), flush=True)
print("%d of %d" % (found, len(MUTATIONS)))
