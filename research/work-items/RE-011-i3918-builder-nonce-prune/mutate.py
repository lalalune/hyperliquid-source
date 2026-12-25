#!/usr/bin/env python3
"""Model mutations for RE-011-i3918-builder-nonce-prune: each edit to src/evm must make
tests/builder_nonce_prune_115.rs fail. The files are restored afterwards."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
NONCES = ROOT / "src/evm/src/block_nonces.rs"
EXEC = ROOT / "src/evm/src/executor.rs"
MUTATIONS = [
    (NONCES, "        self.0.insert(sender, nonce);",
     "        let v = self.0.entry(sender).or_insert(nonce);\n        *v = (*v).max(nonce);",
     "keep the highest nonce instead of the last"),
    (NONCES, "rows.retain(|tx| tx.nonce() > limit);", "rows.retain(|tx| tx.nonce() >= limit);",
     "prune keeps an equal nonce"),
    (NONCES, "        EvmBlockKind::Small => PoolRoles { taken: EvmBlockKind::Small, pruned: EvmBlockKind::Big },",
     "        EvmBlockKind::Small => PoolRoles { taken: EvmBlockKind::Small, pruned: EvmBlockKind::Small },",
     "a small block prunes its own pool"),
    (NONCES, "            self.count = self.count.saturating_sub(removed);", "",
     "count not lowered"),
    (EXEC, "                self.nonce_by_sender.record(tx.caller, tx.nonce);",
     "                if receipt.exit == ExitKind::Success { self.nonce_by_sender.record(tx.caller, tx.nonce); }",
     "reverted transactions not recorded"),
]


def main():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work/target"))
    detected = 0
    for path, old, new, why in MUTATIONS:
        original = path.read_text()
        assert original.count(old) == 1, why
        try:
            path.write_text(original.replace(old, new))
            r = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--test",
                                "builder_nonce_prune_115"], cwd=ROOT / "src/evm", env=env, capture_output=True,
                               text=True)
        finally:
            path.write_text(original)
        hit = r.returncode != 0 and "test result: FAILED" in r.stdout
        detected += hit
        print("mutation %s: %s" % ("detected" if hit else "MISSED", why))
    print("model mutations detected %d/%d" % (detected, len(MUTATIONS)))
    return 0 if detected == len(MUTATIONS) else 1


if __name__ == "__main__":
    sys.exit(main())
