#!/usr/bin/env python3
"""Negative controls for RE-005-i3912-tagged-arm-force-increase-epoch: a 24-byte collection stand-in and bare u64 fields."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
WORK = ROOT / "work/i3912/tagged-arm-force-increase-epoch-controls"
DRIVER = (PACKET / "driver.rs").read_text(encoding="utf-8")
CONTROLS = dict([
    ('collection-btreemap', DRIVER.replace('UnvalidatedCollection<std::collections::HashMap<ethers_core::types::H256, String, std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>>>', 'UnvalidatedCollection<std::collections::BTreeMap<ethers_core::types::H256, String>>')),
    ('epoch-nonce-bare-u64', DRIVER.replace('        pub new_active_epoch: Epoch,\n        pub nonce: Nonce,', '        pub new_active_epoch: u64,\n        pub nonce: u64,').replace('new_active_epoch: Epoch(5), nonce: Nonce(6)', 'new_active_epoch: 5, nonce: 6')),
])


def main() -> None:
    assert DRIVER.count('UnvalidatedCollection<std::collections::HashMap<ethers_core::types::H256, String, std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>>>') == 1
    assert DRIVER.count('        pub new_active_epoch: Epoch,\n        pub nonce: Nonce,') == 1
    for name, driver in CONTROLS.items():
        assert driver != DRIVER, name
        src = WORK / name
        src.mkdir(parents=True, exist_ok=True)
        (src / "driver.rs").write_text(driver, encoding="utf-8")
        env = dict(os.environ, DRIVER_SRC=str(src / "driver.rs"))
        subprocess.run(["bash", str(PACKET / "build.sh"), str(src / "build")], cwd=ROOT, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--count", str(src / "build/1")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        print("control %s: %s" % (name, out.strip().split(": ", 1)[1]))


if __name__ == "__main__":
    main()
