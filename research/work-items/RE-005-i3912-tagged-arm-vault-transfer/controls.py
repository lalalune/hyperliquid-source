#!/usr/bin/env python3
"""Negative controls for RE-005-i3912-tagged-arm-vault-transfer: usd as a bare u64."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
WORK = ROOT / "work/i3912/tagged-arm-vault-transfer-controls"
DRIVER = (PACKET / "driver.rs").read_text(encoding="utf-8")
CONTROLS = dict([
    ('usd-bare-u64', DRIVER.replace('    pub struct VaultTransferAction {\n        pub vault_address: ethers_core::types::H160,\n        pub is_deposit: bool,\n        pub usd: Usd,', '    pub struct VaultTransferAction {\n        pub vault_address: ethers_core::types::H160,\n        pub is_deposit: bool,\n        pub usd: u64,').replace('VaultTransferAction { usd: Usd(5)', 'VaultTransferAction { usd: 5')),
])


def main() -> None:
    assert DRIVER.count('    pub struct VaultTransferAction {\n        pub vault_address: ethers_core::types::H160,\n        pub is_deposit: bool,\n        pub usd: Usd,') == 1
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
