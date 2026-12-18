#!/usr/bin/env python3
"""Generate independent BLAKE3 oracles for the compact Locus scalar rows."""

import hashlib
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REFERENCE = ROOT / "research/work-items/RE-009-node115-hash-signature-tracker-root/reference.py"
REFERENCE_SHA256 = "a506be29cff87c47c46eb315dcb0b14bd8610af6aa59872c15b089674e147be6"


def load_reference():
    assert hashlib.sha256(REFERENCE.read_bytes()).hexdigest() == REFERENCE_SHA256
    spec = importlib.util.spec_from_file_location("node115_independent_blake3", REFERENCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.self_test() == 6
    return module


def lines(module):
    values = list(range(4))
    pmu_values = [0, 1, 0x1020304050607080, (1 << 64) - 1]
    cases = []
    for chn in values:
        for hcm in range(3):
            pdl = (chn + hcm) & 1
            cases.append((f"chain{chn}_mode{hcm}", chn, pdl, hcm, pmu_values[chn]))
    cases.append(("high_bit", 2, 0, 1, 1 << 63))
    for name, chn, pdl, hcm, pmu in cases:
        expected = (
            module.blake3(bytes([chn])),
            module.blake3(bytes([pdl])),
            module.blake3(hcm.to_bytes(8, "little")),
            module.blake3(pmu.to_bytes(8, "little")),
        )
        yield "\t".join([name, str(chn), str(pdl), str(hcm), f"{pmu:016x}",
                         *(digest.hex() for digest in expected)])


if __name__ == "__main__":
    reference = load_reference()
    print("\n".join(lines(reference)))
