"""Regression: bridge identity verifier must pin its exact denominators."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-agy-bridge-identity-closure"
spec = importlib.util.spec_from_file_location("bridge_identity_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def rows(n, total):
    base, rem = divmod(total, n)
    return [{"start": hex(0x1000 + i * 16), "bytes": str(base + (1 if i < rem else 0))} for i in range(n)]


class BridgeExactDenominatorsTests(unittest.TestCase):
    def fixture(self):
        counted = rows(424, 547440)
        # Union must be 425: fp shares all but one counted start, plus one new.
        fp = [dict(r) for r in counted[:387]] + [{"start": hex(0x900000), "bytes": "0"}]
        # Rebalance fp bytes to the claimed total without touching starts.
        fp[0]["bytes"] = str(int(fp[0]["bytes"]) + 487350 - sum(int(r["bytes"]) for r in fp))
        owners = list(range(417))
        dests = list(range(1201))
        data = ([{"address": hex(0x2000 + i), "section": ".rodata"} for i in range(569)]
                + [{"address": hex(0x3000 + i), "section": ".data.rel.ro"} for i in range(201)]
                + [{"address": hex(0x4000 + i), "section": ".data"} for i in range(7)])
        dep = list(range(113))
        return counted, fp, owners, dests, data, dep

    def test_exact_fixture_passes(self):
        verify.check_exact_denominators(*self.fixture())

    def test_dropped_or_duplicated_rows_rejected(self):
        for idx in range(6):
            args = [list(a) for a in self.fixture()]
            args[idx] = args[idx][:-1]  # dropped row: old verifier accepted this
            with self.assertRaises(ValueError, msg=f"arg {idx}"):
                verify.check_exact_denominators(*args)
            args = [list(a) for a in self.fixture()]
            args[idx][-1] = args[idx][0]  # duplicated row, same length
            with self.assertRaises(ValueError, msg=f"dup arg {idx}"):
                verify.check_exact_denominators(*args)


if __name__ == "__main__":
    unittest.main()
