"""RE-004 #3908: spotSend's body 0x2bfd360 up to its balance check, from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-send-body-checks"


def load():
    spec = importlib.util.spec_from_file_location("spot_send_body_checks_115", PKT / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SpotSendBodyChecks115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.image, _blob = cls.mod.load()
        cls.body = cls.mod.Body(cls.image)

    def run_case(self, state, token, amount, dest, sender=None):
        m = self.mod
        return m.run(self.body, m.STATES[state], token, amount, dest, sender or m.SENDER)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-spot-send-body-checks/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.tsv', 'emulate.py', 'offline.log', 'states.tsv', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_order_of_the_checks(self):
        m = self.mod
        abc = m.ABC_NAME
        self.assertEqual(self.run_case("switch_off", "USDC", "1", m.K), "tag:0x108")
        self.assertEqual(self.run_case("base", "USDC", "1", m.S), "tag:0xed")
        self.assertEqual(self.run_case("base", "USDC", "1", b"\xff" * 20), "tag:0x1c")
        self.assertEqual(self.run_case("vault", "USDC", "1", m.V), "tag:0x1c")
        self.assertEqual(self.run_case("excluded_usdc", "USDC", "1", m.K), "tag:0x171")
        self.assertEqual(self.run_case("excluded", abc, "1", m.K), "tag:0x107")  # the lookup misses first
        self.assertEqual(self.run_case("base", "USDC", "1", m.prefixed(0x30, 999_999)), "tag:0x171")
        self.assertEqual(self.run_case("frozen_sender", abc, "1", m.K), "tag:0x16e")
        self.assertEqual(self.run_case("frozen_dest", abc, "1", m.K), "tag:0x16e")
        self.assertEqual(self.run_case("base", abc, "1", m.prefixed(0x20, 2)), "pass:token=2:units=100:evm")
        self.assertEqual(self.run_case("base", "USDC", "1", m.prefixed(0x20, 0)), "tag:0x27")
        self.assertEqual(self.run_case("base", "USDC", "1", b"\x22" * 20), "tag:0x15f")
        self.assertEqual(self.run_case("base", "USDC", "1", m.prefixed(0x20, 99_998)), "tag:0x15f")
        self.assertEqual(self.run_case("base", "USDC", "9.00000001", m.K), "tag:0x106")

    def test_fee(self):
        m = self.mod
        ok = "pass:token=0:units=900000000:fee=%d:flag=%d:path=0"
        self.assertEqual(self.run_case("base", "USDC", "9", m.K), ok % (0, 0))
        self.assertEqual(self.run_case("base", "USDC", "9", m.N), ok % (1_000_000, 0))
        self.assertEqual(self.run_case("records_two_unpaid", "USDC", "9", m.K), ok % (1_000_000, 0))
        self.assertEqual(self.run_case("three_users", "USDC", "9", m.N), ok % (0, 0))
        self.assertEqual(self.run_case("row0_address", "USDC", "9", m.N), ok % (1_000_000, 0))
        self.assertEqual(self.run_case("row0_sender", "USDC", "9", m.N), ok % (0, 1))
        self.assertEqual(self.run_case("row0_sender_unpaid", "USDC", "9", m.N), ok % (1_000_000, 0))
        self.assertEqual(self.run_case("base", "USDC", "0", m.N, m.prefixed(0x32, 99_998)),
                         "pass:token=0:units=0:fee=0:flag=0:path=0")


if __name__ == "__main__":
    unittest.main()
