"""RE-004 #3908: spotSend's token lookup 0x46dbba0 and amount helper 0x2c00460, from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-send-token-row"


def load():
    spec = importlib.util.spec_from_file_location("spot_send_token_row_115", PKT / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SpotSendTokenRow115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.image, _blob = cls.mod.load()
        cls.mach = cls.mod.Machine(cls.image)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-spot-send-token-row/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'emulate.py', 'fixtures.tsv', 'helper.tsv', 'lookup.tsv', 'offline.log', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_lookup_grammar(self):
        look = lambda cfg, name: self.mod.lookup(self.mach, cfg, name)  # noqa: E731
        abc = "ABC:" + self.mod.hexid(2)
        self.assertEqual(look("none", "USDC"), "hit:0")
        self.assertEqual(look("none", "PURR"), "hit:1")
        self.assertEqual(look("plain", abc), "hit:2")
        self.assertEqual(look("plain", "ABC:" + self.mod.hexid(2, "0X")), "miss")
        self.assertEqual(look("plain", "abc:" + self.mod.hexid(2)), "miss")
        self.assertEqual(look("plain", "EXCL:" + self.mod.hexid(9)), "hit:9")
        self.assertEqual(look("full", "EXCL:" + self.mod.hexid(9)), "miss")
        self.assertEqual(look("full", "outcomeToken71"), "hit:4")
        self.assertEqual(look("full", "outcomeToken+71"), "miss")
        self.assertEqual(look("plain", "X:0x" + "7f" * 16), "panic:unwrap_failed@l1/src/spot_meta.rs:119:33")

    def test_helper_order_and_tail(self):
        run = lambda *a: self.mod.helper(self.mach, *a)  # noqa: E731
        self.assertEqual(run("plain", 1, "nope", "x"), "err:0x108")
        self.assertEqual(run("plain", 0, "nope", "x"), "err:0x107")
        self.assertEqual(run("one", 0, "PURR", "x"), "err:0xb0")
        self.assertEqual(run("one", 0, "PURR", "1"), "panic:unwrap_failed@l1/src/spot_meta.rs:119:33")
        self.assertEqual(run("plain", 0, "PURR", "1.230009"), "err:0xac")
        self.assertEqual(run("plain", 0, "ABC:" + self.mod.hexid(2), "1.230009"), "ok:2:123")
        self.assertEqual(run("plain", 0, "USDC", "1.23", "ok5"), "ok:0:123000000")
        self.assertEqual(run("plain", 0, "USDC", "0", "err"), "body_err:0x106")


if __name__ == "__main__":
    unittest.main()
