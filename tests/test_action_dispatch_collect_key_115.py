"""Collected objects are cached per packets.txt line, not per packet name.

collect() skipped any packet whose objs/<packet> was non-empty, so
editing that packet's script or flags in packets.txt silently kept
comparing objects compiled by the old command.
"""
import importlib.util
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-010-node115-action-dispatch-unwind-ledger"
ELF = b"\x7fELF" + bytes(12) + b"\x01\x00\x3e\x00"


def load():
    spec = importlib.util.spec_from_file_location("ad_collect", PACKET / "collect.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CacheKeyTest(unittest.TestCase):
    def test_flag_change_recollects(self):
        mod = load()
        with tempfile.TemporaryDirectory() as tmp:
            mod.WORK = Path(tmp) / "work"
            payloads = iter([ELF + b"one", ELF + b"two"])

            def fake_run(cmd, **kwargs):
                keep = Path(cmd[5])
                (keep / "build").mkdir(parents=True, exist_ok=True)
                (keep / "build" / "a.o").write_bytes(next(payloads))
                return types.SimpleNamespace(returncode=0)

            with mock.patch.object(mod.subprocess, "run", fake_run):
                mod.collect(["pkt verify.py --flag1"])
                mod.collect(["pkt verify.py --flag2"])
            objs = sorted((mod.WORK / "objs" / "pkt").glob("*.o"))
            self.assertEqual([p.read_bytes() for p in objs], [ELF + b"two"])


if __name__ == "__main__":
    unittest.main()
