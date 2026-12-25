"""The work/ sweep must feed the ledger only this packet's objects.

capture.py took every worktree work/**/*.o with mtime >= began-1, so
objects the previous packet wrote in its last second were added to
this packet's ledger row.
"""
import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-002-i11364-staking-unwind-115" / "capture"
ELF = b"\x7fELF" + bytes(12) + b"\x01\x00\x3e\x00"


def load():
    stub = types.ModuleType("run")
    stub.compare = types.SimpleNamespace()
    sys.modules["run"] = stub
    spec = importlib.util.spec_from_file_location("staking_capture", PACKET / "capture.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class WorkSweepTest(unittest.TestCase):
    def test_stale_object_not_fed_to_ledger(self):
        mod = load()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            tree = tmp / "tree"
            stale = tree / "work" / "stale.o"
            stale.parent.mkdir(parents=True)
            stale.write_bytes(ELF + b"stale")
            here = tmp / "here"; here.mkdir()
            (here / "builds.json").write_text(json.dumps(
                {"pkt": [["sh", "-c", "printf '\\177ELFfresh' > work/fresh.o"]]}))
            mod.HERE = here
            rows = []

            class Ledger:
                harnesses = []
                def __init__(self, target, path): pass
                def add_objects(self, name, blobs, note, secs):
                    rows.append(list(blobs))
                    return {"name": name}
                def save(self): pass

            mod.compare = types.SimpleNamespace(
                WORK=tmp / "cmpwork", Ledger=Ledger,
                unwind=types.SimpleNamespace(load_target=lambda: None),
                objects=lambda d: [], archive=lambda r: [])
            argv = sys.argv
            sys.argv = ["capture.py", str(tree)]
            try:
                mod.main()
            finally:
                sys.argv = argv
            self.assertEqual(rows, [[b"\x7fELFfresh"]])


if __name__ == "__main__":
    unittest.main()
