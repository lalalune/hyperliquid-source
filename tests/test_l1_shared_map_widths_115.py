"""RE-010 #3914: optional-record drop glue 0x3cfe630 of node #115 rebuilds outside relocation fields."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / "research/work-items/RE-010-node115-l1-map-widths"


def verifier():
    spec = importlib.util.spec_from_file_location("verifier", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MapWidths115Tests(unittest.TestCase):
    def test_archive_and_drop_glue_controls(self):
        v = verifier()
        frozen = (PACKET / "body.bin").read_bytes()
        recorded = (PACKET / "records.json").read_bytes()
        report = json.loads(recorded)
        live = report["functions"]["0x3cfe630"]
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(v.digest(target), v.SHA)
        text, = [s for s in v.sections(target) if s["name"] == ".text"]
        off = 0x3cfe630 - text["address"] + text["offset"]
        want = target[off:off + 123]
        self.assertEqual(v.digest(want), live["target_body_sha256"])
        v.check_archive(frozen, report, want, frozen, recorded)
        with self.assertRaisesRegex(ValueError, "archive digest"):
            v.check_archive(frozen, report, want, frozen, recorded + b" ")
        with self.assertRaisesRegex(ValueError, "archive digest"):
            v.check_archive(frozen, report, want, frozen[:35] + bytes(4) + frozen[39:], recorded)
        for pos in range(len(frozen)):
            if 35 <= pos < 39 or 84 <= pos < 88:
                continue
            bad = bytearray(frozen)
            bad[pos] ^= 1
            with self.assertRaisesRegex(ValueError, "caller drift"):
                v.check_archive(bad, report, want, frozen, recorded)
        symbol = live["probe_symbol"]
        for bad in [symbol.replace("Record", "Other"), symbol.replace("17h", "17hg"),
                    symbol + ".extra", symbol.split(".llvm.")[0] + ".llvm." + str(2**64)]:
            live["probe_symbol"] = bad
            with self.assertRaisesRegex(ValueError, "drop glue symbol"):
                v.check_archive(frozen, report, want, frozen, recorded)
        live["probe_symbol"] = symbol
        rows = live["relocations"]
        rows[0]["target_va"], rows[2]["target_va"] = rows[2]["target_va"], rows[0]["target_va"]
        with self.assertRaisesRegex(ValueError, "relocation drift"):
            v.check_archive(frozen, report, want, frozen, recorded)

    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [1, 123, 103, 103])

    def test_registry_rows(self):
        functions = json.loads((PACKET / "records.json").read_text())["functions"].values()
        rows = {w["start"]: w["end"] for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-i3914-map-widths-")}
        self.assertEqual(rows, {f["fde"]["start"]: f["fde"]["end"] for f in functions})


if __name__ == "__main__":
    unittest.main()
