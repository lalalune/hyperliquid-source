"""RE-006 #3911: placed relocations of four more transport windows hold against #115, and changes are rejected."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3911-transport-dec24-rate-window-placement"
SPEC = importlib.util.spec_from_file_location("transport_i3911_dec24_rate_window_placement", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class RateWindowPlacement(unittest.TestCase):
    def test_windows_and_controls(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(mod.main(["--self-test"]), 0)
        self.assertEqual(out.getvalue().count("control rejected"), 13)
        self.assertEqual(out.getvalue().count("raw-equal, "), 4)

    def test_raw_equal_total(self):
        rows = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual(sum(r["raw_equal_bytes"] for r in rows), 5022)
        self.assertEqual(sum(len(r["surviving_relocations"]) for r in rows), 19)

    def test_moves_keep_the_text(self):
        for name, moves in mod.packets.MOVES.items():
            for (path, first, last), (_, anchors) in moves.items():
                lines = (mod.WI / name / path).read_text().splitlines(keepends=True)
                new = mod.packets.layout.moved(lines, first, last, anchors)
                old = mod.packets.layout.flat("".join(lines[first - 1:last]))
                self.assertEqual("".join(new.split()), "".join(old.split()))
                for (line, column), (to, place) in anchors.items():
                    self.assertEqual(new.split("\n")[to - 1][place - 1], lines[line - 1][column - 1])

    def test_edit_anchors(self):
        for name, edits in mod.packets.EDITS.items():
            for path, old, _ in edits:
                self.assertEqual((mod.WI / name / path).read_text().count(old), 1)


if __name__ == "__main__":
    unittest.main()
