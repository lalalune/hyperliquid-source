"""RE-006 #3911: placed relocations of nine transport windows hold against #115, and changes are rejected."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3911-transport-dec24-own-window-placement"
SPEC = importlib.util.spec_from_file_location("transport_i3911_dec24_own_window_placement", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


class OwnWindowPlacement(unittest.TestCase):
    def test_windows_and_controls(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(mod.main(["--self-test"]), 0)
        self.assertEqual(out.getvalue().count("control rejected"), 13)
        self.assertEqual(out.getvalue().count(", 0 of "), 3)

    def test_layout_keeps_the_text(self):
        for name, moves in mod.layout.MOVES.items():
            for (path, first, last), (_, anchors) in moves.items():
                text = (mod.WI / (mod.layout.PREFIX + name) / "source" / path).read_text()
                lines = text.splitlines(keepends=True)
                new = mod.layout.moved(lines, first, last, anchors)
                old = mod.layout.flat("".join(lines[first - 1:last]))
                self.assertEqual("".join(new.split()), "".join(old.split()))
                for (line, column), (to, place) in anchors.items():
                    self.assertEqual(new.split("\n")[to - 1][place - 1], lines[line - 1][column - 1])

    def test_registered_windows_use_the_placed_bodies(self):
        rows = json.loads((PACKET / "records.json").read_text())["records"]
        # RE-012-i3911-transport-relocations-final filled the open fields and kept these rows as prior_candidate.
        chain = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_text()))
        evidence = (PACKET / "records.json").relative_to(ROOT).as_posix()
        for i, row in enumerate(rows):
            name = row["packet"].removeprefix(mod.layout.PREFIX)
            shard = json.loads((ROOT / f"research/byte-windows/fp-transport-3911-dec24-{name}.json").read_text())
            window, = (w for w in shard["windows"] if w["start"] == row["start"])
            window = chain.pinned(window, lambda old: old["evidence"] == evidence)
            self.assertEqual(window["relocations"]["pointer"], ["records", i, "surviving_relocations"])


if __name__ == "__main__":
    unittest.main()
