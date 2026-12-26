"""The dex-registry line-only owners verify.py must pin its 54 rows: a dropped row is not a pass."""
import csv
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-dex-registry-line-only-owners"
LOOPS = {0x23EA310: 0x23EBEA0, 0x58FC770: 0x5901DD0, 0x5900070: 0x5909B30}
CALLERS = {0x23EA310: (0x2C3CB80, 0x2C3CF30), 0x58FC770: (0x5598040, 0x559C760), 0x5900070: (0x559CD60, 0x559D110)}


def run_with_rows(n_undecided):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        packet = root / "research/work-items/RE-007-node115-dex-registry-line-only-owners"
        packet.mkdir(parents=True)
        (root / "tools").mkdir()
        (root / "research/work-items/RE-001-node115-ownership-rules").mkdir(parents=True)
        (root / "research/work-items/RE-001-node115-ownership-rules/travelling-lines.tsv").write_text("")
        shutil.copy(PACKET / "verify.py", packet / "verify.py")
        rows = []
        for i in range(n_undecided):
            rows.append(dict(address=hex(0x1000000 + i * 0x1000), bytes="16", first_party_locations="", load_sites="", decision="undecided", rule=""))
        for a in LOOPS:
            rows.append(dict(address=hex(a), bytes="16", first_party_locations="", load_sites="", decision="orderbook", rule="R4"))
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=list(rows[0]), delimiter="\t")
        w.writeheader(); w.writerows(rows)
        (packet / "table.tsv").write_text(buf.getvalue())
        fdes = {}
        for r in rows:
            a = int(r["address"], 16); fdes[a] = {"end": a + 16}
        for a, cs in CALLERS.items():
            for c in cs:
                fdes[c] = {"end": c + 16}
        stub = (
            "import struct\n"
            f"LOOPS={LOOPS!r}\nCALLERS={CALLERS!r}\nFDES={fdes!r}\n"
            "class T:\n"
            "    secs={'.rela.dyn':{'offset':0,'size':0}}\n    data=b''\n    fdes=FDES\n"
            "    def body(self, fn, size):\n"
            "        target = LOOPS.get(fn) or next((a for a, cs in CALLERS.items() if fn in cs), fn + 16)\n"
            "        return b'\\xe8' + struct.pack('<i', target - fn - 5) + b'\\x90' * 11\n"
            "def load_target(): return T()\n"
        )
        (root / "tools/unwind_compare_115.py").write_text(stub)
        return subprocess.run([sys.executable, "-B", str(packet / "verify.py")], capture_output=True, text=True)


class DexRegistryLineOnlyRows(unittest.TestCase):
    def test_54_rows_pass_and_53_are_refused(self):
        ok = run_with_rows(51)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("rows 54", ok.stdout)
        dropped = run_with_rows(50)
        self.assertNotEqual(dropped.returncode, 0, dropped.stdout + dropped.stderr)


if __name__ == "__main__":
    unittest.main()
