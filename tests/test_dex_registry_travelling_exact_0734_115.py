"""verify.py: a travelling line is the exact (file, line) row, not a substring/column match."""
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-dex-registry-line-only-owners"
PATH = "base/src/bucket_guard.rs"
LOOPS = {0x23EA310: 0x23EBEA0, 0x58FC770: 0x5901DD0, 0x5900070: 0x5909B30}
CALLERS = {0x23EA310: (0x2C3CB80, 0x2C3CF30), 0x58FC770: (0x5598040, 0x559C760),
           0x5900070: (0x559CD60, 0x559D110)}


def run(line):
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        packet = td / "research/work-items/RE-007-node115-dex-registry-line-only-owners"
        packet.mkdir(parents=True)
        shutil.copy(PACKET / "verify.py", packet / "verify.py")
        rows = ["address\tbytes\tfirst_party_locations\tload_sites\tdecision\trule",
                f"0x1000\t16\t{PATH}:{line}:1\t0x1000\tundecided\tR7"]
        rows += [f"{a:#x}\t16\t{PATH}:118:1\t{a:#x}\torderbook\tR4" for a in LOOPS]
        (packet / "table.tsv").write_text("\n".join(rows) + "\n")
        own = td / "research/work-items/RE-001-node115-ownership-rules"
        own.mkdir(parents=True)
        (own / "travelling-lines.tsv").write_text(
            "file\tline\tcomponent\treason\tfunctions\n"
            f"{PATH}\t118\tfoundation\tutility\t29\n")
        (td / "tools").mkdir()
        data = bytearray(0x4000)
        secs = {".text": {"address": 0x1000, "size": 0x100, "offset": 0x1000, "type": 1},
                ".rodata": {"address": 0x2000, "size": 0x2000, "offset": 0x2000, "type": 1},
                ".rela.dyn": {"address": 0, "size": 24, "offset": 0x3800, "type": 4}}
        data[0x1000:0x1007] = b"\x48\x8d\x05" + struct.pack("<i", 0x2000 - 0x1007)
        for i, a in enumerate(LOOPS):
            off = 0x1100 + 0x100 * i
            data[off:off + 7] = b"\x48\x8d\x05" + struct.pack("<i", 0x2000 - (a + 7))
            secs[f".text{i}"] = {"address": a, "size": 16, "offset": off, "type": 1}
        struct.pack_into("<QQII", data, 0x2000, 0, len(PATH), 118, 1)
        data[0x3000:0x3000 + len(PATH)] = PATH.encode()
        struct.pack_into("<QQq", data, 0x3800, 0x2000, 8, 0x3000)
        # the undecided row's site loads its own claimed line
        struct.pack_into("<QQq", data, 0x3818, 0x2100, 8, 0x3000)
        secs[".rela.dyn"]["size"] = 48
        data[0x1000:0x1007] = b"\x48\x8d\x05" + struct.pack("<i", 0x2100 - 0x1007)
        struct.pack_into("<QQII", data, 0x2100, 0, len(PATH), line, 1)
        bodies = {}
        for a, loop in LOOPS.items():
            bodies[a] = b"\xe8" + struct.pack("<i", loop - (a + 5)) + bytes(11)
            for c in CALLERS[a]:
                bodies[c] = b"\xe8" + struct.pack("<i", a - (c + 5)) + bytes(11)
        fdes = {a: {"end": a + 16} for a in [0x1000, *LOOPS, *(c for v in CALLERS.values() for c in v)]}
        (td / "tools/unwind_compare_115.py").write_text(
            "import types\n"
            f"DATA = bytes.fromhex({bytes(data).hex()!r})\n"
            f"SECS = {secs!r}\nBODIES = {bodies!r}\nFDES = {fdes!r}\n"
            "def load_target():\n"
            "    return types.SimpleNamespace(data=DATA, secs=SECS, fdes=FDES,\n"
            "        body=lambda a, n: BODIES.get(a, DATA[a:a+n])[:n])\n")
        return subprocess.run([sys.executable, str(packet / "verify.py")],
                              capture_output=True, text=True)


class TravellingExact(unittest.TestCase):
    def test_exact_row_passes(self):
        got = run(118)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn("PASS", got.stdout)

    def test_functions_column_is_not_the_line(self):
        got = run(29)  # 29 is the functions count on the 118 row, not a travelling line
        self.assertNotEqual(got.returncode, 0, got.stdout + got.stderr)


if __name__ == "__main__":
    unittest.main()
