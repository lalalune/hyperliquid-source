import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "legacy" / "inv.py"


def elf(shnum=2, shstrndx=1, shentsize=64, shoff=64, name_off=1,
        sec_off=None, sec_size=None, truncate=None):
    """Minimal ELF64 LE: null section + .shstrtab."""
    shstr = b"\0.shstrtab\0"
    data = bytearray(64 + 64 * 2 + len(shstr))
    data[:4] = b"\x7fELF"
    data[4] = 2
    data[5] = 1
    struct.pack_into("<HH", data, 0x10, 3, 0x3E)
    struct.pack_into("<Q", data, 0x28, shoff)
    struct.pack_into("<HHH", data, 0x3A, shentsize, shnum, shstrndx)
    off = 64 + 128
    data[off:off + len(shstr)] = shstr
    struct.pack_into(
        "<IIQQQQIIQQ", data, 128, name_off, 3, 0, 0,
        off if sec_off is None else sec_off,
        len(shstr) if sec_size is None else sec_size, 0, 0, 1, 0)
    return bytes(data[:truncate] if truncate else data)


def mutated(index, value):
    data = bytearray(elf())
    data[index] = value
    return bytes(data)


def run(data):
    with tempfile.TemporaryDirectory() as td:
        binary = pathlib.Path(td) / "bin"
        out = pathlib.Path(td) / "out.json"
        binary.write_bytes(data)
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(binary), str(out)],
            capture_output=True, text=True)
        report = json.loads(out.read_text()) if out.exists() else None
        return result, report


class InvTests(unittest.TestCase):
    def test_valid_minimal_elf(self):
        result, report = run(elf())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(report["elf_type"], "DYN (PIE)")
        self.assertEqual(report["machine"], "x86-64")
        self.assertEqual(report["sections"], {".shstrtab": 11})

    def test_malformed_elf_refused_cleanly(self):
        cases = {
            "truncated_header": elf(truncate=20),
            "shoff_beyond_eof": elf(shoff=10 ** 6),
            "shstrndx_oob": elf(shstrndx=9),
            "shentsize_small": elf(shentsize=8),
            "name_off_beyond_eof": elf(name_off=10 ** 5),
            "string_table_beyond_eof": elf(sec_off=10 ** 5, sec_size=50),
            "shnum_zero": elf(shnum=0),
            "wrong_magic": mutated(0, 0),
            "class_32": mutated(4, 1),
            "big_endian": mutated(5, 2),
        }
        for name, data in cases.items():
            with self.subTest(name=name):
                result, _ = run(data)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("ValueError: malformed ELF", result.stderr)
                self.assertNotIn("struct.error", result.stderr)
                self.assertNotIn("IndexError", result.stderr)


if __name__ == "__main__":
    unittest.main()
