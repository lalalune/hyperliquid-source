import importlib.util
import pathlib
import struct
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "packet_env_pair_x5_static",
        tools / "packet_env_pair_x5_static.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _elf(ntext):
    names = b"\0.text\0.shstrtab\0"
    shoff = 64 + len(names)
    secs = [(0,) * 10]
    secs += [(1, 1, 0, 0x1000 * (i + 1), 0, 5, 0, 0, 1, 0)
             for i in range(ntext)]
    secs.append((7, 3, 0, 0, 64, len(names), 0, 0, 1, 0))
    hdr = bytearray(64)
    hdr[:4] = b"\x7fELF"
    hdr[4] = 2
    hdr[5] = 1
    struct.pack_into("<Q", hdr, 0x28, shoff)
    struct.pack_into("<HHH", hdr, 0x3a, 64, len(secs), len(secs) - 1)
    return (bytes(hdr) + names
            + b"".join(struct.pack("<IIQQQQIIQQ", *s) for s in secs))


class DuplicateSectionTest(unittest.TestCase):
    def test_duplicate_text_section_refused(self):
        m = _load()
        with self.assertRaises(ValueError):
            m.sections(_elf(2))

    def test_single_text_section_unchanged(self):
        m = _load()
        self.assertEqual(m.sections(_elf(1))[".text"]["addr"], 0x1000)


if __name__ == "__main__":
    unittest.main()
