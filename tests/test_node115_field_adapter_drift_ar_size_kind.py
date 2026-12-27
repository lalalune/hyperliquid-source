import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "node115_prior_corpus"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    sys.modules.setdefault(_n, _m)
import struct, types  # noqa: E402
_bp = types.ModuleType("build_provenance")
_bp.program_headers = lambda data: []
sys.modules.setdefault("build_provenance", _bp)
import node115_field_adapter_drift as mod  # noqa: E402
def _hdr(name, size):
    return (name.ljust(16) + b"0".ljust(12) + b"0".ljust(6)
            + b"0".ljust(6) + b"100644".ljust(8) + size.ljust(10)
            + b"`\n")
def _archive(size, body):
    names = (mod.MEMBER + "/\n").encode()
    return (b"!<arch>\n" + _hdr(b"//", str(len(names)).encode())
            + names + (b"\n" if len(names) % 2 else b"")
            + _hdr(b"/0", size) + body)
class T(unittest.TestCase):
    def test_plain_decimal_size_unchanged(self):
        body, _ = mod.archive_member(_archive(b"10", b"0123456789"))
        self.assertEqual(body, b"0123456789")
    def test_non_decimal_sizes_refused(self):
        for size, body in ((b"1_0", b"0123456789"), (b"+8", b"01234567"),
                           (b"-8", b"01234567")):
            with self.assertRaises(mod.EvidenceError):
                mod.archive_member(_archive(size, body))
    def test_image_kind_exact_int(self):
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", elf, 16, 1)
        struct.pack_into("<H", elf, 18, 62)
        struct.pack_into("<H", elf, 58, 64)
        mod.Image(bytes(elf), 1)
        for kind in (True, 1.0, "1"):
            with self.assertRaises(mod.EvidenceError):
                mod.Image(bytes(elf), kind)
if __name__ == "__main__":
    unittest.main()
