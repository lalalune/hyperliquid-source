import importlib.util, pathlib, struct, sys, types, unittest
TOOL = "re002_node115_versioned_imports"
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
elf = types.ModuleType("foundation_libstdcxx_abi")
elf.DT_VERNEED = 0x6ffffffe
elf.VERNEED = struct.Struct("<HHIII")   # version, cnt, file, aux, next
elf.VERNAUX = struct.Struct("<IHHII")   # hash, flags, other, name, next
elf.SYM = struct.Struct("<IBBHQQ")      # name, info, other, shndx, value, size
def need(cond, msg):
    if not cond:
        raise ValueError(msg)
elf.need = need
DYNSTR = b"\0libc.so.6\0GLIBC_2.39\0foo\0bar\0"
SECTIONS = {
    ".dynstr": {"offset": 0, "size": len(DYNSTR), "addr": 0x1000},
    ".gnu.version_r": {"offset": 100, "size": 64, "addr": 0x2000},
    ".dynsym": {"offset": 200, "size": 3 * elf.SYM.size, "addr": 0x3000},
    ".gnu.version": {"offset": 300, "size": 6, "addr": 0x4000},
}
elf.read_elf_sections = lambda data: SECTIONS
elf.single_section = lambda sections, name: sections[name]
elf.read_dynamic = lambda data, sections: {"values": {elf.DT_VERNEED: 0x2000}}
elf.read_version_need = lambda data, sections, dynamic, text: {"count": 1, "indices": [20]}
elf.read_symbols = lambda data, sections, dynamic, indices: {"symbols": 3}
sys.modules["foundation_libstdcxx_abi"] = elf
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def image():
    data = bytearray(512)
    data[:len(DYNSTR)] = DYNSTR
    libc = DYNSTR.index(b"libc.so.6"); glibc = DYNSTR.index(b"GLIBC_2.39")
    foo = DYNSTR.index(b"foo"); bar = DYNSTR.index(b"bar")
    elf.VERNEED.pack_into(data, 100, 1, 1, libc, 16, 0)
    elf.VERNAUX.pack_into(data, 116, 0x1234, 0, 20, glibc, 0)
    for i, (name, raw) in enumerate([(foo, 20 | 0x8000), (bar, 20), (foo, 0)]):
        elf.SYM.pack_into(data, 200 + i * elf.SYM.size, name, 0x12, 0, 0, 0, 0)
        struct.pack_into("<H", data, 300 + i * 2, raw)
    return bytes(data)

class T(unittest.TestCase):
    def test_defect(self):
        # A hidden versym entry (index | 0x8000) is a hidden version
        # definition, not an import of GLIBC_2.39; only the plain
        # index-20 symbol is a selected import.
        imports = m.derive(image())["imports"]
        self.assertEqual([(x["name"], x["version_index"]) for x in imports],
                         [("bar", 20)])
    def test_control(self):
        # The plain index-20 import joins to libc/GLIBC_2.39 in both
        # versions.
        imports = m.derive(image())["imports"]
        plain = [x for x in imports if x["name"] == "bar"]
        self.assertEqual(len(plain), 1)
        self.assertEqual((plain[0]["library"], plain[0]["version"]),
                         ("libc.so.6", "GLIBC_2.39"))
if __name__ == "__main__":
    unittest.main()
