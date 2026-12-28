import importlib.util, io, os, pathlib, struct, sys, types, unittest
TOOL = "test_node115_lu_miss_caller_2site_singlewalk_dw_eh_pe_enc_size"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_mode = {"v": "correct"}
_stub = types.ModuleType("node115_lu_miss_caller_2site_singlewalk")
_stub.ENC_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}
def _uleb(buf, p):
    v = 0; shift = 0
    while True:
        b = buf[p]; p += 1; v |= (b & 0x7F) << shift; shift += 7
        if not b & 0x80: return v, p
def _parse_eh_frame(elf):
    shoff = struct.unpack_from("<Q", elf, 0x28)[0]
    _entsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 0x3A)
    headers = [struct.unpack_from("<IIQQQQIIQQ", elf, shoff + 64 * i) for i in range(e_shnum)]
    strhdr = headers[e_shstrndx]
    strtab = elf[strhdr[4]:strhdr[4] + strhdr[5]]
    eh_hdr = None
    for h in headers:
        if strtab[h[0]:].split(b"\x00")[0] == b".eh_frame": eh_hdr = h
    eh = elf[eh_hdr[4]:eh_hdr[4] + eh_hdr[5]]; eh_va = eh_hdr[3]
    cie_len = struct.unpack_from("<I", eh, 0)[0]
    p = eh.index(b"zPR\x00") + 4
    _v, p = _uleb(eh, p); _v, p = _uleb(eh, p); _v, p = _uleb(eh, p)
    aug_len, p = _uleb(eh, p)
    fmt = eh[p] & 0x0F
    if _mode["v"] == "correct":
        if fmt not in (0x00, 0x01, 0x02, 0x03, 0x04, 0x09, 0x0A, 0x0B, 0x0C):
            raise ValueError("reserved DW_EH_PE format")
    elif fmt == 0x05:  # wrong: only 0x05 is rejected
        raise ValueError("reserved DW_EH_PE format")
    fde_off = 4 + cie_len
    _flen, _cid, rel, rng = struct.unpack_from("<IIiI", eh, fde_off)
    target = eh_va + fde_off + 8 + rel
    return [(target, target + rng)]
_stub.parse_eh_frame = _parse_eh_frame
sys.modules["node115_lu_miss_caller_2site_singlewalk"] = _stub

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromModule(m)
    return unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite).wasSuccessful()
class T(unittest.TestCase):
    def test_defect_wrong_implementation_is_caught(self):
        # A parse_eh_frame that rejects only reserved format 0x05 and accepts 0x06/0x07/0x0D/0x0E/0x0F passes the base test but must fail the patched loop over every reserved format nibble.
        _mode["v"] = "wrong"
        self.assertFalse(_suite_ok())
    def test_well_formed_control(self):
        _mode["v"] = "correct"
        self.assertTrue(_suite_ok())
