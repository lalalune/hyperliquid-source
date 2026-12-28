import importlib.util, io, os, pathlib, sys, types, unittest
TOOL = "test_node115_lockwait_caller_1site_bitmapdrain_dw_eh_pe_enc_size"
SIBLING = "node115_lockwait_caller_1site_bitmapdrain"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_CORRECT = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}
# Reserved format 0x0D given a fixed size: a parser consulting this
# table would accept a reserved personality encoding instead of
# raising, yet every asserted entry is still correct.
_MUTANT = {**_CORRECT, 0x0D: 8}

def _run_candidate(enc_size):
    stub = types.ModuleType(SIBLING)
    stub.ENC_SIZE = enc_size
    def parse_eh_frame(elf):
        idx = elf.index(b"zPR\x00")
        p_enc = elf[idx + 8] & 0x0F
        if p_enc in (0x01, 0x09) or p_enc in enc_size:
            return [(0x4000, 0x4020)]
        raise ValueError("reserved DW_EH_PE encoding")
    stub.parse_eh_frame = parse_eh_frame
    sys.modules[SIBLING] = stub
    spec = importlib.util.spec_from_file_location(TOOL, _path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    suite = unittest.TestLoader().loadTestsFromModule(mod)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite)

class T(unittest.TestCase):
    def test_reserved_enc_size_entry_is_caught(self):
        result = _run_candidate(_MUTANT)
        self.assertFalse(result.wasSuccessful(),
                         "candidate test passed an ENC_SIZE carrying the "
                         "reserved 0x0D format")
    def test_well_formed_control(self):
        result = _run_candidate(_CORRECT)
        self.assertTrue(result.wasSuccessful(),
                        "candidate test failed a correct ENC_SIZE")
