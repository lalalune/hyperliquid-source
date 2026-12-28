import importlib.util, io, os, pathlib, struct, sys, types, unittest
TOOL = "test_node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18_elf64_shn_xindex"
SIBLING = "node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

def _sections(node):
    e_shoff, = struct.unpack_from("<Q", node, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", node, 0x3A)
    sh0 = struct.unpack_from("<IIQQQQIIQQ", node, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = sh0[6]
    hdrs = [struct.unpack_from("<IIQQQQIIQQ", node, e_shoff + i * e_shentsize)
            for i in range(e_shnum)]
    strtab = hdrs[e_shstrndx]
    out = {}
    for vals in hdrs:
        end = node.index(b"\x00", strtab[4] + vals[0])
        out[node[strtab[4] + vals[0]:end].decode()] = vals
    return out

def _mutant_sections(node):
    # Off-by-one section count plus a zeroed sh_offset: the base
    # test only checks .shstrtab is present (and its size once),
    # so both errors pass it.
    out = _sections(node)
    vals = list(out[".shstrtab"]); vals[4] = 0
    out[".shstrtab"] = tuple(vals)
    out[".phantom"] = (0, 1, 0, 0, 0, 0, 0, 0, 1, 0)
    return out

def _run_candidate(sections_fn):
    stub = types.ModuleType(SIBLING)
    stub.sections = sections_fn
    sys.modules[SIBLING] = stub
    spec = importlib.util.spec_from_file_location(TOOL, _path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    suite = unittest.TestLoader().loadTestsFromModule(mod)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite)

class T(unittest.TestCase):
    def test_phantom_section_and_wrong_offset_are_caught(self):
        result = _run_candidate(_mutant_sections)
        self.assertFalse(result.wasSuccessful(),
                         "candidate test passed a sections() with a phantom "
                         "section and a zeroed .shstrtab sh_offset")
    def test_well_formed_control(self):
        result = _run_candidate(_sections)
        self.assertTrue(result.wasSuccessful(),
                        "candidate test failed a correct sections()")
