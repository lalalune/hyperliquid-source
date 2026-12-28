import importlib.util, os, pathlib, unittest
TOOL = "big_dispose_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def build(alias):
    mem = m.Memory()
    control = mem.alloc(0x48); state = mem.alloc(m.STATE_SIZE)
    buf = mem.alloc(0x20)
    mem.write_qword(control + m.STATE_PTR_OFF, state)
    mem.write_qword(state + m.STATE_STRING_LIST,
                    state + m.STATE_STRING_LIST)
    mem.write_qword(state + m.STATE_VEC1_BEGIN, buf)
    mem.write_qword(state + m.STATE_VEC1_CAP, buf + 0x20)
    if alias:
        mem.write_qword(state + m.STATE_VEC2_BEGIN, buf)
        mem.write_qword(state + m.STATE_VEC2_CAP, buf + 0x20)
    return mem, control, state, buf
class T(unittest.TestCase):
    def test_defect_aliased_vector_buffers_double_free(self):
        mem, control, state, buf = build(True)
        with self.assertRaises(ValueError):
            m.big_dispose(mem, control, {})
        self.assertEqual(mem.freed, [])
    def test_control(self):
        mem, control, state, buf = build(False)
        trace = m.big_dispose(mem, control, {})
        self.assertEqual(trace["freed"], [(buf, 0x20), (state, m.STATE_SIZE)])
if __name__ == "__main__": unittest.main()
