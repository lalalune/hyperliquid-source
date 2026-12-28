import importlib.util, os, pathlib, unittest
TOOL = "error_wrap_dispatch_50df400_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class Env:
    def __init__(self, swap=False):
        self.calls = []; self.swap = swap
    def wrap(self, desc_id, descriptor):
        if self.swap:
            self.drop_b = lambda word: self.calls.append(("foreign", word))
        return 7
    def cleanup(self, value): self.calls.append(("cleanup", value))
    def drop_b(self, word): self.calls.append(("orig", word))
    def drop_tagged(self, a, tag, zero): self.calls.append(("tagged", a, tag, zero))
def mem_with_tag(tag):
    mem = bytearray(0x18); mem[0:8] = tag.to_bytes(8, "little")
    mem[0x10:0x18] = (0xBEEF).to_bytes(8, "little"); return mem
class T(unittest.TestCase):
    def test_defect_wrap_cannot_redirect_drop_b(self):
        env = Env(swap=True)
        self.assertEqual(m.error_wrap(mem_with_tag(1 << 63), 0, 0, env), 7)
        self.assertEqual(env.calls, [("orig", 0xBEEF)])
    def test_control(self):
        env = Env()
        self.assertEqual(m.error_wrap(mem_with_tag(1 << 63), 0, 0, env), 7)
        self.assertEqual(env.calls, [("orig", 0xBEEF)])
if __name__ == "__main__": unittest.main()
