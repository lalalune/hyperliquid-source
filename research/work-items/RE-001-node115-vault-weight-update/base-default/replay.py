"""Bind first fallback writes to the actual loop input in static memory."""
from pathlib import Path
import runpy
import sys

sys.path.insert(0, "tools")
import vault_base_conversion115 as v

here = Path(__file__).resolve().parent
trace = runpy.run_path(str(here.parent / "held-default/replay.py"))
start = 0x44e9f40
trace["check"]("BaseFallback", start, 0x44e9f8d, 0x64fda80, 0x648c498,
               0x44db370, 0x44db3fa, 0x44db395, 0x44a9472, 0x44a96d9, "start: 0,", 120)
if not (trace["b"]["rel"][0x64e6d20][:2] == (8, v.LOOP)):
    raise AssertionError()
window = trace["window"]
window(0x44a9430, 0x44a97af, 0x44a9480, 0x44a94ad)
window(v.LOOP, 0x3bebd62, v.LOOP, 0x3bebd62)


class Initialized(v.Harness):
    def fresh(self, case):
        super().fresh(case)
        m = self.machine
        mem = m.memory
        mem.put_bytes(v.SELF, bytes([self.fill])*120)
        if not (m.run(start, {v.RDI: v.SELF}) == v.SELF):
            raise AssertionError()
        buf = bytes(mem.heap[v.SELF-v.HEAP_BASE:v.SELF-v.HEAP_BASE+120])
        print("cell", buf.hex())
        if not (buf[116:] == bytes([self.fill])*4):
            raise AssertionError()
        if self.offset:
            mem.write(v.SELF+self.offset, 8, self.value)
        return bytes(mem.heap[:v.USED])


h = Initialized(v.load_image())
for h.fill in (0, 0xa5, 255):
    for h.offset, h.value in [(0, 0), (0x48, 1), (0x48, 1 << 63), (0x50, 7)]:
        result, events = h.run(v.Case("empty", "deque", [], []))
        expect = h.value if h.offset == 0x48 else 0
        print(hex(h.offset), h.value, result, events)
        if not (result == ("ok", expect, 0, 0, expect) and not events):
            raise AssertionError()
