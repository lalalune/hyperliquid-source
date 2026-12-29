import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None, xmm2=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(*values):
    # values are dwords low-to-high
    return sum(value << (32 * index)
               for index, value in enumerate(values))


class MonitorTests(unittest.TestCase):
    def test_monitor_mwait(self):
        # 0f 01 c8/c9: monitor/mwait; 0f 01 fa/fb: the AMD
        # monitorx/mwaitx forms. All return at once in this model.
        for raw, name in (([0x0F, 0x01, 0xC8], "monitor"),
                          ([0x0F, 0x01, 0xC9], "mwait"),
                          ([0x0F, 0x01, 0xFA], "monitorx"),
                          ([0x0F, 0x01, 0xFB], "mwaitx")):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), (name, 3))
            run(raw)


if __name__ == "__main__":
    unittest.main()
