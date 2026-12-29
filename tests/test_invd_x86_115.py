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


class InvdTests(unittest.TestCase):
    def test_clts_invd_wbinvd(self):
        # 0f 06 / 0f 08 / 0f 09: clts, invd, wbinvd decode and
        # step without touching interpreter state.
        for raw, name in (([0x0F, 0x06], "clts"),
                          ([0x0F, 0x08], "invd"),
                          ([0x0F, 0x09], "wbinvd")):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), (name, 2))
            run(raw)

    def test_invlpg(self):
        # 0f 01 38: invlpg [rax] forms the address only.
        row = x86_115.decode(window([0x0F, 0x01, 0x38]), 0)
        self.assertEqual((row.op, row.size), ("invlpg", 3))
        run([0x0F, 0x01, 0x38], regs={0: 0x1000})

    def test_wbnoinvd_stays_separate(self):
        # f3 0f 09 is WBNOINVD, not WBINVD.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF3, 0x0F, 0x09]), 0)


if __name__ == "__main__":
    unittest.main()
