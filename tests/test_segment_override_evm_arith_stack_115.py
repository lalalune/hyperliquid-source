"""ES/SS/DS overrides (26/36/3E) are ignored in 64-bit mode (#115).

Both EVM opcode tools rejected every instruction carrying one
(``unsupported opcode 0x3e`` etc.), although e.g. ``3e 66 0f eb c1``
is ``ds por %xmm1,%xmm0`` and ``26 8b 00`` is ``es mov (%rax),%eax``.
Each tool is exercised in its own subprocess because both patch the
shared base decoder at import time.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("evm_arith_opcodes_115", "evm_stack_memory_opcodes_115")
SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import {mod} as m
for hx in {cases!r}:
    try:
        f = m.decode(bytes.fromhex(hx), 0x1000)
        print(hx, "OK", hex(f["op"]), f["len"], f["bytes"].hex(),
              hex(f["target"]) if isinstance(f.get("target"), int) else "-")
    except Exception as e:
        print(hx, "ERR", e)
"""
CASES = ["660febc1", "3e660febc1", "26660febc1", "36660febc1", "663e0febc1",
         "8b00", "268b00", "3e8b00", "3ef20febc1", "f20febc1",
         "e8fbffffff", "3ee8fbffffff", "7405", "3e7405"]


def run(mod):
    code = SNIPPET.format(tools=str(ROOT / "tools"), mod=mod, cases=CASES)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, check=True)
    rows = {}
    for line in out.stdout.splitlines():
        parts = line.split()
        rows[parts[0]] = parts[1:]
    return rows


class SegmentOverrideTest(unittest.TestCase):
    def test_both_tools(self):
        for mod in TOOLS:
            with self.subTest(mod=mod):
                r = run(mod)
                # Plain forms unchanged.
                self.assertEqual(r["660febc1"], ["OK", "0xfeb", "4", "660febc1"])
                self.assertEqual(r["8b00"][:3], ["OK", "0x8b", "2"])
                # Ignored overrides decode like the plain form, +1 length.
                for hx in ("3e660febc1", "26660febc1", "36660febc1", "663e0febc1"):
                    self.assertEqual(r[hx], ["OK", "0xfeb", "5", hx])
                for hx in ("268b00", "3e8b00"):
                    self.assertEqual(r[hx], ["OK", "0x8b", "3", hx])
                # The mandatory-prefix guard still fires behind an override.
                self.assertEqual(r["3ef20febc1"][0], "ERR")
                self.assertEqual(r["f20febc1"][0], "ERR")
                # Prefixed branch/call targets count the stripped
                # byte: ds call .-5 at 0x1000 targets 0x1001, and
                # ds je +5 targets 0x1008 (not 0x1000 / 0x1007).
                self.assertEqual(r["e8fbffffff"][1:], ["0xe8", "5", "e8fbffffff", "0x1000"])
                self.assertEqual(r["3ee8fbffffff"][1:], ["0xe8", "6", "3ee8fbffffff", "0x1001"])
                self.assertEqual(r["7405"][1:], ["0x74", "2", "7405", "0x1007"])
                self.assertEqual(r["3e7405"][1:], ["0x74", "3", "3e7405", "0x1008"])


if __name__ == "__main__":
    unittest.main()
