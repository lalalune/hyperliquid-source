"""RE-012 #3911. Static RPC frame poll and dispatch controls."""
import json
from pathlib import Path
import runpy
import struct
import unittest

P = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-b-rpc-alert'
V = runpy.run_path(str(P / 'verify.py'))


class RpcAlert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = V['Image'](V['NODE'])
        cls.ops = V['disassemble'](V['NODE'], V['START'], cls.node.fdes[V['START']]['end'])
        cls.report = json.loads((P / 'records.json').read_text())

    def test_records(self):
        target, _, edges = V['inspect'](V['NODE'])
        self.assertEqual(self.report['target_sha256'], V['SHA'])
        self.assertEqual(target, self.report['target'])
        self.assertEqual(edges, [s for s in (P / 'edges.tsv').read_text().splitlines()
                                 if s.startswith('target\t')])
        rust = self.report['rebuilt']
        code = bytes.fromhex((P / 'rebuilt.hex').read_text())
        self.assertEqual((len(code), V['digest'](code)), (rust['size'], rust['sha256']))
        self.assertNotEqual(target['size'], rust['size'])
        self.assertEqual(self.report['credited_bytes'], 0)
        for side in [target, rust]:
            self.assertEqual(sum(len(t['destinations']) for t in side['dispatch'].values()), 30)

    def test_reject_different_branches_inputs_and_observer(self):
        for addr, op in {
            0x5ab4bfa: 'mov QWORD PTR [rbx+0x58],rax',
            0x5ab4c02: 'ja 5ab4d9d',
            0x5ab4c46: 'lea rax,[rbx+0x28]',
            0x5ab4d9d: 'cmp bpl,0x2',
            0x5ab57ab: 'jne 5ab586c',
            0x5ab57c1: 'mov rcx,QWORD PTR [rbx+0x58]',
            0x5ab58a9: 'call 5c84210',
        }.items():
            with self.subTest(addr=hex(addr)), self.assertRaises(ValueError):
                V['check']({**self.ops, addr: op}, self.node.read, self.node.slots)
        for slot in (0x64e0b18, 0x64df6e8, 0x64e7790, 0x64e7798):
            with self.subTest(slot=hex(slot)), self.assertRaises(ValueError):
                V['check'](self.ops, self.node.read, {**self.node.slots, slot: 0})

    def test_reject_altered_templates_and_site(self):
        for va in (0x93c5ab, 0x445e7d, 0x93c5c4, 0x449e2b, 0x64bb120, 0x43ada2):
            def corrupt(addr, length):
                buf = bytearray(self.node.read(addr, length))
                if addr <= va < addr + length:
                    buf[va-addr] ^= 1
                return bytes(buf)
            with self.subTest(va=hex(va)), self.assertRaises(ValueError):
                V['check'](self.ops, corrupt, self.node.slots)

    def test_reject_wrong_resume(self):
        for field, table in self.report['target']['dispatch'].items():
            def corrupt(addr, length):
                if addr != int(table['base'], 16):
                    return self.node.read(addr, length)
                buf = bytearray(self.node.read(addr, length))
                if field == '0x48':
                    buf[12:20] = buf[16:20] + buf[12:16]
                else:
                    struct.pack_into('<i', buf, 12, 0)
                return bytes(buf)
            with self.subTest(field=field), self.assertRaises(ValueError):
                V['dispatch'](self.ops, corrupt)


if __name__ == '__main__':
    unittest.main()
