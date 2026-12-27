import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import user_value_visitor_115 as packet


def make_elf(secs):
    names = b"\0"; offs = []
    for s in secs:
        offs.append(len(names)); names += s[0].encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for s, no in zip(secs, offs):
        n, t, f, a, blob = s
        off = len(body); body += blob; rows.append((no, t, f, a, off, len(blob)))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names))]
    for no,t,f,a,off,size in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,0,0,1,0)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)

TEXT_VA = 0x1000


def chain(name):
    return b''.join(bytes([0x80, 0x7E, i, name[i]])
                    for i in range(1, 16))


def elf_with(code):
    return make_elf([('.text', 1, 6, TEXT_VA, code)])


class ByteChainTests(unittest.TestCase):
    def test_both_chains(self):
        code = (b'\x83\xf8p' + chain(b'perp_to_position')
                + b'\x83\xf8n' + chain(b'n_open_positions'))
        data = elf_with(code)
        self.assertEqual(
            packet.byte_chains(data, TEXT_VA, TEXT_VA + len(code)),
            ['n_open_positions', 'perp_to_position'])

    def test_duplicate_head_cmp_still_decodes(self):
        # An unrelated second cmp eax, 'p' in the function must
        # not make the perp_to_position chain headless.
        code = (b'\x83\xf8p\x83\xf8p' + chain(b'perp_to_position')
                + b'\x83\xf8n' + chain(b'n_open_positions'))
        data = elf_with(code)
        self.assertEqual(
            packet.byte_chains(data, TEXT_VA, TEXT_VA + len(code)),
            ['n_open_positions', 'perp_to_position'])

    def test_duplicate_chain_names_key_once(self):
        code = (b'\x83\xf8p' + chain(b'perp_to_position')
                + chain(b'perp_to_position')
                + b'\x83\xf8n' + chain(b'n_open_positions'))
        data = elf_with(code)
        self.assertEqual(
            packet.byte_chains(data, TEXT_VA, TEXT_VA + len(code)),
            ['n_open_positions', 'perp_to_position'])


if __name__ == '__main__':
    unittest.main()
