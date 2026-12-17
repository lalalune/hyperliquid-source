"""Connect the two independently compiled compression probes to node #115."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections


def digest(data):
    return hashlib.sha256(data).hexdigest()


class TcpCompressionCollectorTests(unittest.TestCase):
    def test_first_row_call_and_literals(self):
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(digest(node), 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        text, = [s for s in sections(node) if s['name'] == '.text']
        bias = text['offset'] - text['address']
        registry = json.loads((ROOT / 'research/byte-windows.json').read_bytes())
        caller, callee = 0x477D970, 0x4782260
        rows = {w['start']: w for w in registry['windows'] if w['target'] == 'node115'
                and w['start'] in (caller, callee)}
        old = rows[caller]['prior_candidate']
        self.assertEqual(old['comparison_mode'], 'extent-mismatch')
        self.assertEqual(old['source']['length'], 1039)
        raw = bytes.fromhex((ROOT / old['source']['path']).read_text())
        off = old['source']['offset']
        self.assertEqual(digest(raw[off:off+1039]), old['source']['body_sha256'])
        packet = (ROOT / rows[caller]['evidence']).parent
        rejected = (packet / 'iterator-negative.bin').read_bytes()
        self.assertEqual(len(rejected), 405)
        self.assertEqual(digest(rejected), '3cbbebf9503254439e937407ac3eb7fe0697ec0db694e984223bd00bc5357c52')
        literals = {}
        for addr, size, owner, count in [(caller, 780, 'rust-alloc', 8), (callee, 406, 'rust-core', 2)]:
            w = rows[addr]
            self.assertEqual((w['end'], w['dependency']), (addr + size, owner))
            self.assertNotIn('comparison_mode', w)
            self.assertIsNone(w['relocations'])
            path = ROOT / w['evidence']
            rec, = json.loads(path.read_bytes())['records']
            self.assertEqual(w['id'], rec['id'])
            build, = rec['builds']
            self.assertEqual(len(build['fields']), count)
            code = bytearray((path.parent / 'unlinked-code.bin').read_bytes())
            self.assertEqual(digest(code), rec['unlinked_sha256'])
            literals[addr] = []
            for off, kind, symbol, dest, addend in build['fields']:
                self.assertEqual(code[off:off+4], bytes(4))
                if kind == 2:
                    literals[addr].append((symbol, dest))
                struct.pack_into('<i', code, off, dest + addend - addr - off)
            self.assertEqual(code, node[addr+bias:addr+bias+size])
            self.assertEqual(digest(code), w['target_body_sha256'])
            self.assertEqual(code, (ROOT / w['source']['path']).read_bytes())
        self.assertEqual(len(literals[callee]), 2)
        self.assertEqual(literals[caller], literals[callee])
        self.assertEqual(node[caller+bias+32], 0xE8)
        self.assertEqual(caller + 37 + struct.unpack_from('<i', node, caller+bias+33)[0], callee)
