"""Actual Node115 byte/RELA corruption controls; no captured execution."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import node115_cli_command_factory as factory
from elf_index import sections

class Node115FactoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.spec = json.loads((factory.PACKET / 'spec.json').read_text())
        cls.secs = sections(cls.blob)
        if hashlib.sha256(cls.blob).hexdigest() != factory.TARGET:
            raise ValueError('Actual115 required, no synthetic substitute or skip')

    def offset(self, va):
        s = next(s for s in self.secs if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return s['offset'] + va - s['address']

    def changed(self, va, mask=1):
        value = bytearray(self.blob)
        value[self.offset(va)] ^= mask
        return value

    def test_actual_producer_and_non_global_required_names(self):
        record = factory.collect(self.blob, self.spec)
        self.assertEqual((len(record['commands']), len(record['arguments'])), (14, 24))
        self.assertEqual(sum(d['requiredNameAppendBit'] for d in record['arguments']), 14)
        self.assertFalse(any(d['globalBit'] for d in record['arguments']))
        profile = [d for d in record['arguments'] if d['command'] == 'change-validator-profile']
        self.assertEqual([d['argument'] for d in profile], ['abci-state-fln', 'node-ip', 'name', 'description', 'unjailed', 'disable-delegations', 'commission-bps', 'signer'])
        self.assertEqual([d['rawFlags'] for d in profile], ['0x425','0x424','0x424','0x424','0x404','0x424','0x424','0x424'])

    def test_registration_displacement_control(self):
        d = self.spec['arguments'][0]
        mutated = self.changed(int(d['registration'],16)+2)
        with self.assertRaisesRegex(ValueError, 'registration slot'):
            factory.derive_declarations(mutated, self.secs, self.spec)

    def test_literal_pointer_control(self):
        d = self.spec['arguments'][0]
        mutated = self.changed(int(d['pointerDefinition'],16)+3)
        with self.assertRaisesRegex(ValueError, 'declaration name'):
            factory.derive_declarations(mutated, self.secs, self.spec)

    def test_literal_length_control(self):
        d = self.spec['arguments'][0]
        w = self.spec['witnesses'][d['lengthStore']]
        mutated = self.changed(int(w['va'],16)+len(bytes.fromhex(w['bytes']))-4)
        with self.assertRaisesRegex(ValueError, 'declaration name'):
            factory.derive_declarations(mutated, self.secs, self.spec)

    def test_required_flag_control(self):
        d = self.spec['arguments'][0]
        w = self.spec['witnesses'][d['settings']['site']]
        mutated = self.changed(int(w['va'],16)+len(bytes.fromhex(w['bytes']))-4)
        with self.assertRaisesRegex(ValueError, 'declaration flags'):
            factory.derive_declarations(mutated, self.secs, self.spec)

    def test_vtable_header_control(self):
        v = self.spec['validators'][0]['validatorCandidates'][0]
        with self.assertRaisesRegex(ValueError, 'vtable header'):
            factory.derive_validators(self.changed(int(v['vtable'],16)), self.secs, self.spec)

    def test_actual_rela_target_control(self):
        w = self.spec['validators'][0]['validatorCandidates'][0]['writers'][0]
        value = bytearray(self.blob)
        offset = next(sec['offset'] + n for sec in self.secs if sec['type'] == 4
                      for n in range(0,sec['size'],24)
                      if struct.unpack_from('<Q',self.blob,sec['offset']+n)[0] == int(w['slot'],16))
        value[offset+16] ^= 1
        with self.assertRaisesRegex(ValueError, 'vtable RELA writer'):
            factory.derive_validators(value, self.secs, self.spec)

    def test_duplicate_actual_rela_writer_control(self):
        w = self.spec['validators'][0]['validatorCandidates'][0]['writers'][0]
        value = bytearray(self.blob)
        sec = next(s for s in self.secs if s['type'] == 4)
        struct.pack_into('<QQq',value,sec['offset'],int(w['slot'],16),8,int(w['addend'],16))
        with self.assertRaisesRegex(ValueError, 'vtable RELA writer'):
            factory.derive_validators(value, self.secs, self.spec)

    def test_actual_fde_extent_control(self):
        f = self.spec['functions'][0]
        with self.assertRaises(ValueError):
            factory.derive_functions(self.changed(int(f['fde'],16)+12), self.secs, self.spec)

    def test_actual_lsda_encoding_control(self):
        f = self.spec['functions'][1]
        table = factory.lsda_table(self.blob, self.secs, f)
        with self.assertRaisesRegex(ValueError, 'LSDA call-site encoding'):
            factory.lsda_table(self.changed(int(table['callSiteEncodingVA'],16)), self.secs, f)

    def test_validator_body_control_and_public_digest_gate(self):
        changed = self.changed(0x565454a)
        with self.assertRaisesRegex(ValueError, 'body identity'):
            factory.derive_functions(changed, self.secs, self.spec)
        with self.assertRaisesRegex(ValueError, 'target identity'):
            factory.collect(changed, self.spec)

    def test_packet_verifier_closed_inventory(self):
        # Nested follow-up directories must carry MANIFEST.json rows; the packet
        # verifier rejects any unlisted file under the packet.
        result = subprocess.run([sys.executable, '-B', str(factory.PACKET / 'verify.py')],
                                cwd=ROOT, capture_output=True, text=True, timeout=600)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertIn('Verified closed inventory', result.stdout)

if __name__ == '__main__':
    unittest.main()

class ExactReadVaTest(unittest.TestCase):
    def test_read_va_requires_exact_int_address_and_size(self):
        secs = [{'type': 1, 'address': 0, 'offset': 0, 'size': 4}]
        class Va(int):
            pass
        for address, size in ((True, 1), (0, True), (Va(0), 1),
                              (0, Va(1))):
            with self.subTest(address=address, size=size), \
                    self.assertRaises(ValueError):
                factory.read_va(b'abcd', secs, address, size)
        self.assertEqual(factory.read_va(b'abcd', secs, 0, 1), b'a')

class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        for condition in (1, 0, 'false', '', None, [1]):
            with self.subTest(condition=condition):
                with self.assertRaisesRegex(ValueError, 'exact bool'):
                    factory.require(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, 'exact str'):
                    factory.require(True, message)
        factory.require(True, 'checked fact')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            factory.require(False, 'checked fact')


class LsdaUlebQwordTests(unittest.TestCase):
    def table(self, action):
        def uleb(value):
            out = bytearray()
            while True:
                part = value & 127
                value >>= 7
                if value:
                    out.append(part | 128)
                else:
                    out.append(part)
                    return bytes(out)
        site = uleb(0) + uleb(0) + uleb(0) + uleb(action)
        blob = b'\xff\xff\x01' + uleb(len(site)) + site
        secs = [{'type': 1, 'address': 0x1000, 'offset': 0, 'size': len(blob)}]
        function = {'lsda': '0x1000', 'start': '0x2000', 'end': '0x2100'}
        return factory.lsda_table(blob, secs, function)

    def test_lsda_uleb_must_fit_qword(self):
        table = self.table(2**64 - 1)
        self.assertEqual(table['sites'][0]['action'], 2**64 - 1)
        with self.assertRaisesRegex(ValueError, 'LSDA ULEB overflow'):
            self.table(2**64)
