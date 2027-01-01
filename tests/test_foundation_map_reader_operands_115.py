"""RE-001 #3906. Break the chain from the reader PC32 field to the leaf data."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-foundation-map-reader-operands'
probe = runpy.run_path(str(HERE / 'replay.py'))


class MapReaderOperands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe['uc'].load_target()
        cls.inputs = probe['plan']()
        cls.doc = json.loads((HERE / 'objects.json').read_bytes())
        cls.ctrl = json.loads((HERE / 'control.json').read_bytes())

    @classmethod
    def tearDownClass(cls):
        del cls.image

    def test_manifest(self):
        files = {f.name: sha256(f.read_bytes()).hexdigest() for f in sorted(HERE.iterdir())
                 if f.is_file() and f.name != 'MANIFEST.sha256'}
        listed = (HERE / 'MANIFEST.sha256').read_text().splitlines()
        self.assertEqual(listed, sorted(f'{h}  {name}' for name, h in files.items()))

    def test_complete_ledger(self):
        ledger = probe['compare'](self.doc, *self.inputs, self.image)
        self.assertEqual(ledger, (HERE / 'operands.tsv').read_text())
        self.assertEqual(len(ledger.splitlines()), 1843)
        self.assertEqual({start for start, _, _, _ in self.inputs[1]} & set(probe['COPIES']),
                         {0x37a1460, 0x374a000})

    def test_version_control(self):
        evidence = probe['negative'](self.ctrl, self.doc, *self.inputs, self.image)
        self.assertIn('0x64528a0 (149)', evidence)
        with self.assertRaisesRegex(ValueError, 'control field count'):
            probe['negative'](self.doc, self.doc, *self.inputs, self.image)
        with self.assertRaisesRegex(ValueError, 'RELRO header'):
            probe['compare'](self.ctrl, *self.inputs, self.image)

    def test_changed_reader_and_displacement(self):
        models, sites, sources = self.inputs
        start, offset, key, addr = sites[0]
        with self.assertRaisesRegex(ValueError, 'linked destination'):
            probe['compare'](self.doc, models, [(start, offset, key, addr+8), *sites[1:]], sources, self.image)
        altered = deepcopy(models)
        reader = altered[key]['model']
        reader['body'] = 'cc' + reader['body'][2:]
        with self.assertRaisesRegex(ValueError, 'reader code'):
            probe['reader'](reader, start, self.image)
        with self.assertRaisesRegex(ValueError, 'compiler body'):
            probe['compare'](self.doc, altered, sites, sources, self.image)

    def test_wrong_model_or_omitted_field(self):
        doc = deepcopy(self.doc)
        _, offset, key, _ = self.inputs[1][0]
        doc['models'][key]['operands'].pop(str(offset))
        with self.assertRaisesRegex(ValueError, 'field set'):
            probe['compare'](doc, *self.inputs, self.image)
        doc = deepcopy(self.doc)
        doc['sources'][probe['SOURCES'][0]] = '0'*64
        with self.assertRaisesRegex(ValueError, 'input digests'):
            probe['compare'](doc, *self.inputs, self.image)

    def test_each_distinct_object(self):
        tested = set()
        for _, offset, key, addr in self.inputs[1]:
            if addr in tested:
                continue
            tested.add(addr)
            ix = self.doc['models'][key]['operands'][str(offset)]
            obj = self.doc['constants'][ix]
            for field in ('literal', 'header', 'path', 'code', 'text'):
                changed = deepcopy(obj)
                data = changed['method'] if field in ('code', 'text') and 'method' in changed else changed
                if field not in data:
                    continue
                raw = bytearray.fromhex(data[field])
                raw[-1] ^= 1
                data[field] = raw.hex()
                with self.subTest(addr=hex(addr), field=field), self.assertRaises(ValueError):
                    probe['content'](changed, addr, self.image)
        self.assertEqual(len(tested), 313)

    def test_wrong_method_binding(self):
        for _, offset, key, addr in self.inputs[1]:
            ix = self.doc['models'][key]['operands'][str(offset)]
            obj = self.doc['constants'][ix]
            if 'method' in obj:
                old = self.image.slots[addr+24]
                try:
                    self.image.slots[addr+24] = '0x2d57f10'
                    with self.assertRaisesRegex(ValueError, 'visitor method'):
                        probe['content'](obj, addr, self.image)
                finally:
                    self.image.slots[addr+24] = old
                return
        self.fail('missing visitor')
