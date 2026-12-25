"""RE-006: node #115 order-book FDEs rebuilt with the workspace ThinLTO + jemalloc profile."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from registry_history import packet_row  # noqa: E402
PACKET = ROOT / 'research/work-items/RE-006-node115-orderbook-ws-thinlto'


def load_census():
    spec = importlib.util.spec_from_file_location('re006_obws_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class OrderbookWsThinLto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def fails(self, doc=None, bodies=None):
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc or self.doc, bodies=bodies or self.bodies, quiet=True)

    def test_every_window_is_an_exact_extent_match(self):
        sm = self.doc['summary']
        self.assertEqual(self.census.verify(quiet=True), (sm['windows'], sm['bytes'], sm['raw_equal_bytes']))

    def test_registry_agrees_with_packet(self):
        rows = self.census.registry_rows()
        for w in self.doc['windows']:
            with self.subTest(start=hex(w['start'])):
                hits = [r for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
                self.assertEqual([(r['start'], r['end']) for r in hits], [(w['start'], w['end'])])
                if hits[0]['id'].startswith(self.census.PREFIX):
                    self.assertEqual(packet_row(self, hits[0], PACKET.name), w)

    def test_sysroot_generics_are_not_first_party(self):
        for w, r in zip(self.doc['windows'], self.doc['records']):
            first_party = r['compiled_symbol'].startswith(('_ZN14hl_re006_ob_l1', '_ZN15hl_re006_ob_top', '_ZN16hl_re006_ob_book'))
            self.assertEqual(first_party, 'dependency' not in w, w['id'])
            self.assertEqual(w['source_kind'],
                             'first-party rebuild' if first_party else 'sysroot-crate rebuild')

    def test_flipped_byte_fails_in_every_window(self):
        for w, rels in zip(self.doc['windows'], self.doc['relocations']):
            masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
            size, base = w['end'] - w['start'], w['source']['offset']
            off = next(k for k in range(size // 2, size) if k not in masked)
            bad = bytearray(self.bodies)
            bad[base + off] ^= 1
            doc = copy.deepcopy(self.doc)
            doc['summary']['bodies_bin_sha256'] = self.census.sha(bytes(bad))
            for x in doc['windows']:
                o = x['source']['offset']
                x['source']['body_sha256'] = self.census.sha(bytes(bad[o:o + x['end'] - x['start']]))
            self.fails(doc, bytes(bad))

    def test_shifted_window_fails(self):
        doc = copy.deepcopy(self.doc)
        doc['windows'][0]['start'] += 1
        self.fails(doc)

    def test_dropped_relocation_fails(self):
        data, text, _ = self.census.load_target()
        for i, w in enumerate(self.doc['windows']):
            o = w['source']['offset']
            body = self.bodies[o:o + w['end'] - w['start']]
            tgt = self.census.tbytes(data, text, w['start'], w['end'])
            if not self.doc['relocations'][i]:  # nothing is masked, so the body must be raw-equal
                self.assertEqual(body, tgt, w['id'])
                continue
            j = next(j for j, r in enumerate(self.doc['relocations'][i])
                     if body[r['offset']:r['offset'] + 4] != tgt[r['offset']:r['offset'] + 4])
            doc = copy.deepcopy(self.doc)
            del doc['relocations'][i][j]
            self.fails(doc)

    def test_swapped_symbols_fail(self):
        doc = copy.deepcopy(self.doc)
        a, b = doc['records'][0], doc['records'][-1]
        a['compiled_symbol'], b['compiled_symbol'] = b['compiled_symbol'], a['compiled_symbol']
        self.fails(doc)

    def test_helper_outside_the_closure_needs_its_direct_call(self):
        data, text, ends = self.census.load_target()
        closure = self.census.closure_fdes()
        helpers = {int(k, 16): t for k, t in self.census.TARGETS.items() if 'caller' in t}
        self.assertEqual(len(helpers), 9)
        for s, t in helpers.items():
            fde, site = t['caller']
            self.assertNotIn(s, closure)
            self.assertTrue(self.census.in_scope(data, text, ends, closure, t, s))
            for bad in ([fde, hex(int(site, 16) + 1)], ['0x58dfbc0', site], [hex(s), site]):
                self.assertFalse(self.census.in_scope(data, text, ends, closure, {'caller': bad}, s))
            self.assertFalse(self.census.in_scope(data, text, ends, closure, {}, s))


if __name__ == '__main__':
    unittest.main()
