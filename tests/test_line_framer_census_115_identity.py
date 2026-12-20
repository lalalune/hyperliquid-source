"""Validated identity reader for the node #115 line framer census.

Positive controls: the committed packet (strict JSON, canonical bytes,
MANIFEST.sha256 digest) and the exact-type reader shapes the existing
test file relies on. Every malformed spelling below was accepted by the
old readers (probed first) or raised a bare KeyError/TypeError/
StopIteration instead of a census ValueError.
"""
import copy
import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import line_framer_census_115 as packet  # noqa: E402

PACKET_DIR = (Path(__file__).resolve().parents[1]
              / 'research/work-items/RE-008-line-framer-census-115')
EVIDENCE = PACKET_DIR / 'evidence.json'


def call_insn(site, target):
    return b'\xe8' + struct.pack('<i', target - (site + 5))


class PacketIdentityTests(unittest.TestCase):
    def test_saved_packet_validates_strictly(self):
        raw, result = packet.read_packet(EVIDENCE)
        self.assertEqual(raw, EVIDENCE.read_bytes())
        self.assertEqual(packet.render(result), raw)
        self.assertEqual((result['call_sites'], result['functions']), (96, 96))
        manifest = (PACKET_DIR / 'MANIFEST.sha256').read_text()
        digest = hashlib.sha256(raw).hexdigest()
        self.assertIn('%s  evidence.json' % digest, manifest)

    def test_packet_tamper_controls(self):
        _, result = packet.read_packet(EVIDENCE)
        tampers = []
        bad = copy.deepcopy(result); bad['call_sites'] = 96.0; tampers.append(bad)
        bad = copy.deepcopy(result); bad['classes']['bare'] = 36.0; tampers.append(bad)
        bad = copy.deepcopy(result); bad['gates_changed'] = 0; tampers.append(bad)
        bad = copy.deepcopy(result); bad['extra'] = 1; tampers.append(bad)
        bad = copy.deepcopy(result); del bad['rows']; tampers.append(bad)
        bad = copy.deepcopy(result); bad['rows'][0]['fn'] = '0X14C3370'; tampers.append(bad)
        bad = copy.deepcopy(result); bad['rows'].reverse(); tampers.append(bad)
        bad = copy.deepcopy(result); bad['rows'][0]['writer'] = 'mempool_txs'; tampers.append(bad)
        bad = copy.deepcopy(result)
        bad['name_ties_within_two_call_levels'] = {}; tampers.append(bad)
        bad = copy.deepcopy(result)
        row = next(r for r in bad['rows'] if 'first_after_bracket' in r)
        row['first_after_bracket'] = '0x50fc010'; tampers.append(bad)
        bad = copy.deepcopy(result)
        row = next(r for r in bad['rows'] if r['framing'] == 'bare')
        row['first_after_bracket'] = '0x2506050'; tampers.append(bad)
        for bad in tampers:
            with self.assertRaises(ValueError):
                packet.validate_result(bad)

    def test_packet_strict_json_spellings(self):
        raw = EVIDENCE.read_bytes()
        variants = [
            raw.replace(b'"call_sites": 96', b'"call_sites": 96.0'),
            raw.replace(b'"call_sites": 96', b'"call_sites": 96, "call_sites": 96'),
            raw.replace(b'"gates_changed": false', b'"gates_changed": NaN'),
            raw.replace(b'"call_sites": 96', b'"call_sites": 9.6e1'),
            raw + b'\n',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'evidence.json'
            for variant in variants:
                path.write_bytes(variant)
                with self.assertRaises(ValueError):
                    packet.read_packet(path)


class ReaderIdentityTests(unittest.TestCase):
    def test_index_windows_and_targets(self):
        code = call_insn(0, 0x100) + b'\x90' * 20
        self.assertEqual(packet.index_calls(0, code), {0x100: [0]})
        lea = b'\x48\x8d\x05' + struct.pack('<i', 0x200 - 7) + b'\x90' * 20
        self.assertEqual(packet.index_leas(0, lea), {0x200: [0]})
        for fn, args in (
                (packet.index_calls, (-0x1000, code)),
                (packet.index_calls, (0, b'\xe8' + struct.pack('<i', -100) + b'\x90' * 10)),
                (packet.index_leas, (0, b'\x48\x8d\x05' + struct.pack('<i', -100) + b'\x90' * 10)),
                (packet.index_calls, ((1 << 64) - 4, code)),
                (packet.index_calls, (True, code)),
                (packet.index_leas, (0, bytearray(lea)))):
            with self.assertRaises(ValueError):
                fn(*args)

    def test_calls_in_bounds(self):
        code = call_insn(0x1000, 0x2000) + b'\x90' * 20
        self.assertEqual(packet.calls_in(0x1000, code, 0x1000, 0x1000 + len(code)),
                         [(0x1000, 0x2000)])
        for lo, hi in ((0x1000 - 10, 0x1000 + len(code)), (0x1000, 10 ** 6),
                       (0x1010, 0x1005), (-5, 0x1010), (0x1000, True)):
            with self.assertRaises(ValueError):
                packet.calls_in(0x1000, code, lo, hi)

    def test_frame_records_and_ambiguity(self):
        find = packet.frame_finder([{'start': 0, 'end': 16}])
        self.assertEqual(find(5), (0, 16))
        self.assertIsNone(find(16))
        # Duplicate extents for one start are one identity, widest wins.
        find = packet.frame_finder([{'start': 0, 'end': 16}, {'start': 0, 'end': 32}])
        self.assertEqual(find(20), (0, 32))
        # An earlier frame still contains a va past a zero-length frame.
        find = packet.frame_finder([{'start': 0, 'end': 100}, {'start': 50, 'end': 50}])
        self.assertEqual(find(50), (0, 100))
        for fdes in ([], [{'start': True, 'end': 100}], [{'start': 0, 'end': 100.0}],
                     [{'start': 60, 'end': 50}], [{'start': 0}], [(0, 100)],
                     [{'start': -1, 'end': 100}]):
            with self.assertRaises(ValueError):
                packet.frame_finder(fdes)
        find = packet.frame_finder([{'start': 0, 'end': 100}, {'start': 50, 'end': 60}])
        with self.assertRaises(ValueError):
            find(55)
        with self.assertRaises(ValueError):
            find(-1)

    def test_ancestors_exact_walk(self):
        find = lambda site: (0x2000, 0x2010)  # noqa: E731
        self.assertEqual(packet.ancestors(0x1000, {0x1000: [0x2005]}, find, 1),
                         {0x1000, 0x2000})
        for calls, finder, depth in (
                ({0x1000: [0x2005]}, find, -1),
                ({0x1000: [0x2005]}, find, 10 ** 6),
                ({0x1000: (0x2005,)}, find, 1),
                ({0x1000: [True]}, find, 1),
                ({0x1000: [0x2005]}, lambda site: ('x', 'y'), 1),
                ({0x1000: [0x2005]}, lambda site: (0x2000,), 1)):
            with self.assertRaises(ValueError):
                packet.ancestors(0x1000, calls, finder, depth)

    def test_name_functions_rodata_identity(self):
        blob = b'mempool_txs'
        good = [{'name': '.rodata', 'offset': 0, 'size': len(blob), 'address': 0x1000}]
        with mock.patch.object(packet, 'sections', lambda data: good):
            self.assertEqual(
                packet.name_functions(blob, {0x1000: [7]}, lambda site: (0x2000, 0x2010)),
                {'mempool_txs': {0x2000}})
        bad_tables = [
            [],
            good + [{'name': '.rodata', 'offset': 0, 'size': 0, 'address': 0x9000}],
            [{'name': '.rodata', 'offset': 0, 'size': 10 ** 6, 'address': 0x1000}],
            [{'name': '.rodata', 'offset': 0, 'size': len(blob), 'address': 4096.0}],
            [{'name': '.rodata', 'offset': 0, 'size': len(blob), 'address': 0x1000,
              'type': 8, 'flags': 2}],
            [{'name': '.rodata', 'offset': 0, 'size': len(blob), 'address': 0x1000,
              'type': 1, 'flags': 0}],
        ]
        for secs in bad_tables:
            with mock.patch.object(packet, 'sections', lambda data, secs=secs: secs):
                with self.assertRaises(ValueError):
                    packet.name_functions(blob, {0x1000: [7]},
                                          lambda site: (0x2000, 0x2010))
        with mock.patch.object(packet, 'sections', lambda data: good):
            for leas, finder in (({0x1000: (7,)}, lambda site: (0x2000, 0x2010)),
                                 ({0x1000: [7]}, lambda site: ('x',))):
                with self.assertRaises(ValueError):
                    packet.name_functions(blob, leas, finder)

    def test_display_steps_shape(self):
        raw = bytearray(0x60)
        raw[0x13:0x15] = b'\xff\x15'
        raw[0x24:0x29] = b'\xbe\x54\x00\x00\x00'
        raw[0x4b:0x4d] = b'\xff\x25'
        rip = lambda data, va, prefix, length: (  # noqa: E731
            packet.DATE_SLOT if prefix == b'\xff\x15' else packet.TIME_SLOT)
        with mock.patch.object(packet, 'read_va', lambda data, va, size: bytes(raw)), \
                mock.patch.object(packet, 'rip_target', rip):
            self.assertEqual(packet.display_steps(b'x', 0),
                             (packet.DATE_SLOT, packet.TIME_SLOT))
            for args in ((bytearray(b'x'), 0), (b'x', -1), (b'x', 0.0)):
                with self.assertRaises(ValueError):
                    packet.display_steps(*args)
        with mock.patch.object(packet, 'read_va', lambda data, va, size: bytes(raw[:0x30])), \
                mock.patch.object(packet, 'rip_target', rip):
            with self.assertRaises(ValueError):
                packet.display_steps(b'x', 0)

    def test_render_strict_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': float('nan')}, {'call_sites': 96.0}, {1: (1, 2)},
                    {'a': {1, 2}}, {'a': b'x'}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class CensusStructureTests(unittest.TestCase):
    """Synthetic census: structural defects reject before the totals pin."""

    BASE = 0x5000000
    EXTRA = 0x50E0000

    def _body(self, lo, *parts):
        out = b''
        for part in parts:
            out += call_insn(lo + len(out), part) if isinstance(part, int) else part
        return out + b'\xc3'

    def _bind(self, fns, extra_site=None, widen=None):
        size = 0x120000
        code = bytearray(b'\x90' * size)
        fdes = []
        for lo, body in fns:
            code[lo - self.BASE:lo - self.BASE + len(body)] = body
            end = lo + max(len(body), 16)
            if widen and lo in widen:
                end = widen[lo]
            fdes.append({'start': lo, 'end': end})
        if extra_site is not None:
            code[extra_site - self.BASE:extra_site - self.BASE + 5] = \
                call_insn(extra_site, packet.LINE_WRITER)
        refs = {va: target for va, _, _, target in packet.REFERENCES}
        secs = [{'name': '.rodata', 'offset': 0, 'size': 0, 'address': 0x6000000}]
        with mock.patch.object(packet, 'fixed', lambda data, va, expect: None), \
                mock.patch.object(packet, 'rip_target',
                                  lambda data, va, prefix, length: refs[va]), \
                mock.patch.object(packet, 'display_steps',
                                  lambda data, va: (packet.DATE_SLOT, packet.TIME_SLOT)), \
                mock.patch.object(packet, 'text', lambda data: (self.BASE, bytes(code))), \
                mock.patch.object(packet, 'sections', lambda data: secs):
            return packet.bind(b'', fdes)

    def _bare_pair(self):
        return [(packet.HASHES_FRAMER, self._body(packet.HASHES_FRAMER, packet.LINE_WRITER)),
                (packet.QUORUM_FRAMER, self._body(packet.QUORUM_FRAMER, packet.LINE_WRITER))]

    def test_synthetic_census_rejections(self):
        # Baseline synthetic census is structurally sound and reaches the
        # recorded-totals pin, proving the rejections below are structural.
        with self.assertRaisesRegex(ValueError, 'recorded census'):
            self._bind(self._bare_pair())
        cases = [
            # Unframed line-writer site silently dropped before.
            (self._bare_pair(), {'extra_site': 0x5010000}, 'no frame'),
            # Two line-writer sites in one framer.
            ([(packet.HASHES_FRAMER,
               self._body(packet.HASHES_FRAMER, packet.LINE_WRITER, packet.LINE_WRITER)),
              self._bare_pair()[1]], {}, 'more than once'),
            # Timed row with no '[' store.
            (self._bare_pair() + [(self.EXTRA, self._body(
                self.EXTRA, packet.LINE_WRITER, packet.TIME_WRITER))], {}, 'stores no'),
            # Time writer called before the '[' store.
            (self._bare_pair() + [(self.EXTRA, self._body(
                self.EXTRA, packet.LINE_WRITER, packet.TIME_WRITER,
                b'\xc6\x00\x5b', packet.TWIN_A))], {}, 'stores no'),
            # Call-path framer missing (bare StopIteration before).
            ([self._bare_pair()[1]], {}, 'missing from the census'),
            # Frame extent leaving the text window.
            (self._bare_pair(), {'widen': {packet.QUORUM_FRAMER: self.BASE + 0x200000}},
             'leaves the text window'),
        ]
        for fns, kwargs, message in cases:
            with self.assertRaisesRegex(ValueError, message):
                self._bind(fns, **kwargs)


class GenerateCheckTests(unittest.TestCase):
    def test_check_never_overwrites_packet(self):
        _, result = packet.read_packet(EVIDENCE)
        with tempfile.TemporaryDirectory() as tmp:
            packet_dir = Path(tmp) / 'packet'
            packet_dir.mkdir()
            (packet_dir / 'evidence.json').write_bytes(EVIDENCE.read_bytes())
            tampered = copy.deepcopy(result)
            tampered['classes'] = {'bare': 96}
            seen = {}

            def fake_generate(binary=packet.TARGET, output=packet.PACKET, write=True):
                seen['write'] = write
                if write:
                    (output / 'evidence.json').write_bytes(packet.render(tampered))
                return tampered

            with mock.patch.object(packet, 'PACKET', packet_dir), \
                    mock.patch.object(packet, 'generate', fake_generate):
                with self.assertRaises(SystemExit):
                    packet.main(['--check'])
            self.assertIs(seen['write'], False)
            self.assertEqual((packet_dir / 'evidence.json').read_bytes(),
                             EVIDENCE.read_bytes())

    def test_generate_path_and_identity_types(self):
        with mock.patch.object(packet, 'manifest_item',
                               lambda root, relative: {'sha256': packet.SHA256}), \
                mock.patch.object(packet, 'check', lambda path, item: None):
            for args in (('binary', Path('out')), (Path('binary'), 'out')):
                with self.assertRaises(ValueError):
                    packet.generate(*args)
        with mock.patch.object(packet, 'manifest_item',
                               lambda root, relative: {'sha256': '0' * 64}):
            with self.assertRaises(ValueError):
                packet.generate(Path('binary'), Path('out'))


if __name__ == '__main__':
    unittest.main()
