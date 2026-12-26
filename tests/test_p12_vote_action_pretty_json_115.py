"""Offline replay of the #115 indented-JSON writers of VoteGlobalAction."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i3929-p12-vote-action-pretty-json'
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
spec = importlib.util.spec_from_file_location('vote_action_summary', PACKET / 'summary.py')
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)
packet = summary.packet
base = packet.base
lineage_spec = importlib.util.spec_from_file_location('vote_action_replay_lineage', PACKET / 'vote_replay.py')
lineage = importlib.util.module_from_spec(lineage_spec)
lineage_spec.loader.exec_module(lineage)


class VoteActionPrettyJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = base.Image(base.NODE.read_bytes())
        cls.records = json.loads((PACKET / 'records.json').read_text())['records']
        cls.data = (PACKET / 'bodies.bin').read_bytes()
        shard = as_registered(json.loads((ROOT / packet.SHARD).read_text())['windows'], PACKET.name)
        cls.windows = {w['start']: w for w in shard if w['source']['path'].startswith(packet.REL + '/')}

    def test_records_replay(self):
        self.assertEqual(base.measure(self.image, self.records, self.data)['functions'], len(self.records))

    def test_logged_totals(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn(json.dumps(summary.totals(), indent=1), log)

    def test_changed_code_is_rejected(self):
        for record in [r for r in self.records if r['start'] in self.windows][::8]:
            free = set(range(record['end'] - record['start'])) - {
                f['offset'] + i for f in record['relocations'] for i in range(4)}
            data = bytearray(self.data)
            data[record['source_offset'] + max(free)] ^= 1
            changed = copy.deepcopy(record)
            size = record['end'] - record['start']
            changed['source_body_sha256'] = base.digest(
                bytes(data[record['source_offset']:record['source_offset'] + size]))
            with self.assertRaisesRegex(ValueError, 'differs'):
                base.measure(self.image, [changed], bytes(data))

    def test_other_variant_name_is_rejected(self):
        record = copy.deepcopy(next(r for r in self.records if r['start'] == 0x2832520))
        self.assertIn(['bytes', b'JJ'.hex()], record['refers'])
        record['refers'] = [['bytes', b'KK'.hex()] if w == ['bytes', b'JJ'.hex()] else w for w in record['refers']]
        with self.assertRaisesRegex(ValueError, 'refers to something else'):
            base.measure(self.image, [record], self.data)

    def test_labels_follow_target_callers(self):
        parents = packet.callers(self.image, self.windows)
        for start, window in self.windows.items():
            self.assertEqual(window['dependency'], 'vendored-crates')
            self.assertEqual(window['component'] == 'action-wire', bool(parents[start] & packet.VOTE_ACTION))

    def test_first_party_replays_keep_single_canonical_owner(self):
        original_windows = lineage.registry_windows()
        original_vote = lineage.load_vote()
        for start, pin in lineage.REPLAYS.items():
            end = pin['end']
            size = end - start
            packet_dir = ROOT / pin['packet']
            census = json.loads((packet_dir / 'records.json').read_bytes())
            rec = copy.deepcopy(census['records'][pin['census_record']])
            bodies = (packet_dir / 'bodies.bin').read_bytes()
            src = bodies[pin['census_offset']:pin['census_offset'] + size]
            tgt = self.image.body(start)
            interval = (start, end, lineage.RECORDS)
            replay = lineage.same_registered_replay
            with self.subTest(span=f'{start:x}..{end:x}', control='valid replay'):
                self.assertTrue(replay(packet_dir, rec, interval, src, tgt))

            bad_intervals = [
                (start, end - 1, lineage.RECORDS),
                (start, end + 1, lineage.RECORDS),
                (start, end, 'unrelated/records.json'),
                (start + 1, end, lineage.RECORDS),
            ]
            for bad in bad_intervals:
                with self.subTest(span=f'{start:x}..{end:x}', control='interval', bad=bad):
                    self.assertFalse(replay(packet_dir, rec, bad, src, tgt))
            with self.subTest(span=f'{start:x}..{end:x}', control='wrong census packet'):
                self.assertFalse(replay(PACKET, rec, interval, src, tgt))
            for name, body in [('source', src), ('target', tgt)]:
                changed = bytes([body[0] ^ 1]) + body[1:]
                with self.subTest(span=f'{start:x}..{end:x}', control=f'{name} body'):
                    self.assertFalse(replay(packet_dir, rec, interval,
                                            changed if name == 'source' else src,
                                            changed if name == 'target' else tgt))
            for field, value in [('source_offset', 0), ('source_body_sha256', '0' * 64),
                                 ('target_body_sha256', '0' * 64)]:
                changed = copy.deepcopy(rec)
                changed[field] = value
                with self.subTest(span=f'{start:x}..{end:x}', control=f'census {field}'):
                    self.assertFalse(replay(packet_dir, changed, interval, src, tgt))

            for field in ('id', 'evidence', 'component'):
                changed = copy.deepcopy(original_windows)
                owner = next(w for w in changed if w['id'] == pin['registry_id'])
                owner[field] = 'broken'
                with self.subTest(span=f'{start:x}..{end:x}', control=f'registry {field}'):
                    with patch.object(lineage, 'registry_windows', return_value=changed):
                        self.assertFalse(replay(packet_dir, rec, interval, src, tgt))
            changed = copy.deepcopy(original_windows)
            owner = next(w for w in changed if w['id'] == pin['registry_id'])
            owner['source']['offset'] += 1
            with self.subTest(span=f'{start:x}..{end:x}', control='live offset'):
                with patch.object(lineage, 'registry_windows', return_value=changed):
                    self.assertFalse(replay(packet_dir, rec, interval, src, tgt))
            changed = copy.deepcopy(original_windows)
            owner = next(w for w in changed if w['id'] == pin['registry_id'])
            owner['prior_candidate']['source']['offset'] += 1
            with self.subTest(span=f'{start:x}..{end:x}', control='prior candidate offset'):
                with patch.object(lineage, 'registry_windows', return_value=changed):
                    self.assertFalse(replay(packet_dir, rec, interval, src, tgt))
            second_owner = copy.deepcopy(next(
                w for w in original_windows if w['id'] == pin['registry_id']))
            for name, changed in [
                ('missing owner', [w for w in original_windows if w['id'] != pin['registry_id']]),
                ('second owner', original_windows + [second_owner]),
            ]:
                with self.subTest(span=f'{start:x}..{end:x}', control=name):
                    with patch.object(lineage, 'registry_windows', return_value=changed):
                        self.assertFalse(replay(packet_dir, rec, interval, src, tgt))

            document, data = copy.deepcopy(original_vote)
            document['target_sha256'] = '0' * 64
            with self.subTest(span=f'{start:x}..{end:x}', control='vote target_sha256'):
                with patch.object(lineage, 'load_vote', return_value=(document, data)):
                    self.assertFalse(replay(packet_dir, rec, interval, src, tgt))
            for field, value in [('basis', 'caller'), ('source_offset', 0),
                                 ('source_body_sha256', '0' * 64)]:
                document, data = copy.deepcopy(original_vote)
                document['records'][pin['vote_record']][field] = value
                with self.subTest(span=f'{start:x}..{end:x}', control=f'vote {field}'):
                    with patch.object(lineage, 'load_vote', return_value=(document, data)):
                        self.assertFalse(replay(packet_dir, rec, interval, src, tgt))
            document, data = copy.deepcopy(original_vote)
            data = bytearray(data)
            data[pin['vote_offset']] ^= 1
            with self.subTest(span=f'{start:x}..{end:x}', control='vote body'):
                with patch.object(lineage, 'load_vote', return_value=(document, bytes(data))):
                    self.assertFalse(replay(packet_dir, rec, interval, src, tgt))


if __name__ == '__main__':
    unittest.main()
