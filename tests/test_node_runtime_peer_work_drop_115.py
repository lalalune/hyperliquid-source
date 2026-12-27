"""#3927. Replay the stored compiler section and its #115 placements independently."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path('research/work-items/RE-012-i3927-peer-work-drop')
spec = importlib.util.spec_from_file_location('peer_drop', PACKET / 'verify.py')
peer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)


class PeerWorkDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = peer.U.load_target()
        cls.records = json.loads((PACKET / 'records.json').read_bytes())
        cls.node = cls.image.body(peer.START, peer.SIZE)

    def test_full_frame_and_callers(self):
        peer.refs(self.image)
        self.assertEqual(self.image.fdes[peer.START]['end'], 0x5a4a25e)
        frame = self.image.frame(peer.START)
        weighted = self.records['weighted']
        for key, value in weighted['unwind'].items():
            expected = frame[key]
            if isinstance(expected, bytes):
                expected = expected.hex()
            elif isinstance(expected, tuple):
                expected = list(expected)
            self.assertEqual(value, expected)
        self.assertEqual(weighted['sites'], list(map(list, frame['sites'])))
        self.assertEqual(self.records['baseline']['unequal'], ['lsda'])
        self.assertEqual(len(self.records['baseline']['fixed_differences']), 31)

    def test_all_placements(self):
        row = self.records['weighted']
        body = bytearray.fromhex(row['body'])
        self.assertEqual(len(body), 654)
        self.assertEqual(len(row['fields']), 23)
        self.assertEqual([i for i, b in enumerate(body) if b != self.node[i]], row['raw_differences'])
        for field in row['fields']:
            offset = field['offset']
            self.assertEqual(body[offset:offset+4], bytes(4))
            destination = peer.START + offset + 4 + struct.unpack_from('<i', self.node, offset)[0]
            self.assertEqual(hex(destination), field['address'])
            struct.pack_into('<i', body, offset, destination - peer.START - offset + field['addend'])
        self.assertEqual(body, self.node)
        self.assertEqual(body, (PACKET / 'placed.bin').read_bytes())
        self.assertEqual(hashlib.sha256(body).hexdigest(), self.records['placed_sha256'])

    def test_corrupt_got_rejected(self):
        cell, _ = peer.GOT['release_first']
        old = self.image.slots[cell]
        try:
            self.image.slots[cell] = self.image.slots[cell+8]
            with self.assertRaisesRegex(ValueError, 'GOT binding'):
                peer.refs(self.image)
        finally:
            self.image.slots[cell] = old

    def test_corrupt_unwind_rejected(self):
        frame = self.image.frame(peer.START)
        for key in ('lsda', 'cie', 'cfa'):
            altered = dict(frame, **{key: frame[key][:-1]})
            self.assertEqual(peer.U.differences(altered, frame), [key])
        with self.assertRaisesRegex(ValueError, 'ordinary null test'):
            peer.hint('')
