"""RE-005 / RE-010 #3912. Separate unlinked signer bodies from historical placements."""
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import action_wire_signing_digest_115 as model
from byte_progress import compare, digest

PACKETS = ROOT/'research/work-items'
ENTRY = PACKETS/'RE-010-node115-action-signer-entry'
STRUCT = PACKETS/'RE-010-node115-action-struct-hash'
PUBLIC = PACKETS/'RE-010-node115-action-public-recovery'
RECOVERY = 0x1536a90
SEND = 0x3bc9b20
FIRST = PACKETS/'RE-010-i3912-action-wire-remaining-relocations'
WAVE = PACKETS/'RE-010-i3912-action-wire-relocations-wave1'
WITHDRAWN = PACKETS/'RE-005-node115-wire-low-wave1-withdrawal'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


# The public recovery packet stores addresses. Pin the whole FDE reached
# at each call, including the three native library boundaries.
RECOVERY_CALLEES = {
    0x632b660: (0x632b7b0, '6657a61ab217dcf63c61a8729a78e2ee64bba1c6985cbffa7a44964bf3842548'),
    0x632b7b0: (0x632b950, 'aaa92da4aebee03754e01b44970ed9055d03ee9d47d143fc9d4553154102a6ce'),
    0x632b480: (0x632b65c, 'cd2c964be9cc05a7165505bbfc244caca1e718301769756d25d822b48e7b107f'),
    0x5cda910: (0x5cdad3a, 'e24dbc47639c217bb45897e746eb069fe9e323e4098cd53fda92d4b95afb390f'),
    0x5cdad40: (0x5cdb03d, '94b1e9200106a1fc11ecd749e7eb693d22687fe87059406140f79c6bfdd53596'),
    0x14cca30: (0x14cca5d, '4c80f455df87ad979f88eebc69107db704e1c4eaecee956e4d25909c372a0519'),
    0x5c87d50: (0x5c87f6c, '677090dab02d8f4089593e314f7dfd16a4acf10c0866e469734fab4b365853bb'),
}


def rows(path):
    doc = json.loads(path.read_bytes())
    if doc['target_sha256'] != SHA:
        raise ValueError('target digest')
    return doc['records']


class SignerEntries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = model.load_image(ROOT/'artifacts/node/115/hl-node', SHA)
        cls.archives = {p: bytes.fromhex((p/'rebuilt.hex').read_text(encoding='utf-8')) for p in (ENTRY, STRUCT, PUBLIC)}
        cls.records = {r['start']: (packet, i, r) for packet in cls.archives
                       for i, r in enumerate(rows(packet/'records.json')) if r['dependency'] is None}

    def at(self, address, size):
        off = self.image.offset(address)
        return self.image.blob[off:off+size]

    def body(self, record):
        start, end = record['start'], record['end']
        self.assertEqual(self.image.exact_fde(start), (start, end))
        off = record['source_offset']
        raw = self.archives[self.records[start][0]][off:off+end-start]
        target = self.at(start, end-start)
        self.assertEqual(digest(raw), record['source_body_sha256'])
        self.assertEqual(digest(target), record['target_body_sha256'])
        return raw, target

    def test_agent_cleanup_call_paths(self):
        output = subprocess.check_output(
            [sys.executable, '-B', str(STRUCT/'agent_cleanup.py')], cwd=ROOT, text=True)
        log = (STRUCT/'agent-cleanup.log').read_text(encoding='utf-8').splitlines()
        self.assertEqual(output.splitlines(), [line for line in log if not line.startswith("Standard link ")])
        self.assertIn("913 raw matches, 53 fixed differences, unqualified", output)
        self.assertEqual(output.count("RELA +0x3fb ->"), 2)
        self.assertEqual(output.count("RELA +"), 27)

    def test_unlinked_signer_registry(self):
        registry = json.loads((ROOT/'research/byte-windows/fp-action-wire.json').read_bytes())
        self.assertEqual(set(self.records), {RECOVERY, 0x14cef90, 0x36aadf0, SEND, 0x3bca050, 0x3d38530,
                                            0x41c5490, 0x421bb70, 0x46e1cb0, 0x46e2460})
        for start, (packet, index, r) in self.records.items():
            records = str((packet/'records.json').relative_to(ROOT))
            bodies = str((packet/'rebuilt.hex').relative_to(ROOT))
            group = {STRUCT: 'struct', ENTRY: 'entry', PUBLIC: 'public'}[packet]
            live, = [w for w in registry['windows'] if w['start'] == start]
            orig = live
            while isinstance(orig, dict) and orig.get('evidence') != records and 'prior_candidate' in orig:
                orig = orig['prior_candidate']
            self.assertEqual(live['id'], f'node115-fp-action-wire-{group}-{start:x}')
            self.assertEqual((live['component'], live['target'], orig['evidence']),
                             ('action-wire', 'node115', records))
            self.assertEqual(live['end'], r['end'])
            self.assertEqual(live['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(orig['source'], dict(path=bodies, encoding='hex', offset=r['source_offset'],
                                                  body_sha256=r['source_body_sha256']))
            self.assertEqual(orig['relocations'], dict(path=records, pointer=['records', index, 'relocations']))
            raw, target = self.body(r)
            fields = r['relocations']
            self.assertEqual(compare(raw, target, fields), r['comparison'])
            self.assertTrue(r['comparison']['relocation_qualified'])
            self.assertFalse(r['comparison']['raw_equal'])
            changed = bytes([raw[0] ^ 1]) + raw[1:]
            self.assertFalse(compare(changed, target, fields)['relocation_qualified'])
            if start != RECOVERY and r['lsda'] is not None:
                lsda = bytes.fromhex(r['lsda_hex'])
                self.assertEqual(self.at(r['lsda'], len(lsda)), lsda)

    def test_relocation_destinations_and_complete_callees(self):
        external = model.glob_dat_names(self.image)
        kinds, edges = Counter(), set()
        for start, (_, _, r) in self.records.items():
            raw, target = self.body(r)
            for f in r['relocations']:
                pos, kind = f['offset'], f['kind']
                kinds[kind] += 1
                self.assertEqual(raw[pos:pos+4], bytes(4))
                # Two PC32 fields address the Once state eight bytes into
                # the cell. Their addend is +4, relative to the operand.
                state = start == RECOVERY and pos in (476, 1205)
                self.assertEqual(f['addend'], 4 if state else -4)
                disp, = struct.unpack_from('<i', target, pos)
                dest = start + pos + disp - f['addend']
                self.assertEqual(f['destination'], dest)
                if 'callee' in f:
                    call = f['callee']
                    addr = self.image.relative()[dest] if kind == 9 else dest
                    if start == RECOVERY:
                        self.assertEqual(addr, call)
                        end, expected = RECOVERY_CALLEES[addr]
                    else:
                        self.assertEqual(addr, call['start'])
                        end, expected = call['end'], call['sha256']
                    self.assertEqual(self.image.exact_fde(addr), (addr, end))
                    self.assertEqual(digest(self.at(addr, end-addr)), expected)
                    edges.add(addr)
                elif 'static' in f:
                    self.assertEqual((start, pos, kind, dest), (RECOVERY, 253, 9, 0x64df9d0))
                    pointer = self.image.relative()[dest]
                    self.assertEqual(pointer, 0x64ffaa0)
                    self.assertEqual(self.image.relative()[pointer], f['static'])
                    self.assertEqual(f['static'], 0x64da2c0)
                elif 'data' in f:
                    self.assertEqual(kind, 2)
                elif f['symbol'] == 'memcpy':
                    self.assertEqual((kind, external[dest]), (9, 'memcpy'))
                else:
                    self.assertEqual((kind, f['symbol'], dest), (4, '_Unwind_Resume', 0x63f0a50))
                    self.assertEqual(self.at(dest, 2), b'\xff\x25')
                    self.assertEqual(dest+6+struct.unpack('<i', self.at(dest+2, 4))[0], f['slot'])
        self.assertEqual(kinds, {2: 47, 4: 54, 9: 91})
        self.assertEqual(len(edges), 48)

    def test_outer_signer_and_distinct_send_hash_slots(self):
        # Follow actual call operands, including the upstream EIP-712 adapter.
        # The adjacent GOT slots select different functions despite their names.
        def callee(start, pos, slot=None):
            if slot is None:
                self.assertEqual(self.at(start+pos-1, 1), b'\xe8')
            else:
                self.assertEqual(self.at(start+pos-2, 2), b'\xff\x15')
            addr = start + pos + 4 + struct.unpack('<i', self.at(start+pos, 4))[0]
            if slot is not None:
                self.assertEqual(addr, slot)
                addr = self.image.relative()[slot]
            return addr

        for caller, pos in ((0x36aadf0, 139), (0x421bb70, 865), (0x3d38530, 141)):
            self.assertEqual(callee(caller, pos, 0x64e0ad8), RECOVERY)
        digest_fn = callee(0x3d38530, 91)
        self.assertEqual(digest_fn, 0x46e2460)
        encode = callee(digest_fn, 23)
        self.assertEqual(encode, 0x3bcae80)
        self.assertEqual(callee(encode, 315, 0x64e95b0), SEND)
        type_hash = callee(SEND, 55, 0x64e95b8)
        self.assertEqual(type_hash, 0x3bca050)
        # Both multi_sig_action_hash and nonce go through the same field-name converter.
        for pos in (166, 234):
            self.assertEqual(callee(type_hash, pos), 0x41c5490)
        for pos in (403, 499, 564):
            self.assertEqual(callee(SEND, pos, 0x64e0138), 0x169f9c0)
        for pos, base in ((313, 0x6479890), (324, 0x458700)):
            disp, = struct.unpack('<i', self.at(SEND+pos, 4))
            self.assertEqual(SEND+pos+4+disp, base)
        for i, expected in enumerate((b'Local', b'Sandbox', b'Testnet', b'Mainnet')):
            address = self.image.relative()[0x6479890+8*i]
            length, = struct.unpack('<Q', self.at(0x458700+8*i, 8))
            self.assertEqual(self.at(address, length), expected)

    def test_recovery_context_pointer_and_state(self):
        r = self.records[RECOVERY][2]
        _, target = self.body(r)
        cell = 0x64f00a0
        self.assertEqual(self.image.relative()[cell], 0x5c4dfd0)
        self.assertEqual(self.at(cell + 8, 8), struct.pack('<Q', 3))
        fields = {f['offset']: f for f in r['relocations'] if f['destination'] == cell}
        self.assertEqual(set(fields), {476, 526, 1180, 1205})
        for pos, (opcode, member) in {
            476: (b'\x8b\x05', 8), 526: (b'\x48\x8b\x3d', 0),
            1180: (b'\x48\x8d\x05', 0), 1205: (b'\x48\x8d\x3d', 8),
        }.items():
            self.assertEqual(target[pos-len(opcode):pos], opcode)
            disp, = struct.unpack_from('<i', target, pos)
            self.assertEqual(RECOVERY + pos + 4 + disp, cell + member)
            data = fields[pos]['data']
            self.assertEqual(bytes.fromhex(data['bytes_hex']), struct.pack('<QQ', 0, 3))
            pointer, = data['pointers']
            self.assertEqual((pointer['offset'], pointer['kind'], pointer['destination']),
                             (0, 1, self.image.relative()[cell]))

    def test_recovery_jump_table_points_inside_the_shared_body(self):
        r = self.records[RECOVERY][2]
        field, = [f for f in r['relocations'] if f['offset'] == 172]
        base = field['destination']
        self.assertEqual(base, 0x466818)
        data = field['data']
        raw = self.at(base, 29 * 4)
        self.assertEqual(raw.hex(), data['target_hex'])
        offsets = [base + d - RECOVERY for d in struct.unpack('<29i', raw)]
        self.assertEqual(offsets, [207, 185] + [192] * 25 + [207, 185])
        self.assertEqual(offsets, data['offsets'])
        for i, f in enumerate(data['relocations']):
            self.assertEqual((f['kind'], f['offset'], f['section']), (2, i*4, '.text.' + r['symbol']))
            self.assertEqual(f['addend'] - i*4, offsets[i])
        self.assertEqual(len(data['relocations']), len(offsets))

    def test_placed_operands_are_diagnostics_only(self):
        first = {r['start']: r for r in rows(FIRST/'comparison.json')}
        wave = {r['start']: r for r in rows(WAVE/'comparison.json')}
        withdrawn = {r['start']: r for r in rows(WITHDRAWN/'records.json')}
        before, after = (p.joinpath('placed.bin').read_bytes() for p in (FIRST, WAVE))
        counts, zero_bytes = {}, set()
        for start, (_, _, r) in self.records.items():
            raw, target = self.body(r)
            available = {f['offset']: f for f in r['relocations']}
            stages = []
            if start in first:
                old = first[start]
                self.assertEqual(old['prior_source_body_sha256'], digest(raw))
                stages.append((old, old['placed_fields'], before))
            if start in wave:
                stages.append((wave[start], withdrawn[start]['placed_fields'], after))
            counts[start] = [len(fields) for _, fields, _ in stages]
            previous = raw
            for old, fields, archive in stages:
                off = old['source_offset']
                placed = archive[off:off+len(raw)]
                self.assertEqual(digest(placed), old['source_body_sha256'])
                self.assertEqual(digest(target), old['target_body_sha256'])
                changed = set()
                for f in fields:
                    pos = f['offset']
                    original = available.pop(pos)
                    self.assertEqual((f['kind'], f['addend'], f['width']), (original['kind'], -4, 4))
                    self.assertEqual(placed[pos:pos+4], target[pos:pos+4])
                    self.assertEqual(previous[pos:pos+4], bytes(4))
                    for i in range(pos, pos+4):
                        if target[i]:
                            changed.add(i)
                        else:
                            zero_bytes.add((start, i))
                self.assertEqual({i for i, pair in enumerate(zip(previous, placed)) if pair[0] != pair[1]},
                                 changed)
                self.assertNotEqual(raw, placed)
                previous = placed
        self.assertEqual(zero_bytes, {(0x41c5490, 566), (0x41c5490, 743),
                                      (SEND, 1061), (SEND, 1248)})
        self.assertEqual(counts, {RECOVERY: [2], 0x14cef90: [12, 1], 0x36aadf0: [3],
                                  SEND: [14, 10],
                                  0x3bca050: [8], 0x3d38530: [],
                                  0x41c5490: [2, 2], 0x421bb70: [10], 0x46e1cb0: [17], 0x46e2460: [5]})
