"""RE-009 #3910. Place five existing Rust callers with their ranges held out."""

from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import json
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
sys.path.insert(0, str(WORK / 'RE-009-i3910-a-snapshot-vectors'))
from verify import Image, SHA, check, rel32, sha

SCAN, EARLY, LATE = 0x4468e30, 0x25d3f20, 0x59ffa30
SELECT, PRUNE = 0x4468c20, 0x38c51f0
WINDOWS = {EARLY: 'inline', PRUNE: 'prune', SELECT: 'select', SCAN: 'scan', LATE: 'inline'}
CALLS = {EARLY: [0x2add106, 0x2cc15de], LATE: [0x5646a27], SELECT: [0x3c12847],
         SCAN: [0x38c42bb, 0x38c5217, 0x38c5908, 0x3915d6d, 0x4468c51]}

# Disjoint reconstructions for helpers absent or different in this probe profile.
# Each tuple selects the unlinked code and compiler relocations, never a callee VA.
EXTERNAL = {
    'home': ('RE-009-node115-checkpoint-home-display', 'records.json', 2, 'rebuilt.hex', 259, 61),
    'error': ('RE-009-node115-checkpoint-scan-errors', 'records.json', 8, 'rebuilt.hex', 5178, 110),
    'set': ('RE-009-i3910-storage-btreeset-debug-wave1', 'records.json', 1, 'bodies.bin', 181, 181),
    'marker': ('RE-009-node115-db-shard-guards', 'records.json', 0, 'rebuilt.hex', 0, 403),
    'dying': ('RE-002-node115-wave20-sysroot-mono-census', 'windows.json', 469, 'bodies.bin', 71140, 938),
    'retry': ('RE-009-node115-checkpoint-retries', 'exercise.json', 1, 'exercise.hex', 654, 1080),
    'collect': ('RE-009-i3910-checkpoint-paths', 'census.json', 0, None, 0, 486),
}

# Names from registered independent bodies. All dynamic slots are recomputed.
PEERS = {
    'handle': 'node115-std-141e264',
    'format': 'node115-thinlto-141e3a0',
    'is_dir': 'node115-fp-storage-hub-1500a60',
    'is_file': 'node115-fp-storage-checkpoint-1500d20',
    'directories': 'node115-fp-storage-listing-1501290',
    'canonical': 'node115-fp-foundation-paths-15623e0',
    'now': 'node115-thinlto-1629690',
    'unwrap': 'node115-std-1680c10',
    'panic': 'node115-std-1680cab',
    'count': 'node115-std-1689420',
    'rejects': 'node115-coll-w12-16a0650',
    'driftsort': 'node115-coll-w12-36f2690',
    'rows': 'node115-w20-unattributed-b-43bbe20',
    'once': 'node115-std-5c87d50',
    'print': 'node115-std-5c9b830',
    'malloc': 'node115-native-w3-tls-0315',
    'free': 'node115-native-w3-tls-0320',
}

SOURCES = {}


def source(path):
    data = Path(path).read_bytes()
    SOURCES[str(path)] = sha(data)
    return data


def only(items):
    x, = items
    return x


def nearest(items, anchor):
    order = sorted(items, key=lambda x: abs(x - anchor))
    check(order and (len(order) == 1 or abs(order[0] - anchor) < abs(order[1] - anchor)),
          f'ambiguous placement near {anchor:#x}')
    return order[0]


def check_fields(body, fields):
    mask = set()
    for offset, kind, addend, *_ in fields:
        check(kind in (2, 4, 9) and 0 <= offset <= len(body) - 4, 'outside compiler section')
        mask.update(range(offset, offset + 4))
    check(len(mask) == 4 * len(fields), 'overlapping fields')
    return mask


def template(role, symbols):
    if role not in EXTERNAL:
        sym = symbols[role]
        raw = bytes.fromhex(sym['code'])
        check(sha(raw) == sym['sha256'] and len(raw) == sym['size'], 'helper section')
        return raw, sym['relas']
    pkt, record, i, file, offset, length = EXTERNAL[role]
    d = WORK / pkt
    row = json.loads(source(d / record))['records'][i]
    if file:
        data = source(d / file)
        if file.endswith('.hex'):
            data = bytes.fromhex(data.decode())
        raw = data[offset:offset + length]
    else:
        raw = bytes.fromhex(row['unplaced'])
    check(len(raw) == length, 'alternate template')
    refs = row.get('relocations') or row['fields']
    return raw, [(r['offset'], r.get('kind', r.get('type')), r['addend']) for r in refs]


class Witnesses:
    """Static witnesses from a copy whose five measured code ranges contain no bytes."""

    def __init__(self, image, probes):
        self.img = image
        self.probes = probes
        self.sizes = defaultdict(list)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.edges, self.comparisons, self.reads = {}, {}, {}
        for start, frame in image.frames.items():
            if all(frame['end'] <= base or start >= image.frames[base]['end'] for base in WINDOWS):
                self.sizes[frame['end'] - start].append(start)
        self.dyn = defaultdict(list)
        got = image.sections['.got']
        for addr, value in image.got.items():
            if got['address'] <= addr < got['address'] + got['size']:
                self.dyn[value].append(addr)

    def text(self, start):
        n = self.img.frames[start]['end'] - start
        check(start in self.sizes[n], 'attempted to read held-out code')
        return self.img.read('.text', start, n)

    def edge(self, start, field):
        """Validate an entire disjoint FDE and the instruction containing a field."""
        if start not in self.edges:
            data = self.text(start)
            ins = list(self.md.disasm(data, start))
            check(sum(i.size for i in ins) == len(data), f'partial decode at {start:#x}')
            edges = {}
            for op in ins:
                if op.disp_size == 4 and '[rip ' in op.op_str:
                    pos = op.address - start + op.disp_offset
                elif op.bytes[0] in (0xe8, 0xe9) and op.imm_size == 4:
                    pos = op.address - start + op.imm_offset
                else:
                    continue
                edges[pos] = (rel32(data, start, pos), op.address, bytes(op.bytes).hex())
            self.edges[start] = edges
        value, pc, raw = self.edges[start][field]
        self.reads[hex(start + field)] = [hex(start), hex(pc), raw, hex(value)]
        return value

    def matches(self, role):
        if role in self.comparisons:
            return [int(v, 16) for v in self.comparisons[role]['candidates']]
        probe = 'prune' if role in {'insertion', 'optional', 'chrono', 'drop_iter'} else 'scan'
        code, fields = template(role, self.probes[probe]['symbols'])
        check_fields(code, fields)
        pieces, prev = [], 0
        for off, *_ in sorted(fields):
            pieces.append((prev, code[prev:off]))
            prev = off + 4
        pieces.append((prev, code[prev:]))
        pieces.sort(key=lambda x: -len(x[1]))
        hits = []
        for va in self.sizes[len(code)]:
            other = self.text(va)
            if all(other[i:i+len(part)] == part for i, part in pieces):
                hits.append(va)
        check(hits, f'no disjoint {role} template')
        self.comparisons[role] = dict(size=len(code), sha256=sha(code), fields=fields,
                                      candidates=[hex(a) for a in sorted(hits)])
        return hits

    def literal(self, seq):
        ro = self.img.sections['.rodata']
        data = self.img.read('.rodata', ro['address'], ro['size'])
        pos = data.find(seq)
        check(pos >= 0 and data.find(seq, pos + 1) == -1, 'ambiguous literal')
        return ro['address'] + pos

    def location(self, suffix, line, column):
        seg = self.img.sections['.data.rel.ro']
        low, high = seg['address'], seg['address'] + seg['size']
        for address, name in self.img.got.items():
            if not low <= address <= high - 24:
                continue
            raw = self.img.read('.data.rel.ro', address, 24)
            zero, size, l, c = struct.unpack('<QQII', raw)
            if (zero, l, c) == (0, line, column) and len(suffix) <= size <= 512:
                if self.img.read('.rodata', name, size).endswith(suffix):
                    yield address

    def peers(self):
        """Verify each registered callee against its own compiled bytes and original masks."""
        from byte_progress import compare
        pinned = json.loads((HERE / 'peers.json').read_text())
        check(set(pinned) == set(PEERS), 'GOT peer set')
        results = {}
        for role, peer in pinned.items():
            check(peer['id'] == PEERS[role], role)
            begin, end = peer['start'], peer['end']
            target = self.text(begin)
            check(begin + len(target) == end and sha(target) == peer['target_body_sha256'], role)
            spec = peer['source']
            check(spec['encoding'] == 'binary', 'binary peer')
            pos = spec['offset']
            body = source(spec['path'])[pos:pos+len(target)]
            check(sha(body) == spec['body_sha256'], role + ' peer source')
            refs = peer.get('relocations') or []
            if isinstance(refs, dict):
                desc = refs
                refs = json.loads(source(desc['path']))
                for i in desc['pointer']:
                    refs = refs[i]
            match = compare(body, target, refs)
            check(match['relocation_qualified'], role + ' peer bytes')
            results[role] = dict(va=hex(begin), size=len(target), fields=len(refs),
                                 equal=match['raw_equal_bytes'])
        return results

    def rows_slot(self, aliases):
        """The first reference to this specialization occupies a hole in the slot order."""
        self.aliases = {}
        sec = self.img.sections['.text']
        a = sec['address']
        text = self.img.read('.text', a, sec['size'])  # five ranges erased
        starts = sorted(self.img.frames)
        pos = text.find(b'\xff\x15')
        while pos >= 0:
            field = a + pos + 2
            slot = rel32(text, a, pos + 2)
            if slot in aliases and slot not in self.aliases:
                owner = starts[bisect_right(starts, field) - 1]
                check(self.edge(owner, field - owner) == slot, 'growth call boundary')
                self.aliases[slot] = field
            pos = text.find(b'\xff\x15', pos + 2)
        vacant = only(set(aliases) - self.aliases.keys())
        # Neighbours in GOT order have disjoint first-use witnesses bracketing
        # the earliest caller. An independent test of this layout inference.
        check(vacant == min(aliases) and len(aliases) == 43, 'growth aliases')
        check(self.edge(0x25089b0, 0x37a) == vacant - 8 and
              self.edge(0x25f77a0, 0x125) == vacant + 8, 'growth GOT neighbours')
        return vacant

    def count_slot(self):
        """usize and u64 Display share the same callee but have two distinct GOT slots."""
        from byte_progress import compare
        path = WORK / 'RE-009-abci-batch-collect'
        data = source(path / 'bodies.bin')
        witness = json.loads(source(path / 'census.json'))
        name = self.probes['prune']['symbols']['count']['symbol']
        slots = set()
        for rec in witness['records']:
            addr, pos = rec['start'], rec['source_offset']
            target = self.text(addr)
            code = data[pos:pos + len(target)]
            check(sha(code) == rec['source_body_sha256'] and
                  compare(code, target, rec['relocations'])['relocation_qualified'], 'count witness')
            field = only(r['offset'] for r in rec['bindings'] if r['symbol'] == name)
            slots.add(self.edge(addr, field))
        check(len(witness['records']) == 2, 'count witnesses')
        return only(slots)

    def dynamics(self):
        peers = self.peers()
        slots = {}
        for role, metadata in peers.items():
            va = int(metadata['va'], 16)
            choices = self.dyn[va]
            if role == 'rows':
                slot = self.rows_slot(choices)
            elif role == 'count':
                slot = self.count_slot()
            else:
                slot = only(choices)
            check(self.img.got[slot] == va, 'dynamic addend')
            slots[role] = slot
            metadata.update(slot=hex(slot), aliases=len(choices))
        for role, stride in [('rows', 32), ('rejects', 8)]:
            body = self.text(self.img.got[slots[role]])
            check(bytes.fromhex('41b80800000041b9') + struct.pack('<I', stride) in body,
                  'growth alignment and stride')
        slots['memcpy'] = only(p for p, info, addend in self.img.relas('.rela.dyn')
                               if info & 0xffffffff == 6 and addend == 0 and
                               self.img.symbol(info >> 32, True)[0] == 'memcpy')
        plt = self.img.sections['.plt']
        stubs = []
        for p in range(plt['address'], plt['address'] + plt['size'], 16):
            code = self.img.read('.plt', p, 6)
            if code[:2] == b'\xff\x25' and self.img.imports.get(rel32(code, p, 2)) == '_Unwind_Resume':
                stubs.append(p)
        slots['resume'] = only(stubs)
        return slots, peers


def holdout(image, fill):
    """Return scored bytes separately, then erase the five ranges before any prediction."""
    target = {}
    data = bytearray(image.data)
    section = image.sections['.text']
    for address in WINDOWS:
        size = image.frames[address]['end'] - address
        pos = section['offset'] + address - section['address']
        target[address] = image.read('.text', address, size)
        data[pos:pos + size] = bytes([fill]) * size
    image.data = data
    return target


def data_roles(w):
    """Literal pool, LazyLock fields and shared Once table from other consumers."""
    image, edge = w.img, w.edge
    select = w.probes['scan']['symbols']
    prune = w.probes['prune']['symbols']
    data = {role: w.literal(bytes.fromhex(sym['literal']))
            for group in [select, prune] for role, sym in group.items()
            if 'literal' in sym and role not in ('display', 'timestamp')}
    data['timestamp'] = edge(0x38c40f0, 1033)
    value = bytes.fromhex(prune['timestamp']['literal'])
    check(data['timestamp'] == edge(0x38c40f0, 1384) and
          image.read('.rodata', data['timestamp'], len(value)) == value, 'timestamp')
    data['mode'] = edge(0x44681e0, 1636)
    data['config'] = edge(0x38c40f0, 3643)
    data['vtable'] = edge(0x44681e0, 1660)
    data['once_location'] = edge(0x44681e0, 1667)
    check(data['mode'] == edge(0x38c56f0, 3424) and
          data['config'] == edge(0x5a04e40, 5363) and
          data['mode'] != data['config'], 'lazy state witnesses')
    check(data['mode'] + 24 == edge(0x44681e0, 1653) and
          data['config'] + 24 == edge(0x38c40f0, 1071) and
          data['config'] + 8 == edge(0x38c40f0, 1086), 'lazy state subfields')
    for role, group in [('mode', select), ('config', prune)]:
        a = data[role]
        check(image.read('.data', a, 32) == bytes.fromhex(group[role]['data']) and
              image.got[a] in image.frames, 'LazyLock initialization')
    vt, loc = data['vtable'], data['once_location']
    check(edge(0x38c40f0, 3678) == edge(0x38c56f0, 3459) == vt and
          edge(0x38c40f0, 3685) == edge(0x38c56f0, 3466) == loc, 'Once witnesses')
    check(loc == vt + 40 and image.read('.data.rel.ro', vt, 40) == bytes.fromhex(select['vtable']['data'])
          and all(image.got[vt+i] in image.frames for i in (24, 32)), 'Once table')
    check(loc in set(w.location(b'std/src/sync/once.rs', 219, 20)), 'Once Location')
    return data


def scan_roles(w, base):
    """Infer which CGU copies implement the scanner's compiler references."""
    edge, img = w.edge, w.img
    selected = {role: nearest(w.matches(role), base) for role in
                ('home', 'limited', 'error', 'clone', 'split', 'marker', 'dying', 'drop_rows', 'drop_paths')}
    # Both exact-height builders immediately precede their inline consumer.
    # The vector-returning scanner has an intervening 518-byte selector.
    producer, string_offset, borrowed_site = {
        EARLY: (0x25d3e50, 82, (0x25eb5f0, 25)),
        LATE: (0x59ff960, 82, (0x5a04e40, 3048)),
        SCAN: (0x4468b70, 15, (0x4468b70, 39)),
    }[base]
    selected['string'] = edge(producer, string_offset)
    selected['borrowed'] = edge(*borrowed_site)
    check(selected['string'] in w.matches('string') and selected['borrowed'] in w.matches('borrowed'),
          'string forwarding ABI')
    home = selected['home']
    if base == SCAN:
        check(edge(0x44681e0, 447) == edge(0x38c40f0, 1657) == home and
              edge(0x38c56f0, 1423) == selected['string'] and
              edge(0x44681e0, 675) == edge(0x44681e0, 806) == selected['marker'],
              'restore and maintenance formatter witnesses')
    else:
        check(edge(producer, 35) == home, 'sibling home formatter')
    if base == LATE:
        check(edge(0x5a04e40, 3079) == selected['limited'], 'upper diagnostic formatter')
    selected['display'] = edge(home, 41)
    check(img.read('.rodata', selected['display'], 2) == b'\xc0\x00', 'plain display')
    check(edge(edge(home, 22), 19) == edge(selected['string'], 16) ==
          edge(selected['borrowed'], 15), 'shared string Display target')

    # A distinct, adjacent Location in the very same btree::map compilation unit.
    clone = selected['clone']
    selected['map_location'] = edge(clone, 956) + 24
    check(edge(clone, 53) == edge(clone, 312) == clone, 'clone recursion')
    check(selected['map_location'] in set(w.location(b'alloc/src/collections/btree/map.rs', 306, 46)),
          'map Location')
    locations = sorted(w.location(b'db/src/db_home.rs', 21, 24))
    check(len(locations) == 3, 'DbHome Location copies')
    selected['directory_location'] = min(a for a in locations if a > selected['map_location'])
    drops = [a for a in w.matches('drop_map') if edge(a, 98) == selected['dying'] == edge(a, 135)]
    selected['drop_map'] = nearest(drops, base)
    if base == SCAN:
        check(edge(0x38c40f0, 2866) == edge(0x38c56f0, 2070) == selected['dying'] and
              edge(0x38c40f0, 3455) == edge(0x38c56f0, 3659) == selected['drop_map'],
              'maintenance BTreeMap witnesses')

    # Equal-width Vec formatter templates occur for unrelated element types.
    # Follow the element vtable and check which string adapter actually runs.
    leaf = {}
    for role, pos, size in [('paths_debug', 84, 20), ('rejected_debug', 79, 23)]:
        viable = {}
        for address in w.matches(role):
            table = edge(address, pos)
            check(img.read('.data.rel.ro', table, 24) == struct.pack('<QQQ', 0, 8, 8),
                  'element Debug vtable')
            formatter = img.got[table + 24]
            if len(w.text(formatter)) == size and edge(formatter, size - 4) == edge(0x44dbc00, 16):
                viable[address] = formatter
        selected[role] = nearest(viable, base)
        leaf[role] = viable[selected[role]]
    # DebugSet::entries must format the same owned String as the selected Vec.
    sets = []
    for candidate in w.matches('set'):
        entries = edge(candidate, 134)
        if len(w.text(entries)) == 585 and all(edge(entries, i) == leaf['paths_debug']
                                               for i in (168, 277, 469, 544)):
            sets.append(candidate)
    selected['set'] = only(sets)
    return selected


def prune_roles(w):
    edge = w.edge
    roles = {role: nearest(w.matches(role), PRUNE) for role in
             ('collect', 'limited', 'optional', 'chrono', 'retry', 'insertion', 'drop_rows')}
    check(roles['chrono'] == edge(0x38c40f0, 1149) == edge(0x38c40f0, 1487) and
          roles['limited'] == edge(0x38c40f0, 1199) == edge(0x38c40f0, 1537) and
          roles['drop_rows'] == edge(0x38c40f0, 3442) == edge(0x38c56f0, 3646) and
          roles['retry'] == edge(0x38c56f0, 2884), 'maintenance helpers')
    roles['borrowed'] = edge(0x38c56f0, 79)
    roles['drop_paths'] = edge(0x38c40f0, 4075)
    check(roles['borrowed'] == edge(0x38c40f0, 91) and roles['borrowed'] in w.matches('borrowed'),
          'prune formatter witness')
    check(roles['drop_paths'] in w.matches('drop_paths'), 'prune cleanup witness')
    # The collector drops the consumed iterator in its unwind path. Use its CGU
    # as the layout anchor for the corresponding String iterator destructor.
    cleanup = edge(roles['collect'], 445)
    check(cleanup == edge(roles['collect'], 474) and len(w.text(cleanup)) == 123, 'collector unwind')
    roles['drop_iter'] = nearest(w.matches('drop_iter'), cleanup)
    return roles


def predictions(image, probes):
    w = Witnesses(image, probes)
    shared, peers = w.dynamics()
    shared.update(data_roles(w))
    shared['scan'] = w.edge(0x38c40f0, 460)
    check(shared['scan'] == w.edge(0x38c56f0, 537) == SCAN, 'independent scan callers')
    windows = {}
    for base, key in WINDOWS.items():
        extra = {} if base == SELECT else prune_roles(w) if base == PRUNE else scan_roles(w, base)
        symbols = probes[key]['symbols']
        bindings = {name: (shared | extra)[name] for name in symbols}
        windows[base] = bindings
    vec_table = w.edge(windows[SCAN]['rejected_debug'], 79)
    debug = image.got[vec_table + 24]
    check(w.edge(windows[PRUNE]['optional'], 154) == w.edge(windows[PRUNE]['optional'], 271) == debug,
          'optional path formatter')
    return windows, dict(peers=peers, templates=w.comparisons, witnesses=w.reads)


def bind(code, base, fields, choices):
    out = bytearray(code)
    check_fields(code, fields)
    for offset, kind, addend, name in fields:
        check(out[offset:offset+4] == bytes(4), 'nonzero RELA placeholder')
        struct.pack_into('<i', out, offset, choices[name] + addend - base - offset)
    return bytes(out)


def verify_operands(base, code, fields):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(code, base))
    check(sum(i.size for i in ins) == len(code), 'incomplete decode')
    rip = {i.address - base + i.disp_offset for i in ins if i.disp_size == 4 and '[rip ' in i.op_str}
    calls = {i.address - base + 1 for i in ins if i.bytes[0] == 0xe8}
    check(calls == {p for p, k, *_ in fields if k == 4}, 'PLT32 instruction boundaries')
    check(rip == {p for p, k, *_ in fields if k != 4}, 'RIP instruction boundaries')
    return len(ins)


def compare_all(expected, got):
    check(expected == got and expected != got[:-1] and expected != got[1:], 'extent or byte mismatch')
    corrupt = bytearray(got)
    for i in range(len(got)):
        corrupt[i] ^= 1
        check(corrupt != expected, 'missed single-bit mutation')
        corrupt[i] ^= 1
    return len(got)


def metadata(image, addr, probe):
    """Place frame references at observed metadata addresses and compare every byte."""
    frame = image.frames[addr]
    cie, fde = frame['cie'], frame['fde']
    c = bytearray.fromhex(probe['cie'])
    f = bytearray.fromhex(probe['fde'])
    table = bytes.fromhex(probe['lsda'])
    personality = only(slot for slot, dest in image.got.items() if dest == 0x5cad7b0)
    check(c[19:23] == bytes(4) and (f[8:12], f[17:21]) == (bytes(4), bytes(4)), 'frame RELAs')
    struct.pack_into('<i', c, 19, personality - cie - 19)
    struct.pack_into('<Ii', f, 4, fde + 4 - cie, addr - fde - 8)
    struct.pack_into('<i', f, 17, frame['lsda'] - fde - 17)
    compare_all(c, image.read('.eh_frame', cie, len(c)))
    compare_all(f, image.read('.eh_frame', fde, len(f)))
    compare_all(table, image.read('.gcc_except_table', frame['lsda'], len(table)))
    check(table != image.read('.gcc_except_table', frame['lsda'] + 1, len(table)), 'shifted LSDA')
    return dict(cie=hex(cie), fde=hex(fde), lsda=hex(frame['lsda']), personality=hex(personality),
                cie_bytes=len(c), fde_bytes=len(f), lsda_bytes=len(table), fde_sha256=sha(f),
                lsda_sha256=sha(table))


def incoming(image, original):
    """These are checks after predictions. Two scan callers themselves belong to the test."""
    starts = sorted(image.frames)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    records = {}
    for target, calls in {**CALLS, PRUNE: [0x4d98d59]}.items():
        for pc in calls:
            parent = starts[bisect_right(starts, pc) - 1]
            size = image.frames[parent]['end'] - parent
            raw = original[parent] if parent in original else image.read('.text', parent, size)
            op = only(ins for ins in md.disasm_lite(raw, parent) if ins[0] == pc)
            offset = pc - parent
            opcode = raw[offset:offset + op[1]]
            check(op[2] == 'call', 'incoming call')
            if target == PRUNE:
                check(opcode[:2] == b'\xff\x15' and
                      image.got[rel32(raw, parent, offset + 2)] == target, 'prune dispatch')
            else:
                check(opcode[0] == 0xe8 and rel32(raw, parent, offset + 1) == target, 'direct caller')
            records[hex(pc)] = [hex(parent), opcode.hex(), hex(target)]
    return records


def prior(addr, code):
    """Read the previous compiler result only after prediction, for baseline accounting."""
    if addr == SELECT:
        packet = WORK / 'RE-009-i3910-storage-relocations-wave4'
        old = json.loads(source(packet / 'comparison.json'))['records'][145]
        check(old['start'] == SELECT and old['size'] == len(code) and
              sha(code) == old['prior_source_body_sha256'], 'selector baseline')
        field = old['source_offset']
        body = source(packet / 'placed.bin')[field:field + len(code)]
        check(sha(body) == old['source_body_sha256'], 'Wave 4 baseline')
        return body, old['relocations_remaining']
    packet = WORK / ('RE-009-i3910-checkpoint-prune' if addr == PRUNE else 'RE-009-i3910-home-scan')
    old = only(row for row in json.loads(source(packet / 'census.json'))['records'] if row['start'] == addr)
    pos = old['source_offset']
    check(code == source(packet / 'bodies.bin')[pos:pos+len(code)], 'prior caller section')
    return code, len(old['relocations'])


def controls(base, raw, fields, choices, target, details, image):
    """Perturb both individual fields and complete symbol bindings."""
    for pos, _, add, role in fields:
        buf = bytearray(target)
        struct.pack_into('<i', buf, pos, choices[role] + add + 1 - base - pos)
        check(bytes(buf) != target, 'undetected field shift')
    misses = {}
    for role, actual in choices.items():
        candidates = set()
        if role in details['templates']:
            candidates |= {int(v, 16) for v in details['templates'][role]['candidates']}
        if role in ('count', 'rows'):
            candidates |= {a for a, t in image.got.items() if t == image.got[actual]}
        if role in ('config', 'mode'):
            candidates |= {a for a, t in image.got.items() if t in (0x1568de0, 0x15689d0)}
        for other in candidates - {actual}:
            alternate = bind(raw, base, fields, choices | {role: other})
            check(alternate != target, 'alternative also agrees')
        if candidates:
            check(actual in candidates, 'binding outside candidate set')
            misses[role] = len(candidates) - 1
    return misses


def probe_helpers(key, probe, bindings, image):
    # Keep mismatches from the actual calling context. Some external templates
    # or ABI-compatible declarations are necessary for the destination proof.
    result = {}
    modes = {n: k for _, k, _, n in probe['fields']}
    for name, sym in probe['symbols'].items():
        if 'size' not in sym:
            continue
        dest = bindings[name]
        if modes[name] == 9:
            dest = image.got[dest]
        size = image.frames[dest]['end'] - dest
        row = dict(va=hex(dest), actual_extent=size, probe_extent=sym['size'])
        if name == 'scan' and key == 'select':
            row['compared_as'] = 'scan'
        elif 'code' in sym and sym['size'] == size:
            check(dest not in WINDOWS, 'secondary score overlaps caller')
            body = bytes.fromhex(sym['code'])
            check(sha(body) == sym['sha256'], 'probe helper bytes')
            mask = check_fields(body, sym['relas'])
            linked = image.read('.text', dest, size)
            diff = [i for i in range(size) if body[i] != linked[i]]
            row.update(raw_equal=size-len(diff), outside_fields=size-len(mask),
                       differing_nonfields=sorted(set(diff) - mask))
        result[name] = row
    return result


def compare_windows(probes, image, original, predicted, details):
    out, results = bytearray(), []
    for base, key in WINDOWS.items():
        probe = probes[key]
        raw = bytes.fromhex(probe['body'])
        fields = probe['fields']
        target = original[base]
        choices = predicted[base]
        check(len(raw) == len(target) == image.frames[base]['end'] - base, 'FDE extent')
        code = bind(raw, base, fields, choices)
        check(code == target, f'placement mismatch {base:#x}')
        prior_body, remaining = prior(base, raw)
        different = [i for i, (x, y) in enumerate(zip(raw, target)) if x != y]
        baseline = [i for i, (x, y) in enumerate(zip(prior_body, target)) if x != y]
        check(set(different) <= check_fields(raw, fields), 'non-RELA mismatch')
        negatives = controls(base, raw, fields, choices, target, details, image)
        flips = compare_all(code, target)
        frame = metadata(image, base, probe)
        rows = dict(start=base, end=base+len(code), probe=key, source_offset=len(out),
                    raw_body_sha256=sha(raw), source_body_sha256=sha(code), target_body_sha256=sha(target),
                    size=len(code), raw_equal=len(code)-len(different), prior_equal=len(code)-len(baseline),
                    raw_differences=different, prior_differences=baseline, fields=len(fields),
                    prior_masked=remaining, placed_equal=len(code), relocations=[],
                    bindings={k: hex(v) for k, v in choices.items()}, frame=frame,
                    probe_helpers=probe_helpers(key, probe, choices, image),
                    instructions=verify_operands(base, code, fields),
                    negative_controls=dict(bit_flips=flips, field_shifts=len(fields),
                                           alternate_bindings=negatives, truncations=2))
        print(f"{base:#x}..{rows['end']:#x}: raw {rows['raw_equal']}, prior {rows['prior_equal']}, "
              f"placed {len(code)}/{len(code)}, fields {len(fields)}, masks {remaining}->0, "
              f"FDE {frame['fde_bytes']}, LSDA {frame['lsda_bytes']}, alternatives rejected {sum(negatives.values())}")
        results.append(rows)
        out.extend(code)
    totals = {k: sum(r[k] for r in results) for k in
              ('raw_equal', 'prior_equal', 'placed_equal', 'size', 'fields', 'prior_masked')}
    check(list(totals.values()) == [10416, 10444, 11680, 11680, 343, 336], 'baseline totals')
    print('totals', totals)
    return dict(records=results, totals=totals, placed_sha256=sha(out)), bytes(out)


def check_registry():
    peers = json.loads((HERE / 'peers.json').read_text())
    for filename in sorted({peer['registry'] for peer in peers.values()}):
        data = json.loads(Path(filename).read_text())['windows']
        for role, peer in peers.items():
            if peer['registry'] != filename:
                continue
            row = only(t for t in data if t['id'] == peer['id'])
            check(all(row.get(k) == v for k, v in peer.items() if k != 'registry'), 'peer drift ' + role)
    print('disjoint registered peers', len(peers))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--registry', action='store_true')
    parser.add_argument('--probes', type=Path, default=HERE / 'probes.json')
    args = parser.parse_args()
    print('RE-009 #3910 storage node #115', SHA)
    probes = json.loads(args.probes.read_bytes())
    image = Image(Path('artifacts/node/115/hl-node'), target=True)
    original = holdout(image, 0)
    predicted, evidence = predictions(image, probes)
    holdout(image, 0xcc)
    check((predicted, evidence) == predictions(image, probes), 'predictions depend on erased bytes')
    print('two holdout fills agree, peer fields', len(evidence['witnesses']))
    result, placed = compare_windows(probes, image, original, predicted, evidence)
    proof = dict(target_sha256=SHA, inputs=SOURCES, callers=incoming(image, original),
                 **result, **evidence)
    paths = {'placed.bin': placed, 'bindings.json': (json.dumps(proof, sort_keys=True, indent=2) + '\n').encode()}
    if args.registry:
        check_registry()
    for name, data in paths.items():
        if args.write:
            (HERE / name).write_bytes(data)
        check(data == (HERE / name).read_bytes(), 'packet drift ' + name)
        print(sha(data), name)
    print('PASS complete code, frame, exception, caller and mutation checks')


if __name__ == '__main__':
    main()
