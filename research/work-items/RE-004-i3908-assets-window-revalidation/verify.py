#!/usr/bin/env python3
"""RE-004 #3908. Node #115: re-derive, from the target ELF and the committed
probe bytes, the comparison of every assets byte window registered after
BASE (main on 2026-12-18 05:00 UTC).

The MIT verifier of RE-006-i3915-orderbook-window-revalidation with
COMPONENT set to assets and change (d) below. That verifier adapts the one of
RE-010-i3924-dispatch-window-revalidation; checks 1 to 9 are unchanged.
Changes there: (a) per-field claims that orderbook
packets record under other names are read and checked: dest, expected and
target (the decoded destination), target_fn and resolved (the qword .rela.dyn
fills at a GOT destination), callee_bytes (size of the FDE that starts at the
destination), plt (the destination is a PLT entry), section (the target
section holding the destination, or an input-section name merged into it) and
literal (the target bytes at the destination); probe-side facts (PROBE_KEYS)
are listed and not checked; (b) windows without relocation rows get every
control that does not need a field; (c) check 10, a census of PC-relative
operands: every rel32 branch leaving the window and every RIP-relative disp32
in the target body is a field that a relocatable compile leaves to the
linker. An operand without a declared field compares raw, so its probe bytes
were linked or filled at the #115 destination; those are counted per window.

Change (d), for claims the assets packets record under other names:
relative_addend and pointee are the qword .rela.dyn fills at a GOT
destination (SLOT_KEYS); import is the dynamic symbol a GOT slot binds; slot
is the .rela.dyn entry at the destination as [type, addend, symbol name];
source with line and column, or line_column alone, is the
core::panic::Location at the destination (file path, or its tail below a
directory, then line and column); KEY_ALIASES reads the 'resolved' of
RE-007-risk-spot-meta-drop, which that packet sets to the decoded
destination, as a destination claim. line and column without source stay
probe-side. Controls change a recorded Location and a recorded import name.

Change (e): RE-012-i3921-l1map-option-clear-2f0ed60 adds a per-field
constant key (its rebuild_match.py: the probe bytes at symbol + addend + 4
for PC32 rows, null for code and external symbols). A null constant states
nothing and is accepted (NULL_KEYS); a non-null one stays an unread key, so
its window fails until the check is written. A control sets one null
constant.

For each window: (1) [start, end) is an exact .eh_frame FDE; (2) the target
and probe excerpts hash to the registry digests; (3) every byte that differs
lies inside a declared four-byte relocation field; (4) capstone decodes target
and probe linearly to the window end, with the same instruction boundaries;
(5) every field is the rel32 of a direct branch or the disp32 of a memory
operand, and its bytes are that displacement; (6) the relocation kind fits the
instruction and the decoded destination: PLT32 a direct branch to an FDE start
or the PLT, GOTPCREL a RIP-relative operand on a .got slot that .rela.dyn
fills, PC32 a RIP-relative operand outside the GOT, TPOFF32 an fs-based
displacement; (7) every destination, GOT value, callee extent or data constant
the packet records for a field equals the decoded one; (8) fields naming the
same probe symbol decode to the same symbol address (the GOT value for GOT
fields); (9) a field on a GOT slot or PLT entry that binds a dynamic symbol
names that symbol. Code destinations are looked up among registered windows.

The registry's comparison results, difference offsets and the packets' own
verdicts are not read. Addends enter only the symbol address of check 8. The
ELF is read as data; nothing is executed.

    python3 -B research/work-items/RE-004-i3908-assets-window-revalidation/verify.py [--write]

--write selects the windows from git history at BASE and rewrites
records.json. The default mode re-derives every record from the current
registry and requires equality with records.json, except the callee
registration counts, which grow as other windows are registered. MIT.
"""
import argparse
import functools
import hashlib
import json
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

import capstone
from capstone import x86 as cx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import x86_115 as X  # noqa: E402

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
BASE = '6bc3e493511d23402f4d67afc545009dde782961'
COMPONENT = 'assets'
RECORDS = HERE / 'records.json'
KIND_NAMES = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL', 23: 'TPOFF32', 41: 'GOTPCRELX', 42: 'REX_GOTPCRELX'}
GOT_KINDS = (9, 41, 42)
# Recorded per-field claims: the decoded destination and the data bytes it
# points to.
DEST_KEYS = ('target_va', 'destination', 'target_destination', 'dest', 'expected', 'target')
# got_target_va, got_function, target_fn and resolved name the filled qword at
# the destination, target_callee the code reached directly or through a GOT slot.
SLOT_KEYS = ('got_target_va', 'got_function', 'target_callee', 'target_fn', 'resolved',
             'relative_addend', 'pointee')
# Change (d): a GOT slot's dynamic symbol, its .rela.dyn entry, and a Location.
IMPORT_KEYS = ('import', 'slot')
LOCATION_KEYS = ('source', 'line_column')
# Packets whose key means something else: RE-007-risk-spot-meta-drop/verify.py
# sets 'resolved' to the pinned destination of each field.
KEY_ALIASES = {'research/work-items/RE-007-risk-spot-meta-drop/records.json': {'resolved': 'destination'}}
DATA_KEYS = ('target_data', 'data')
# Target-side claims added for the orderbook packets (checked in derive).
EXTRA_KEYS = ('literal', 'callee_bytes', 'plt', 'section')
NAME_KEYS = ('offset', 'width', 'kind', 'type', 'addend', 'symbol', 'role', 'method', 'label')
# Probe-side facts (addresses inside a probe ELF that is not committed, the
# probe's own layout, source positions and packet annotations).
PROBE_KEYS = ('compiled_destination', 'compiled_callee', 'compiled_sha256', 'compiled_size', 'peer_call',
              'linked', 'base', 'linked_fn', 'linked_size', 'function', 'iterator', 'iterator_symbol',
              'line', 'column', 'callee_equal', 'filled_in_source')
CALLEE_KEYS = ('target_size', 'target_sha256')
# Change (e): keys accepted only when their value is null (no claim).
NULL_KEYS = ('constant',)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


@functools.lru_cache(maxsize=None)
def read_json(path):
    return json.loads((ROOT / path).read_text())


@functools.lru_cache(maxsize=None)
def read_bytes(path):
    return (ROOT / path).read_bytes()


def relocation_rows(item):
    ref = item.get('relocations')
    if ref is None:
        return []
    doc = read_json(ref['path'])
    for key in ref['pointer']:
        doc = doc[key]
    rows = [doc] if isinstance(doc, dict) else list(doc)
    alias = KEY_ALIASES.get(ref['path'])
    if alias:
        rows = [{alias.get(k, k): v for k, v in row.items()} for row in rows]
    return rows


def excerpt(item):
    src = item['source']
    data = read_bytes(src['path'])
    if src.get('encoding') == 'hex':
        data = bytes.fromhex(data.decode('ascii'))
    begin = src.get('offset', 0)
    return data[begin:begin + src.get('length', item['end'] - item['start'])]


class Target:
    def __init__(self):
        self.image = X.load_image(BINARY, PIN)
        self.relative = self.image.relative()
        self.imports = {slot: sym for slot, kind, _, sym in self.image.relocations() if kind == 6}
        self.dynamic = {slot: (kind, addend, sym) for slot, kind, addend, sym in self.image.relocations()}
        self.sections = sorted((s for s in self.image.sections if s['address'] and s['size']),
                               key=lambda s: s['address'])
        named, blob = self.image.named, self.image.blob
        self.jump_slots = {}
        rela = named['.rela.plt']
        for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot, info, _ = struct.unpack_from('<QQq', blob, at)
            if info & 0xFFFFFFFF == 7:
                self.jump_slots[slot] = info >> 32

    def dynamic_name(self, index):
        symbols, strings, blob = self.image.named['.dynsym'], self.image.named['.dynstr'], self.image.blob
        at = strings['offset'] + struct.unpack_from('<I', blob, symbols['offset'] + 24 * index)[0]
        return blob[at:blob.index(b'\0', at)].decode()

    def import_name(self, va, cls):
        """Dynamic symbol a GOT slot or a PLT entry (through its jump slot) binds."""
        if cls == 'got-import':
            return self.dynamic_name(self.imports[va])
        for insn in MD.disasm(self.read(va, 16), va):
            ops = insn.operands
            if insn.mnemonic.endswith('jmp') and ops and ops[0].type == cx.X86_OP_MEM and ops[0].mem.base == cx.X86_REG_RIP:
                slot = insn.address + insn.size + ops[0].mem.disp
                index = self.jump_slots.get(slot, self.imports.get(slot))
                return None if index is None else self.dynamic_name(index)
        return None

    def section(self, va):
        for s in self.sections:
            if s['address'] <= va < s['address'] + s['size']:
                return s['name']
        return None

    def read(self, va, size):
        at = self.image.offset(va)
        return bytes(self.image.blob[at:at + size])

    def classify(self, va):
        """Destination class: FDE start, PLT, filled GOT slot, other code, or a data section."""
        name = self.section(va)
        if va in self.image.fde_ends:
            return 'fde'
        if name in ('.plt', '.plt.sec', '.plt.got'):
            return 'plt'
        if name in ('.got', '.got.plt'):
            if va in self.relative:
                return 'got-relative'
            return 'got-import' if va in self.imports else 'got-unfilled'
        if name == '.text':
            return 'text-inside'
        return 'data:%s' % name


def site(insn, start, offset, body):
    """Role and destination of the four-byte field at window offset."""
    rel = offset - (insn.address - start)
    value = struct.unpack_from('<i', body, offset)[0]
    ops = insn.operands
    if ((insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL)) and len(ops) == 1
            and ops[0].type == cx.X86_OP_IMM and insn.imm_size == 4 and rel == insn.imm_offset
            and rel + 4 == insn.size):
        dest = ops[0].imm
        return ('branch', dest) if dest == insn.address + insn.size + value else (None, None)
    for op in ops:
        if op.type != cx.X86_OP_MEM or insn.disp_offset == 0 or rel != insn.disp_offset:
            continue
        if op.mem.disp != value:
            return None, None
        if op.mem.base == cx.X86_REG_RIP and op.mem.index == 0:
            return 'rip', insn.address + insn.size + value
        if op.mem.base == 0 and op.mem.index == 0 and op.mem.segment == cx.X86_REG_FS:
            return 'fs', value
    return None, None


def as_int(value):
    if isinstance(value, bool):
        return 'bad'
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.startswith('0x'):
        try:
            return int(value, 16)
        except ValueError:
            return 'bad'
    return 'bad'


def derive(t, item, rows, probe, registered):
    start, end = item['start'], item['end']
    failures = []

    def fail(check, text):
        failures.append('%s: %s' % (check, text))

    try:
        fde = t.image.exact_fde(start)
    except X.EvidenceError as error:
        fde = None
        fail('fde', str(error))
    if fde is not None and fde != (start, end):
        fail('fde', 'FDE is [%#x, %#x)' % fde)
    body = t.read(start, end - start)
    if sha(body) != item['target_body_sha256']:
        fail('digest', 'target body')
    if sha(probe) != item['source']['body_sha256']:
        fail('digest', 'probe body')
    if len(probe) != len(body):
        fail('digest', 'probe length %d' % len(probe))
        return {'failures': failures}
    masks, fields = set(), []
    for row in rows:
        offset, width, kind = row.get('offset'), row.get('width', 4), row.get('kind', row.get('type'))
        span = set(range(offset, offset + 4)) if type(offset) is int else set()
        if width != 4 or kind not in KIND_NAMES or not span or offset < 0 or offset + 4 > len(body) or span & masks:
            fail('fields', 'unsupported or overlapping field %r' % row)
            continue
        masks |= span
        fields.append((offset, kind, row))
    differing = {i for i in range(len(body)) if body[i] != probe[i]}
    outside = sorted(differing - masks)
    if outside:
        fail('mask', '%d differing bytes outside fields, first +%#x' % (len(outside), outside[0]))
    insns = list(MD.disasm(body, start))
    if sum(i.size for i in insns) != len(body):
        fail('decode', 'target decode stops at +%#x' % sum(i.size for i in insns))
    probe_insns = [(i.address, i.size) for i in MD.disasm(probe, start)]
    if probe_insns != [(i.address, i.size) for i in insns]:
        fail('decode', 'probe instruction boundaries differ')
    at = {}
    for insn in insns:
        for k in range(insn.size):
            at[insn.address - start + k] = insn
    kinds, roles, classes, claims, callees = Counter(), Counter(), Counter(), Counter(), set()
    symbols, unknown, imports, private = {}, set(), Counter(), {}
    for offset, kind, row in fields:
        insn = at.get(offset)
        if insn is None or at.get(offset + 3) is not insn:
            fail('position', '+%#x crosses an instruction' % offset)
            continue
        role, dest = site(insn, start, offset, body)
        text = '+%#x %s %s' % (offset, insn.mnemonic, insn.op_str)
        if role is None:
            fail('position', '%s: field is not a rel32 or disp32' % text)
            continue
        kinds[KIND_NAMES[kind]] += 1
        roles[role] += 1
        cls = 'tls' if role == 'fs' else t.classify(dest)
        # The qword at the destination when .rela.dyn fills it (a GOT slot or a
        # pointer in data), and the code the field reaches directly or through it.
        value = t.relative.get(dest)
        callee = dest if cls == 'fde' else value if cls == 'got-relative' else None
        fits = {4: role == 'branch' and cls in ('fde', 'plt'),
                2: role == 'rip' and (cls == 'fde' or cls.startswith('data:')),
                23: role == 'fs'}.get(kind, role == 'rip' and cls in ('got-relative', 'got-import'))
        if not fits:
            fail('kind', '%s: %s %s destination %s' % (text, KIND_NAMES[kind], role,
                                                       cls if dest is None else '%s %#x' % (cls, dest)))
            continue
        target_class = cls
        if cls == 'got-relative':
            target_class = 'got->' + t.classify(value)
            if t.section(value) == '.text' and value not in t.image.fde_ends:
                fail('kind', '%s: GOT value %#x is not an FDE start' % (text, value))
        classes[target_class] += 1
        if callee in t.image.fde_ends:
            callees.add(callee)
        if cls in ('got-import', 'plt'):
            name = t.import_name(dest, cls)
            imports['named' if row.get('symbol') else 'unnamed'] += 1
            if name is None or (row.get('symbol') and row['symbol'].split('@')[0] != name):
                fail('imports', '%s: probe symbol %r, target binds %r' % (text, row.get('symbol'), name))
        for key in row:
            if key not in (NAME_KEYS + DEST_KEYS + SLOT_KEYS + DATA_KEYS + EXTRA_KEYS + PROBE_KEYS + CALLEE_KEYS
                           + IMPORT_KEYS + LOCATION_KEYS) and not (key in NULL_KEYS and row[key] is None):
                unknown.add(key)
        if row.get('literal') is not None:
            claims['literal'] += 1
            data = row['literal'].encode()
            if not cls.startswith('data:') or t.read(dest, len(data)) != data:
                fail('claims', '%s: literal %r is not at the destination' % (text, row['literal']))
        if row.get('callee_bytes') is not None:
            claims['callee_bytes'] += 1
            try:
                begin, finish = t.image.exact_fde(dest)
                size = finish - begin
            except X.EvidenceError:
                size = None
            if size != row['callee_bytes']:
                fail('claims', '%s: callee_bytes %r, FDE at the destination %r' % (text, row['callee_bytes'], size))
        if row.get('plt') is not None:
            claims['plt'] += 1
            if bool(row['plt']) != (cls == 'plt'):
                fail('claims', '%s: plt %r, destination %s' % (text, row['plt'], cls))
        if row.get('section') is not None:
            claims['section'] += 1
            held = t.section(dest)
            if held is None or not (row['section'] == held or row['section'].startswith(held + '.')):
                fail('claims', '%s: section %r, destination in %r' % (text, row['section'], held))
        for key in DEST_KEYS:
            if row.get(key) is not None:
                claims[key] += 1
                if as_int(row[key]) != dest:
                    fail('claims', '%s: %s %r, decoded %#x' % (text, key, row[key], dest))
        for key in SLOT_KEYS:
            if row.get(key) is not None:
                claims[key] += 1
                found = callee if key == 'target_callee' else value
                if as_int(row[key]) != found:
                    fail('claims', '%s: %s %r, decoded %r' % (text, key, row[key], found))
        for key in DATA_KEYS:
            if row.get(key) is not None:
                claims[key] += 1
                data = bytes.fromhex(row[key])
                if not cls.startswith('data:') or t.read(dest, len(data)) != data:
                    fail('claims', '%s: %s differs from the target bytes' % (text, key))
        if row.get('import') is not None:
            claims['import'] += 1
            bound = t.import_name(dest, cls) if cls == 'got-import' else None
            if bound != row['import']:
                fail('claims', '%s: import %r, target binds %r' % (text, row['import'], bound))
        if row.get('slot') is not None:
            claims['slot'] += 1
            entry = t.dynamic.get(dest)
            found = None if entry is None else [entry[0], entry[1], t.dynamic_name(entry[2]) if entry[2] else '']
            if found != list(row['slot']):
                fail('claims', '%s: slot %r, .rela.dyn has %r' % (text, row['slot'], found))
        if any(row.get(k) is not None for k in LOCATION_KEYS):
            claims['location'] += 1
            want = list(row['line_column']) if row.get('line_column') is not None else [row.get('line'), row.get('column')]
            try:
                path, line, column = t.image.location(dest, t.relative)
            except (KeyError, ValueError, IndexError, struct.error, UnicodeDecodeError):
                path = line = column = None
            source = row.get('source')
            if (path is None or not cls.startswith('data:') or [line, column] != want
                    or (source is not None and path != source and not path.endswith('/' + source))):
                fail('claims', '%s: Location %r %r, target %r %r %r' % (text, source, want, path, line, column))
        if row.get('target_callee') is not None and any(row.get(k) is not None for k in CALLEE_KEYS):
            claims['callee extent'] += 1
            try:
                begin, finish = t.image.exact_fde(row['target_callee'])
                extent = finish - begin, sha(t.read(begin, finish - begin))
            except X.EvidenceError:
                extent = None
            if extent is None or (row.get('target_size', extent[0]), row.get('target_sha256', extent[1])) != extent:
                fail('claims', '%s: callee extent or digest differs' % text)
        if row.get('symbol') and role != 'fs':
            tail = insn.size - (offset - (insn.address - start)) - 4
            if kind in GOT_KINDS:
                slot = dest - row['addend'] - 4 - tail
                identity = ('value', t.relative[slot]) if slot in t.relative else ('import', t.imports.get(slot))
            else:
                identity = ('address', dest - row['addend'] - 4 - tail)
            symbols.setdefault(row['symbol'], set()).add(identity)
            private[offset] = (cls, identity)
    for name, identities in sorted(symbols.items()):
        if len(identities) != 1:
            fail('symbols', '%s decodes to %d addresses' % (name, len(identities)))
    if unknown:
        fail('fields', 'unread keys %s' % sorted(unknown))
    # Check 10: PC-relative operands of the target body that leave the window.
    declared = {offset for offset, _, _ in fields}
    external, unfielded, short = set(), Counter(), 0
    for insn in insns:
        ops = insn.operands
        if ((insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL)) and len(ops) == 1
                and ops[0].type == cx.X86_OP_IMM):
            dest = ops[0].imm
            if start <= dest < end:
                continue
            if insn.imm_size != 4:
                short += 1
                continue
            offset = insn.address - start + insn.imm_offset
        else:
            rip = [op for op in ops if op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RIP]
            if not rip or insn.disp_offset == 0:
                continue
            dest = insn.address + insn.size + rip[0].mem.disp
            if start <= dest < end:
                continue
            offset = insn.address - start + insn.disp_offset
        external.add(offset)
        if offset not in declared:
            unfielded[t.classify(dest)] += 1
    pc_relative = {'operands': len(external), 'without_field': sum(unfielded.values()),
                   'destinations_without_field': dict(sorted(unfielded.items())),
                   'fields_not_on_operands': len(declared - external), 'short_branches_out': short}
    return {
        'failures': failures,
        'bytes': len(body),
        'fields': len(fields),
        'kinds': dict(sorted(kinds.items())),
        'roles': dict(sorted(roles.items())),
        'destinations': dict(sorted(classes.items())),
        'differing_bytes': len(differing),
        'equal_outside_fields': len(body) - len(masks) - len(outside),
        'claims': dict(sorted(claims.items())),
        'symbols': len(symbols),
        'imports': dict(sorted(imports.items())),
        'callees': {'total': len(callees), 'registered': len(callees & registered),
                    'unregistered': ['%#x' % c for c in sorted(callees - registered)]},
        'pc_relative': pc_relative,
        '_fields': private,
    }


def first_failure(result):
    return result['failures'][0].split(':')[0] if result['failures'] else None


def controls(t, item, rows, probe, registered, fields):
    """Corrupt one input at a time; each corruption must make the window fail."""
    out = {}
    named = [(i, r) for i, r in enumerate(rows) if r['offset'] in fields]
    pair = next(((i, j) for i, a in named for j, b in named
                 if i < j and a['symbol'] != b['symbol'] and fields[a['offset']][1] != fields[b['offset']][1]), None)
    if pair is not None:
        swapped = [dict(r) for r in rows]
        swapped[pair[1]]['symbol'] = rows[pair[0]]['symbol']
        out['symbol of another field'] = derive(t, item, swapped, probe, registered)
    imported = next((i for i, r in named if fields[r['offset']][0] in ('got-import', 'plt')), None)
    if imported is not None:
        renamed = [dict(r) for r in rows]
        renamed[imported]['symbol'] += '_x'
        out['import symbol renamed'] = derive(t, item, renamed, probe, registered)
    for label, keys, change in (('recorded GOT value moved', SLOT_KEYS, lambda v: as_int(v) + 0x10),
                                ('recorded data changed', DATA_KEYS, lambda v: '%x' % (int(v[0], 16) ^ 1) + v[1:]),
                                ('recorded import changed', IMPORT_KEYS,
                                 lambda v: v + '_x' if isinstance(v, str) else list(v[:2]) + [v[2] + '_x'])):
        changed = [dict(r) for r in rows]
        row = next((r for r in changed if any(r.get(k) is not None for k in keys)), None)
        if row is not None:
            key = next(k for k in keys if row.get(k) is not None)
            row[key] = change(row[key])
            out[label] = derive(t, item, changed, probe, registered)
    changed = [dict(r) for r in rows]
    row = next((r for r in changed if any(r.get(k) is not None for k in LOCATION_KEYS)), None)
    if row is not None:
        if row.get('line_column') is not None:
            row['line_column'] = [row['line_column'][0] + 1, row['line_column'][1]]
        else:
            row['line'] = (row.get('line') or 0) + 1
        out['recorded Location line moved'] = derive(t, item, changed, probe, registered)
    changed = [dict(r) for r in rows]
    row = next((r for r in changed if r.get('source') is not None), None)
    if row is not None:
        row['source'] = 'x' + row['source']
        out['recorded Location file changed'] = derive(t, item, changed, probe, registered)
    changed = [dict(r) for r in rows]
    row = next((r for r in changed if any(k in r and r[k] is None for k in NULL_KEYS)), None)
    if row is not None:
        row[next(k for k in NULL_KEYS if k in row and row[k] is None)] = {'bytes': '00', 'pointers': []}
        out['recorded null constant set'] = derive(t, item, changed, probe, registered)
    spans = set()
    for row in rows:
        spans |= set(range(row['offset'], row['offset'] + 4))
    free = next(i for i in range(len(probe)) if i not in spans)
    flipped = bytearray(probe)
    flipped[free] ^= 1
    shadow = dict(item, source=dict(item['source'], body_sha256=sha(bytes(flipped))))
    out['probe byte outside fields'] = derive(t, shadow, rows, bytes(flipped), registered)
    if rows:
        moved = [dict(r) for r in rows]
        moved[0]['offset'] += 1
        out['first field moved by one byte'] = derive(t, item, moved, probe, registered)
        kinds = [dict(r) for r in rows]
        kind = kinds[0].get('kind', kinds[0].get('type'))
        kinds[0]['kind' if 'kind' in kinds[0] else 'type'] = {4: 9, 9: 4, 2: 9}.get(kind, 4)
        out['first field kind swapped'] = derive(t, item, kinds, probe, registered)
    body = t.read(item['start'], item['end'] - item['start'])
    opcode = next(i.address - item['start'] for i in MD.disasm(body, item['start'])
                  if not spans & set(range(i.address - item['start'], i.address - item['start'] + 4))
                  and i.address - item['start'] + 4 <= len(body))
    fake = [dict(r) for r in rows] + [{'offset': opcode, 'width': 4, 'kind': 4, 'addend': -4}]
    out['field over an opcode'] = derive(t, item, fake, probe, registered)
    claimed = [dict(r) for r in rows]
    for row in claimed:
        key = next((k for k in DEST_KEYS if row.get(k) is not None), None)
        if key is not None:
            row[key] = as_int(row[key]) + 0x10
            out['recorded destination moved'] = derive(t, item, claimed, probe, registered)
            break
    short = dict(item, end=item['end'] - 1, target_body_sha256=sha(body[:-1]),
                 source=dict(item['source'], body_sha256=sha(probe[:-1])))
    out['window one byte short'] = derive(t, short, [r for r in rows if r['offset'] + 4 <= len(body) - 1],
                                          probe[:-1], registered)
    return {name: first_failure(result) for name, result in out.items()}


def ids_at(rev):
    def show(path):
        return json.loads(subprocess.run(['git', '-C', str(ROOT), 'show', '%s:%s' % (rev, path)],
                                         capture_output=True, check=True).stdout)
    index = show('research/byte-windows.json')
    ids = {w['id'] for w in index.get('windows', [])}
    for shard in index.get('shards', []):
        ids |= {w['id'] for w in show(shard if isinstance(shard, str) else shard['path']).get('windows', [])}
    return ids


def build(selected=None):
    t = Target()
    windows = byte_progress.load_registry(ROOT)['windows']
    registered = {w['start'] for w in windows if w.get('target', 'node115') == 'node115'}
    by_id = {w['id']: w for w in windows}
    if selected is None:
        before = ids_at(BASE)
        selected = sorted((w for w in windows if w.get('component') == COMPONENT and w['id'] not in before),
                          key=lambda w: (w['start'], w['id']))
        selected = [w['id'] for w in selected]
    records, tally = [], Counter()
    for wid in selected:
        item = by_id.get(wid)
        if item is None or item.get('component') != COMPONENT:
            records.append({'id': wid, 'failures': ['registry: window missing or moved']})
            continue
        rows = relocation_rows(item)
        probe = excerpt(item)
        result = derive(t, item, rows, probe, registered)
        fields = result.pop('_fields', {})
        result = {'id': wid, 'start': '%#x' % item['start'], 'end': '%#x' % item['end'],
                  'packet': item['evidence'].split('/')[2], **result,
                  'controls': controls(t, item, rows, probe, registered, fields)}
        records.append(result)
    return {'target': PIN, 'base': BASE, 'component': COMPONENT, 'windows': records}


def summary(doc):
    rows = doc['windows']
    good = [r for r in rows if not r['failures']]
    total = Counter()
    for key in ('bytes', 'fields', 'differing_bytes', 'equal_outside_fields', 'symbols'):
        total[key] = sum(r.get(key, 0) for r in rows)
    kinds, dests, claims, ctl, imports = Counter(), Counter(), Counter(), Counter(), Counter()
    for r in rows:
        kinds.update(r.get('kinds', {}))
        imports.update(r.get('imports', {}))
        dests.update(r.get('destinations', {}))
        claims.update(r.get('claims', {}))
        for name, check in r.get('controls', {}).items():
            ctl[(name, check)] += 1
    callees = {c for r in rows for c in r.get('callees', {}).get('unregistered', [])}
    pcr = [r['pc_relative'] for r in rows if 'pc_relative' in r]
    unfielded = Counter()
    for p in pcr:
        unfielded.update(p['destinations_without_field'])
    placed = [r for r in rows if r.get('pc_relative', {}).get('without_field')]
    lines = ['target %s base %s component %s' % (doc['target'], doc['base'][:10], doc['component']),
             'windows %d confirmed %d bytes %d fields %d' % (len(rows), len(good), total['bytes'], total['fields']),
             'fields by kind ' + ' '.join('%s %d' % kv for kv in sorted(kinds.items())),
             'destinations ' + ' '.join('%s %d' % kv for kv in sorted(dests.items())),
             'differing bytes %d, all inside fields: %s; equal bytes outside fields %d of %d' % (
                 total['differing_bytes'], all('mask' not in ' '.join(r['failures']) for r in rows),
                 total['equal_outside_fields'], total['bytes'] - 4 * total['fields']),
             'recorded claims checked ' + ' '.join('%s %d' % kv for kv in sorted(claims.items())),
             'named symbols %d' % total['symbols'],
             'GOT and PLT imports ' + ' '.join('%s %d' % kv for kv in sorted(imports.items())),
             'callees registered %d of %d (distinct unregistered %d)' % (
                 sum(r.get('callees', {}).get('registered', 0) for r in rows),
                 sum(r.get('callees', {}).get('total', 0) for r in rows), len(callees)),
             'PC-relative operands leaving a window %d: with a declared field %d, without %d '
             '(in %d windows, %d bytes; fields not on such an operand %d; short branches out %d)' % (
                 sum(p['operands'] for p in pcr), sum(p['operands'] - p['without_field'] for p in pcr),
                 sum(p['without_field'] for p in pcr), len(placed), sum(r['bytes'] for r in placed),
                 sum(p['fields_not_on_operands'] for p in pcr), sum(p['short_branches_out'] for p in pcr)),
             'destinations without a field ' + ' '.join('%s %d' % kv for kv in sorted(unfielded.items())),
             'windows with no relocation rows %d (%d bytes), of which with PC-relative operands %d' % (
                 sum(1 for r in rows if r.get('fields') == 0),
                 sum(r['bytes'] for r in rows if r.get('fields') == 0),
                 sum(1 for r in rows if r.get('fields') == 0 and r['pc_relative']['operands']))]
    for (name, check), n in sorted(ctl.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
        lines.append('control %-32s %3d rejected by %s' % (name, n, check) if check
                     else 'control %-32s %3d ACCEPTED' % (name, n))
    for r in rows:
        p = r.get('pc_relative', {})
        lines.append('%-52s %9s %5s %3s %4s %3s/%-3s %s' % (
            r['id'], r.get('start', '-'), r.get('bytes', '-'), r.get('fields', '-'), r.get('differing_bytes', '-'),
            p.get('without_field', '-'), p.get('operands', '-'), '; '.join(r['failures']) or 'confirmed'))
    return lines


def strip(doc):
    return {**doc, 'windows': [{k: v for k, v in r.items() if k != 'callees'} for r in doc['windows']]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.write:
        doc = build()
        RECORDS.write_text(json.dumps(doc, indent=1) + '\n')
    else:
        recorded = json.loads(RECORDS.read_text())
        doc = build([r['id'] for r in recorded['windows']])
        if strip(doc) != strip(recorded):
            print('records.json differs from the re-derived records')
            for old, new in zip(recorded['windows'], doc['windows']):
                if strip({'windows': [old]}) != strip({'windows': [new]}):
                    print(' ', old['id'])
            return 1
    print('\n'.join(summary(doc)))
    bad = [r['id'] for r in doc['windows'] if r['failures']]
    accepted = [r['id'] for r in doc['windows'] if not all(r.get('controls', {}).values())]
    return 1 if bad or accepted else 0


if __name__ == '__main__':
    sys.exit(main())
