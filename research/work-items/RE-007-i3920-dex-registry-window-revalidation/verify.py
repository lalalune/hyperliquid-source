#!/usr/bin/env python3
"""RE-007 #3920. Node #115: re-derive, from the target ELF and the committed
probe bytes, the comparison of every dex-registry byte window registered
after BASE (main on 2026-12-18 01:30 UTC).

Method and code from RE-010-i3924-dispatch-window-revalidation/verify.py
(94c21dc5ae, action-dispatch), with COMPONENT set to dex-registry and these
additions, needed because the dex-registry packets record more per-field
claims: (a) relaxed TLS fields (kind 22 with relaxation gottpoff-ie-le): the
probe's mov r64, qword ptr [rip + disp32] must be the target's mov r64, imm32
at the same position, same register and field offset; the TP offset must lie
in PT_TLS, and the bytes that may differ outside the field are the rest of
that instruction; (b) the claim keys base (symbol address), literal (bytes at
the symbol: hex when written with symbol_offset, text when written with
section), section (output section of the probe's input section), line/column/
source (the panic Location at the symbol), resolved and pointee (GOT value or
import name), callee_bytes/linked_size/helper_size (FDE size of the callee)
and helper_offsets (rel32/disp32 sites of the target callee) are checked;
symbol_offset and local_size are probe facts and filled_in_source a
provenance flag: they are counted, not checked.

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

    python3 -B research/work-items/RE-007-i3920-dex-registry-window-revalidation/verify.py [--write]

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
BASE = '62701879d07a6c743cd0538ec0da4eb49dbec58e'
COMPONENT = 'dex-registry'
RECORDS = HERE / 'records.json'
KIND_NAMES = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL', 22: 'GOTTPOFF', 23: 'TPOFF32', 41: 'GOTPCRELX',
              42: 'REX_GOTPCRELX'}
GOT_KINDS = (9, 41, 42)
RELAXED = 'gottpoff-ie-le'  # the only relaxation recorded; kind 22 must carry it
# Claims added for the dex-registry packets (see the docstring).
SIZE_KEYS = ('callee_bytes', 'linked_size', 'helper_size')
EXTRA_KEYS = ('base', 'literal', 'section', 'line', 'column', 'source', 'resolved', 'pointee',
              'helper_offsets', 'relaxation') + SIZE_KEYS
DISCLOSED_KEYS = ('filled_in_source',)
# Output section of an input section, longest prefix first.
OUTPUT_SECTIONS = ('.data.rel.ro', '.rodata', '.text', '.data', '.bss', '.tdata', '.tbss')
# Recorded per-field claims: the decoded destination and the data bytes it
# points to.
DEST_KEYS = ('target_va', 'destination', 'target_destination')
# got_target_va and got_function name the filled qword at the destination,
# target_callee the code reached directly or through a GOT slot.
SLOT_KEYS = ('got_target_va', 'got_function', 'target_callee')
DATA_KEYS = ('target_data', 'data')
NAME_KEYS = ('offset', 'width', 'kind', 'type', 'addend', 'symbol', 'role', 'method', 'label')
# Probe-side facts (addresses inside a probe ELF that is not committed).
PROBE_KEYS = ('compiled_destination', 'compiled_callee', 'compiled_sha256', 'compiled_size', 'peer_call',
              'symbol_offset', 'local_size')
CALLEE_KEYS = ('target_size', 'target_sha256')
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
    return [doc] if isinstance(doc, dict) else list(doc)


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
        self.sections = sorted((s for s in self.image.sections if s['address'] and s['size']),
                               key=lambda s: s['address'])
        named, blob = self.image.named, self.image.blob
        self.jump_slots = {}
        rela = named['.rela.plt']
        for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot, info, _ = struct.unpack_from('<QQq', blob, at)
            if info & 0xFFFFFFFF == 7:
                self.jump_slots[slot] = info >> 32
        # PT_TLS: local-exec offsets lie in [-align_up(p_memsz, p_align), 0).
        phoff, = struct.unpack_from('<Q', blob, 0x20)
        entsize, count = struct.unpack_from('<HH', blob, 0x36)
        tls = [struct.unpack_from('<IIQQQQQQ', blob, phoff + i * entsize) for i in range(count)]
        tls = [h for h in tls if h[0] == 7]
        self.tls_size = None
        if len(tls) == 1:
            memsz, align = tls[0][6], max(tls[0][7], 1)
            self.tls_size = -(-memsz // align) * align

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


def relaxed_site(insn, probe_insn, start, offset):
    """TP offset of an IE->LE relaxed field, or None: the probe's
    mov r64, qword ptr [rip + disp32] is the target's mov r64, imm32 with the
    same register, length and field position."""
    rel = offset - (insn.address - start)
    if probe_insn is None or (probe_insn.address, probe_insn.size) != (insn.address, insn.size):
        return None
    t_ops, p_ops = insn.operands, probe_insn.operands
    if not (insn.mnemonic == 'mov' and len(t_ops) == 2 and t_ops[0].type == cx.X86_OP_REG and t_ops[0].size == 8
            and t_ops[1].type == cx.X86_OP_IMM and insn.imm_size == 4 and insn.imm_offset == rel
            and rel + 4 == insn.size):
        return None
    if not (probe_insn.mnemonic == 'mov' and len(p_ops) == 2 and p_ops[0].type == cx.X86_OP_REG
            and p_ops[0].reg == t_ops[0].reg and p_ops[1].type == cx.X86_OP_MEM and p_ops[1].size == 8
            and p_ops[1].mem.base == cx.X86_REG_RIP and p_ops[1].mem.index == 0
            and probe_insn.disp_offset == rel and rel + 4 == probe_insn.size):
        return None
    return t_ops[1].imm


def output_section(name):
    for prefix in OUTPUT_SECTIONS:
        if name == prefix or name.startswith(prefix + '.'):
            return prefix
    return None


def as_int(value):
    if isinstance(value, bool):
        return 'bad'
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.startswith('0x'):
        return int(value, 16)
    return 'bad'


def extra_claims(t, row, text, cls, dest, value, callee, symbol_va, claims, fail):
    """Claims the dex-registry packets record beyond the action-dispatch ones."""
    if row.get('base') is not None:
        claims['base'] += 1
        if symbol_va is None or as_int(row['base']) != symbol_va:
            fail('claims', '%s: base %r, decoded %r' % (text, row['base'], symbol_va))
    if row.get('literal') is not None:
        claims['literal'] += 1
        data = None
        try:
            # census.py rows write the probe constant as hex with symbol_offset;
            # check.py/replay.py rows write it as text with section.
            data = (bytes.fromhex(row['literal']) if 'symbol_offset' in row
                    else row['literal'].encode() if 'section' in row else None)
        except (ValueError, AttributeError):
            data = None
        if (not data or symbol_va is None or not t.classify(symbol_va).startswith('data:')
                or t.read(symbol_va, len(data)) != data):
            fail('claims', '%s: literal differs from the target bytes' % text)
    if row.get('section') is not None:
        claims['section'] += 1
        if symbol_va is None or output_section(row['section']) != t.section(symbol_va):
            fail('claims', '%s: probe section %r, target section %r' % (
                text, row['section'], symbol_va is not None and t.section(symbol_va)))
    if any(row.get(k) is not None for k in ('line', 'column', 'source')):
        claims['location'] += 1
        ok = symbol_va is not None and t.section(symbol_va) is not None and isinstance(row.get('source'), str)
        if ok:
            _, length, line, column = struct.unpack('<QQII', t.read(symbol_va, 24))
            pointer = t.relative.get(symbol_va)
            ok = (pointer is not None and (line, column) == (row.get('line'), row.get('column'))
                  and t.read(pointer, length).endswith(row['source'].encode()))
        if not ok:
            fail('claims', '%s: panic Location differs' % text)
    if row.get('resolved') is not None:
        claims['resolved'] += 1
        want = row['resolved']
        if type(want) is int:
            got = value if cls == 'got-relative' else None
        else:
            got = t.import_name(dest, cls) if cls in ('got-import', 'plt') else None
        if got != want:
            fail('claims', '%s: resolved %r, decoded %r' % (text, want, got))
    if row.get('pointee') is not None:
        claims['pointee'] += 1
        if cls != 'got-relative' or as_int(row['pointee']) != value:
            fail('claims', '%s: pointee %r, GOT value %r' % (text, row['pointee'], value))
    for key in SIZE_KEYS:
        if row.get(key) is not None:
            claims[key] += 1
            try:
                begin, finish = t.image.exact_fde(callee)
                size = finish - begin
            except (X.EvidenceError, TypeError):
                size = None
            if size != row[key]:
                fail('claims', '%s: %s %r, callee FDE size %r' % (text, key, row[key], size))
    if row.get('helper_offsets') is not None:
        claims['helper_offsets'] += 1
        ok = callee is not None and type(row.get('helper_size')) is int
        if ok:
            code = t.read(callee, row['helper_size'])
            where = {}
            for h in MD.disasm(code, callee):
                for k in range(h.size):
                    where[h.address - callee + k] = h
            for o in row['helper_offsets']:
                h = where.get(o)
                if h is None or where.get(o + 3) is not h or site(h, callee, o, code)[0] is None:
                    ok = False
        if not ok:
            fail('claims', '%s: helper_offsets are not rel32/disp32 fields of the callee' % text)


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
        if (width != 4 or kind not in KIND_NAMES or not span or offset < 0 or offset + 4 > len(body) or span & masks
                or (kind == 22) != (row.get('relaxation') == RELAXED) or ('relaxation' in row and kind != 22)):
            fail('fields', 'unsupported or overlapping field %r' % row)
            continue
        masks |= span
        fields.append((offset, kind, row))
    insns = list(MD.disasm(body, start))
    probe_list = list(MD.disasm(probe, start))
    probe_at = {i.address: i for i in probe_list}
    at = {}
    for insn in insns:
        for k in range(insn.size):
            at[insn.address - start + k] = insn
    # A relaxed field's instruction may differ in its bytes before the field
    # (prefix, opcode, ModRM); the relaxation check below decides whether it does so legally.
    relaxed = set()
    for offset, kind, row in fields:
        if kind == 22 and at.get(offset) is not None:
            relaxed |= set(range(at[offset].address - start, offset))
    differing = {i for i in range(len(body)) if body[i] != probe[i]}
    outside = sorted(differing - masks - relaxed)
    if outside:
        fail('mask', '%d differing bytes outside fields, first +%#x' % (len(outside), outside[0]))
    if sum(i.size for i in insns) != len(body):
        fail('decode', 'target decode stops at +%#x' % sum(i.size for i in insns))
    probe_insns = [(i.address, i.size) for i in probe_list]
    if probe_insns != [(i.address, i.size) for i in insns]:
        fail('decode', 'probe instruction boundaries differ')
    kinds, roles, classes, claims, callees = Counter(), Counter(), Counter(), Counter(), set()
    symbols, unknown, imports, private = {}, set(), Counter(), {}
    disclosed, tls = Counter(), {}
    for offset, kind, row in fields:
        for key in row:
            if key not in NAME_KEYS + DEST_KEYS + SLOT_KEYS + DATA_KEYS + PROBE_KEYS + CALLEE_KEYS + EXTRA_KEYS + DISCLOSED_KEYS:
                unknown.add(key)
        if row.get('filled_in_source'):
            disclosed['filled_in_source'] += 1
        if row.get('local_size') is not None and row.get('linked_size') is not None and row['local_size'] != row['linked_size']:
            disclosed['probe callee size differs'] += 1
        insn = at.get(offset)
        if insn is None or at.get(offset + 3) is not insn:
            fail('position', '+%#x crosses an instruction' % offset)
            continue
        text = '+%#x %s %s' % (offset, insn.mnemonic, insn.op_str)
        if kind == 22:
            tpoff = relaxed_site(insn, probe_at.get(insn.address), start, offset)
            if tpoff is None or tpoff != struct.unpack_from('<i', body, offset)[0]:
                fail('relax', '%s: not a relaxed mov r64, imm32 over a probe mov r64, [rip + disp32]' % text)
                continue
            if t.tls_size is None or not -t.tls_size <= tpoff < 0:
                fail('relax', '%s: TP offset %d outside PT_TLS' % (text, tpoff))
                continue
            kinds[KIND_NAMES[kind]] += 1
            roles['relaxed'] += 1
            classes['tls-le'] += 1
            claims['relaxation'] += 1
            if row.get('symbol'):
                symbols.setdefault(row['symbol'], set()).add(('tpoff', tpoff))
                private[offset] = ('tls-le', ('tpoff', tpoff))
                tls.setdefault(row['symbol'], set()).add(tpoff)
            continue
        role, dest = site(insn, start, offset, body)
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
        if row.get('target_callee') is not None and any(row.get(k) is not None for k in CALLEE_KEYS):
            claims['callee extent'] += 1
            try:
                begin, finish = t.image.exact_fde(row['target_callee'])
                extent = finish - begin, sha(t.read(begin, finish - begin))
            except X.EvidenceError:
                extent = None
            if extent is None or (row.get('target_size', extent[0]), row.get('target_sha256', extent[1])) != extent:
                fail('claims', '%s: callee extent or digest differs' % text)
        tail = insn.size - (offset - (insn.address - start)) - 4
        # S of S + A - P: the symbol (or GOT slot) the field names.
        symbol_va = (dest - row['addend'] - 4 - tail
                     if role != 'fs' and type(row.get('addend')) is int else None)
        extra_claims(t, row, text, cls, dest, value, callee, symbol_va, claims, fail)
        if row.get('symbol') and role != 'fs':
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
    return {
        'failures': failures,
        'bytes': len(body),
        'fields': len(fields),
        'kinds': dict(sorted(kinds.items())),
        'roles': dict(sorted(roles.items())),
        'destinations': dict(sorted(classes.items())),
        'differing_bytes': len(differing),
        # Opcode bytes a legal IE->LE relaxation changed: allowed, but not equal.
        'relaxed_differing_bytes': len((differing - masks) & relaxed),
        'equal_outside_fields': len(body) - len(masks) - len(differing - masks),
        'claims': dict(sorted(claims.items())),
        'symbols': len(symbols),
        'imports': dict(sorted(imports.items())),
        'callees': {'total': len(callees), 'registered': len(callees & registered),
                    'unregistered': ['%#x' % c for c in sorted(callees - registered)]},
        'disclosed': dict(sorted(disclosed.items())),
        'tls': {name: sorted(offsets) for name, offsets in sorted(tls.items())},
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
    relaxed = next((i for i, r in enumerate(rows) if r.get('relaxation') == RELAXED and r['offset'] in fields), None)
    if relaxed is not None:
        flipped = bytearray(probe)
        flipped[rows[relaxed]['offset'] - 2] ^= 1  # the probe's mov opcode: 8b -> 8a (byte load)
        shadow = dict(item, source=dict(item['source'], body_sha256=sha(bytes(flipped))))
        out['relaxed site probe opcode changed'] = derive(t, shadow, rows, bytes(flipped), registered)
        dropped = [dict(r) for r in rows]
        del dropped[relaxed]['relaxation']
        out['relaxation flag dropped'] = derive(t, item, dropped, probe, registered)
    for label, keys, change in (('recorded GOT value moved', SLOT_KEYS, lambda v: as_int(v) + 0x10),
                                ('recorded data changed', DATA_KEYS, lambda v: '%x' % (int(v[0], 16) ^ 1) + v[1:]),
                                ('recorded base moved', ('base',), lambda v: as_int(v) + 0x10),
                                ('recorded literal changed', ('literal',), lambda v: chr(ord(v[0]) ^ 1) + v[1:]),
                                ('recorded callee size changed', SIZE_KEYS, lambda v: v + 1),
                                ('recorded Location line changed', ('line',), lambda v: v + 1),
                                ('recorded pointee moved', ('pointee',), lambda v: as_int(v) + 0x10)):
        changed = [dict(r) for r in rows]
        row = next((r for r in changed if any(r.get(k) is not None for k in keys)), None)
        if row is not None:
            key = next(k for k in keys if row.get(k) is not None)
            row[key] = change(row[key])
            out[label] = derive(t, item, changed, probe, registered)
    spans = set()
    for row in rows:
        spans |= set(range(row['offset'], row['offset'] + 4))
    free = next(i for i in range(len(probe)) if i not in spans)
    flipped = bytearray(probe)
    flipped[free] ^= 1
    shadow = dict(item, source=dict(item['source'], body_sha256=sha(bytes(flipped))))
    out['probe byte outside fields'] = derive(t, shadow, rows, bytes(flipped), registered)
    if rows:  # a window without relocation fields has no field to move or retype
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
    for key in ('bytes', 'fields', 'differing_bytes', 'relaxed_differing_bytes', 'equal_outside_fields', 'symbols'):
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
    disclosed = Counter()
    for r in rows:
        disclosed.update(r.get('disclosed', {}))
    tls = tls_offsets(doc)
    lines = ['target %s base %s component %s' % (doc['target'], doc['base'][:10], doc['component']),
             'windows %d confirmed %d bytes %d fields %d' % (len(rows), len(good), total['bytes'], total['fields']),
             'fields by kind ' + ' '.join('%s %d' % kv for kv in sorted(kinds.items())),
             'destinations ' + ' '.join('%s %d' % kv for kv in sorted(dests.items())),
             'differing bytes %d, all inside fields or relaxed TLS instructions: %s; %d in relaxed TLS '
             'instructions; equal bytes outside fields %d of %d' % (
                 total['differing_bytes'], all('mask' not in ' '.join(r['failures']) for r in rows),
                 total['relaxed_differing_bytes'], total['equal_outside_fields'],
                 total['bytes'] - 4 * total['fields']),
             'recorded claims checked ' + ' '.join('%s %d' % kv for kv in sorted(claims.items())),
             'named symbols %d' % total['symbols'],
             'GOT and PLT imports ' + ' '.join('%s %d' % kv for kv in sorted(imports.items())),
             'callees registered %d of %d (distinct unregistered %d)' % (
                 sum(r.get('callees', {}).get('registered', 0) for r in rows),
                 sum(r.get('callees', {}).get('total', 0) for r in rows), len(callees)),
             'disclosed, not checked ' + (' '.join('%s %d' % kv for kv in sorted(disclosed.items())) or 'none')]
    for name, (offsets, windows) in sorted(tls.items()):
        lines.append('TLS %s: TP offset %s in %d windows%s' % (
            name[-60:], ' '.join('%d' % o for o in sorted(offsets)), len(windows),
            '' if len(offsets) == 1 else ' INCONSISTENT'))
    for (name, check), n in sorted(ctl.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
        lines.append('control %-32s %3d rejected by %s' % (name, n, check) if check
                     else 'control %-32s %3d ACCEPTED' % (name, n))
    for r in rows:
        lines.append('%-52s %9s %5s %3s %4s %s' % (r['id'], r.get('start', '-'), r.get('bytes', '-'),
                                                 r.get('fields', '-'), r.get('differing_bytes', '-'),
                                                 '; '.join(r['failures']) or 'confirmed'))
    return lines


def tls_offsets(doc):
    """TLS symbol -> (TP offsets, windows) over all windows: one symbol, one offset."""
    found = {}
    for r in doc['windows']:
        for name, offsets in r.get('tls', {}).items():
            entry = found.setdefault(name, (set(), set()))
            entry[0].update(offsets)
            entry[1].add(r['id'])
    return found


def strip(doc):
    return {**doc, 'windows': [{k: v for k, v in r.items() if k != 'callees'} for r in doc['windows']]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.write:
        doc = build()
        RECORDS.write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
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
    split = [name for name, (offsets, _) in tls_offsets(doc).items() if len(offsets) != 1]
    return 1 if bad or accepted or split else 0


if __name__ == '__main__':
    sys.exit(main())
