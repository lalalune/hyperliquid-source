#!/usr/bin/env python3
"""Re-derive RE-007-node115-margin-table-snapshot-load from the pinned #115 ELF.

Static decoding plus emulation of target bytes in tools/x86_115.py; the
target is never executed as a process.

  python3 verify.py           # check records.json, the Rust vector block and controls
  python3 verify.py --write   # regenerate records.json
"""
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(HERE))
import elf_index  # noqa: E402
import emulate  # noqa: E402
import fde_extents  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032
RUST_TEST = ROOT / 'src/clearinghouse/tests/margin_table_snapshot.rs'
RUST_MODULE = ROOT / 'src/clearinghouse/src/margin_table_snapshot.rs'

CONVERT, CONVERT_SLOT = 0x3896d80, 0x64e4ce8
VALIDATOR, VALIDATOR_SLOT = 0x469be20, 0x64e6b18
# FDE starts of the ten value readers that use slot 0x64e4ce8.
READERS = [0x1dbbaf0, 0x1de1620, 0x274f2a0, 0x2796500, 0x37426b0, 0x38b6670,
           0x3f4a540, 0x3f78ce0, 0x4d72020, 0x596f890]
REGISTRATION_FDES = [0x28cd7a0, 0x2c47660, 0x38b4700, 0x538cd30, 0x5397b50,
                     0x55aca20, 0x55b2720]
CONVERT_BODIES = [CONVERT, 0x3db1790, 0x37c0740, 0x3cc5bd0, 0x3d9a120]
BUILDERS = [0x2da0cd0, 0x3cb6450, 0x4dbb260]
ID_MAP_READERS = [0x2796500, 0x27969d0, 0x27ce080, 0x2805c20, 0x2816410,
                  0x37426b0, 0x375da20, 0x3778e00, 0x377d350, 0x3798d90,
                  0x596f890, 0x59afdd0, 0x59b7a30]
TABLE_EXPECTING = [0x5cade7, 0x5d4463, 0x7956b3, 0x7c3fbc, 0x910a10]
TABLE_EXPECTING_TEXT = b'struct MarginTableSerde with 3 elements'
RESOLVE, SEARCH = emulate.RESOLVE, emulate.SEARCH
SEED, SEED_SLOT, SEED_CALLER = 0x3c41b70, 0x64e9658, 0x447edf0
BUILDER_CMPS = [('0x2da0cf3', 'cmp r12, 2'), ('0x2da0d13', 'cmp rax, 2'),
                ('0x2da0d1b', 'cmp edx, dword ptr [rcx + 0x48]'),
                ('0x2da0d63', 'cmp r12, 0x40'), ('0x2da0e06', 'cmp r12, 0x15')]

# (claim, va, expected Capstone text). Branch and call targets are absolute.
ANCHORS = [
    ('C1', 0x3896d97, 'mov r15, qword ptr [rsi + 0x30]'),
    ('C1', 0x3896dfb, 'call 0x3db1790'),
    ('C1', 0x3896e0a, 'call 0x3cc5bd0'),
    ('C1', 0x3896e13, 'mov qword ptr [r14 + 0x10], rax'),
    ('C1', 0x3896e1c, 'movups xmmword ptr [r14], xmm0'),
    ('C1', 0x3896e2a, 'movups xmmword ptr [r14 + 0x18], xmm0'),
    ('C1', 0x3896e2f, 'movups xmmword ptr [r14 + 0x28], xmm1'),
    ('C1', 0x3896e34, 'mov qword ptr [r14 + 0x38], r15'),
    ('C2', 0x3db18c1, 'call 0x37c0740'),
    ('C2', 0x37c07e0, 'mov r15, qword ptr [r15]'),
    ('C2', 0x37c07e3, 'mov r12d, 1'),
    ('C2', 0x37c07e9, 'mov r13, qword ptr [rcx]'),
    ('C2', 0x37c07ec, 'mov rbp, qword ptr [rcx + 8]'),
    ('C2', 0x37c07f0, 'movzx r8d, byte ptr [rcx + 0x10]'),
    ('C2', 0x37c07f5, 'mov qword ptr [rsi - 0x20], r13'),
    ('C2', 0x37c07f9, 'mov qword ptr [rsi - 0x18], r12'),
    ('C2', 0x37c07fd, 'mov qword ptr [rsi - 0x10], r15'),
    ('C2', 0x37c0801, 'mov qword ptr [rsi - 8], rbp'),
    ('C2', 0x37c0805, 'mov byte ptr [rsi], r8b'),
    ('C2', 0x37c0872, 'xor r12d, r12d'),
    ('C3', 0x3cc5bf1, 'cmp rsi, 2'),
    ('C3', 0x3cc5bfe, 'call 0x3d9a120'),
    ('C3', 0x3cc5c0e, 'cmp rdx, 0x40'),
    ('C3', 0x3cc5c12, 'jbe 0x3cc5c4d'),
    ('C3', 0x3cc5c39, 'call 0x387b360'),
    ('C3', 0x3cc5c6c, 'call 0x4565590'),
    ('C3', 0x3cc5c8c, 'cmp rsi, 0x15'),
    ('C3', 0x3cc5c9f, 'call 0x4370370'),
    ('C3', 0x3d9a144, 'cmp r9, qword ptr [rdx - 0x70]'),
    ('C3', 0x3d9a148, 'je 0x3d9a15f'),
    ('C3', 0x3d9a16f, 'movups xmmword ptr [rdx - 0x40], xmm0'),
    ('C3', 0x3d9a173, 'movups xmmword ptr [rdx - 0x68], xmm2'),
    ('C3', 0x3d9a1c6, 'cmp r10, qword ptr [rcx + r9*8 - 0x28]'),
    ('C3', 0x3d9a1d5, 'mov qword ptr [rdx - 0x18], r10'),
    ('C3', 0x3d9a214, 'mov qword ptr [rdi + 0x10], rsi'),
    ('B1', 0x2da0d19, 'mov edx, dword ptr [rcx]'),
    ('B1', 0x2da0d24, 'movabs rax, 0x8000000000000000'),
    ('B1', 0x2da0d2e, 'inc rax'),
    ('B1', 0x2da0d31, 'mov qword ptr [rbx], rax'),
    ('B1', 0x2da0d8f, 'call 0x23aa350'),
    ('B1', 0x2da0dc4, 'call 0x24d49f0'),
    ('B1', 0x2da0e1c, 'call 0x26c7270'),
    ('B2', 0x2796950, 'mov edx, 0xd'),
    ('B2', 0x3742ab6, 'mov edx, 0xd'),
    ('P1', 0x1803b1a, 'cmp eax, 1'),
    ('P1', 0x1803c04, 'mov qword ptr [rsp + 0x48], rcx'),
    ('P1', 0x1803c0e, 'movups xmmword ptr [rsp + 0x38], xmm0'),
    ('P1', 0x1803c13, 'mov qword ptr [rsp + 0x30], r15'),
    ('P1', 0x1803cb7, 'movups xmm0, xmmword ptr [rsp + 0x30]'),
    ('P1', 0x1803cbc, 'movups xmm1, xmmword ptr [rsp + 0x40]'),
    ('P1', 0x1803cc1, 'movups xmmword ptr [r14 + 0x40], xmm1'),
    ('P1', 0x1803cc6, 'movups xmmword ptr [r14 + 0x30], xmm0'),
    ('P1', 0x1803caa, 'movups xmmword ptr [r14], xmm0'),
    ('P1', 0x1803ccb, 'mov qword ptr [r14 + 0x18], rax'),
    ('P1', 0x1803cd7, 'mov qword ptr [r14 + 0x50], rax'),
    ('P1', 0x1803cdb, 'mov qword ptr [r14 + 0x58], r12'),
    ('P2', 0x1c3ac5a, 'call 0x1923c70'),
    ('P2', 0x1c3ac9b, 'cmp eax, 1'),
    ('P2', 0x1923da5, 'call 0x2796500'),
    ('P2', 0x2796805, 'call 0x2da0cd0'),
    ('P2', 0x1f00254, 'call 0x2d69620'),
    ('P2', 0x2d69855, 'call 0x27969d0'),
    ('N1', 0x1ecd9c3, 'call 0x1e23ec0'),
    ('N1', 0x1ecda99, 'call 0x1e23ec0'),
    ('N1', 0x40e3b70, 'call 0x3fbc390'),
    ('N1', 0x40e3c40, 'call 0x3fbc390'),
    # R1 (review correction): the resolver's custom arm starts at ID 50.
    ('R1', 0x3c4315d, 'cmp edx, 0x32'),
    ('R1', 0x3c43160, 'jae 0x3c43191'),
    ('R1', 0x3c43162, 'mov rbx, qword ptr [rsi + 0x58]'),
    ('R1', 0x3c43177, 'shl r14, 5'),
    ('R1', 0x3c43185, 'mov edx, 1'),
    ('R1', 0x3c43217, 'lea rax, [rsi + 0x30]'),
    ('R1', 0x3c4322c, 'call 0x4556c50'),
    ('R1', 0x3c43265, 'add rax, 8'),
    ('R1', 0x3c43272, 'lea rcx, [rax + 0x18]'),
    ('R1', 0x3c43276, 'mov rbx, qword ptr [rax + 0x38]'),
    # S1: the seed stores its table under key 50.
    ('S1', 0x3c41bea, 'mov ecx, 0x32'),
    ('S1', 0x3c41d08, 'mov qword ptr [rsp + 0xd0], 0x32'),
]
# RIP-relative operands: (claim, instruction va, resolved address, note)
RIP = [
    ('C1', 0x3896e51, 0x64df4a0, 'tier Vec freed through the free slot'),
    ('C3', 0x3cc5cb1, 0x64e9120, 'sort for 21 or more rows'),
    ('B2', 0x2796949, 0x5f7454, '"duplicate key"'),
    ('B2', 0x3742aaf, 0x79dce8, '"duplicate key"'),
    ('P1', 0x18039e9, 0x641d0a0, 'expecting "struct PerpMeta with 5 elements"'),
    ('R1', 0x3c43169, emulate.BUILTIN_ONCE, 'built-in LazyLock state dword'),
    ('R1', 0x3c4317b, emulate.BUILTIN_BASE, 'built-in rows, 32 bytes each'),
    ('R1', 0x3c432ee, emulate.UNWRAP_FAILED_SLOT, 'missing custom ID: unwrap failure'),
]
STRINGS = [(0x5f7454, b'duplicate key'), (0x79dce8, b'duplicate key'),
           (0x5c8e30, b'struct PerpMeta with 5 elements'),
           (0x5c8df4, b'marginTableIdToMarginTable')]


class Image:
    def __init__(self, data):
        self.data = data
        self.secs = elf_index.sections(data)
        t = next(s for s in self.secs if s['name'] == '.text')
        self.base, self.tb = t['address'], data[t['offset']:t['offset'] + t['size']]
        _, ordered, _ = fde_extents.fde_extents(data)
        self.starts = [f['start'] for f in ordered]
        self.ends = {f['start']: f['end'] for f in ordered}
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        rela = next(s for s in self.secs if s['name'] == '.rela.dyn')
        raw = np.frombuffer(data, dtype='<u8', count=rela['size'] // 8,
                            offset=rela['offset']).reshape(-1, 3)
        rel = raw[(raw[:, 1] & 0xffffffff) == 8]
        self.rel_off, self.rel_add = rel[:, 0].astype(np.int64), rel[:, 2].astype(np.int64)
        self._dst, self._cache, self.unconfirmed = None, {}, {}

    def section(self, va):
        return next(s for s in self.secs if s['address'] and s['address'] <= va < s['address'] + s['size'])

    def read(self, va, n):
        s = self.section(va)
        return self.data[s['offset'] + va - s['address']:s['offset'] + va - s['address'] + n]

    def fde(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        if i >= 0 and va < self.ends[self.starts[i]]:
            return self.starts[i]
        return None

    def insns(self, start):
        if start not in self._cache:
            e = self.ends[start]
            self._cache[start] = list(self.md.disasm(self.tb[start - self.base:e - self.base], start))
        return self._cache[start]

    def insn_at(self, va):
        f = self.fde(va)
        return next((i for i in self.insns(f) if i.address == va), None) if f else None

    @staticmethod
    def rip_target(ins):
        m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', ins.op_str)
        if m:
            return ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
        return None

    def target(self, ins):
        t = self.rip_target(ins)
        if t is None and (ins.mnemonic in ('call', 'jmp') or ins.mnemonic.startswith('j')):
            try:
                t = int(ins.op_str, 16)
            except ValueError:
                t = None
        return t

    def refs(self, target):
        """rel32 references confirmed at an instruction boundary: (site, FDE start).

        Displacement bytes that match but lie inside an instruction with another
        target, or outside every FDE, are kept in self.unconfirmed[target].
        """
        if self._dst is None:
            n = len(self.tb)
            self._dst = []
            for a in range(4):
                cnt = (n - a) // 4
                arr = np.frombuffer(self.tb, dtype='<i4', count=cnt, offset=a).astype(np.int64)
                self._dst.append(arr + self.base + a + 4 * np.arange(cnt, dtype=np.int64) + 4)
        out, other = [], []
        for a, dst in enumerate(self._dst):
            for i in np.nonzero(dst == target)[0]:
                p = self.base + a + 4 * int(i)
                f = self.fde(p)
                if f is None:
                    other.append(hex(p))
                    continue
                for ins in self.insns(f):
                    if ins.address < p < ins.address + ins.size and self.target(ins) == target:
                        out.append((hex(ins.address), hex(f)))
                        break
                else:
                    other.append(hex(p))
        self.unconfirmed[hex(target)] = sorted(other)
        return sorted(set(out))

    def slots(self, target):
        return [hex(s) for s in sorted(self.rel_off[self.rel_add == target].tolist())]

    def calls(self, start):
        """Every call in one FDE: direct target or the RIP-relative slot it reads."""
        rows = []
        for ins in self.insns(start):
            if ins.mnemonic == 'call':
                rows.append(hex(self.target(ins)) if self.target(ins) is not None else ins.op_str)
            elif ins.mnemonic == 'jmp' and self.target(ins) is not None and \
                    not start <= self.target(ins) < self.ends[start]:
                rows.append('tail ' + hex(self.target(ins)))
        return sorted(set(rows))

    def normalized(self, start):
        return [(i.mnemonic, re.sub(r'0x[0-9a-f]{6,}', 'T', i.op_str)) for i in self.insns(start)]


def derive(data, run_emulation=True, patches=None):
    img = Image(data)
    rec = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': hashlib.sha256(data).hexdigest(),
                      'size': len(data)}}
    rec['fdes'] = {hex(f): hex(img.ends[f]) if f in img.ends else None
                   for f in sorted(set(CONVERT_BODIES + BUILDERS + READERS + ID_MAP_READERS
                                       + REGISTRATION_FDES + [VALIDATOR, 0x18039c0, 0x1c3a7f0,
                                                              RESOLVE, SEARCH, SEED, SEED_CALLER]))}
    anchors = []
    for claim, va, text in ANCHORS:
        ins = img.insn_at(va)
        anchors.append({'claim': claim, 'va': hex(va),
                        'asm': f'{ins.mnemonic} {ins.op_str}' if ins else None,
                        'hex': ins.bytes.hex() if ins else None, 'expected': text})
    for claim, va, dst, note in RIP:
        ins = img.insn_at(va)
        anchors.append({'claim': claim, 'va': hex(va), 'rip_target': hex(img.rip_target(ins)) if ins else None,
                        'hex': ins.bytes.hex() if ins else None, 'expected_target': hex(dst), 'note': note})
    rec['anchors'] = anchors
    rec['strings'] = [{'va': hex(va), 'text': img.read(va, len(t)).decode('latin1')} for va, t in STRINGS]
    c = {}
    c['convert_direct'] = img.refs(CONVERT)
    c['convert_slots'] = img.slots(CONVERT)
    c['convert_slot_users'] = img.refs(CONVERT_SLOT)
    c['validator_direct'] = img.refs(VALIDATOR)
    c['validator_slots'] = img.slots(VALIDATOR)
    c['validator_slot_users'] = img.refs(VALIDATOR_SLOT)
    c['seed_direct'] = img.refs(SEED)
    c['seed_slots'] = img.slots(SEED)
    c['seed_slot_users'] = img.refs(SEED_SLOT)
    c['resolver_calls'] = img.calls(RESOLVE)
    c['body_calls'] = {hex(f): img.calls(f) for f in CONVERT_BODIES + BUILDERS}
    c['body_callers'] = {hex(f): img.refs(f) for f in CONVERT_BODIES[1:] + BUILDERS}
    c['builder_cmps'] = [(hex(i.address), f'{i.mnemonic} {i.op_str}')
                         for i in img.insns(0x2da0cd0) if i.mnemonic == 'cmp']
    c['builder_tests'] = [(hex(i.address), f'{i.mnemonic} {i.op_str}')
                          for i in img.insns(0x2da0cd0) if i.mnemonic == 'test']
    c['fold_flag_setters'] = [(hex(i.address), f'{i.mnemonic} {i.op_str}')
                              for i in img.insns(0x37c0740) if i.mnemonic in ('cmp', 'test')]
    base = img.normalized(0x2da0cd0)
    c['builder_twins'] = {hex(f): {'size': img.ends[f] - f, 'differences': sum(
        a != b for a, b in zip(base, img.normalized(f))) + abs(len(base) - len(img.normalized(f)))}
        for f in BUILDERS[1:]}
    exp = []
    for va in TABLE_EXPECTING:
        slots = img.slots(va)
        users = [img.refs(int(s, 16)) for s in slots]
        visitors = sorted({f for u in users for _, f in u})
        exp.append({'string': hex(va), 'text': img.read(va, len(TABLE_EXPECTING_TEXT)).decode('latin1'),
                    'slots': slots, 'visitors': visitors,
                    'visitor_callers': {v: img.refs(int(v, 16)) for v in visitors}})
    c['table_expecting'] = exp
    c['unconfirmed_byte_matches'] = img.unconfirmed
    rec['census'] = c
    rec['constants'] = {'flat_max_tiers': img.insn_at(0x3cc5c0e).op_str.split(', ')[1],
                        'flat_max_ids': img.insn_at(0x2da0d63).op_str.split(', ')[1],
                        'duplicate_key_len': img.insn_at(0x2796950).op_str.split(', ')[1]}
    if run_emulation:
        rec['vectors'] = emulate.run(patches)
    return rec


def problems_in(rec):
    """Every claim the README makes, checked against one derived record."""
    p = []
    c = rec['census']
    if rec['target']['sha256'] != SHA256 or rec['target']['size'] != SIZE:
        p.append('target identity')
    if any(v is None for v in rec['fdes'].values()):
        p.append('a named function is not an FDE start')
    for a in rec['anchors']:
        if 'expected' in a and a['asm'] != a['expected']:
            p.append(f"anchor {a['va']}: {a['asm']!r} != {a['expected']!r}")
        if 'expected_target' in a and a['rip_target'] != a['expected_target']:
            p.append(f"rip anchor {a['va']}")
    for s, (va, text) in zip(rec['strings'], STRINGS):
        if s['text'].encode('latin1') != text:
            p.append(f'string {hex(va)}')
    if c['convert_direct'] or c['convert_slots'] != [hex(CONVERT_SLOT)]:
        p.append('conversion is reached other than through its one slot')
    if sorted({f for _, f in c['convert_slot_users']}) != sorted(hex(r) for r in READERS) \
            or len(c['convert_slot_users']) != 10:
        p.append('conversion slot users are not the ten readers')
    if c['validator_direct'] or c['validator_slots'] != [hex(VALIDATOR_SLOT)]:
        p.append('validator reached other than through its one slot')
    vfdes = sorted({f for _, f in c['validator_slot_users']})
    if vfdes != sorted(hex(f) for f in REGISTRATION_FDES) or len(c['validator_slot_users']) != 7:
        p.append('validator users changed')
    loader = {hex(f) for f in CONVERT_BODIES + BUILDERS + READERS + ID_MAP_READERS}
    if loader & set(vfdes):
        p.append('a loader FDE calls the validator')
    want_calls = {
        hex(CONVERT): ['0x3cc5bd0', '0x3db1790', '0x63f0a50', '0x64df4a0'],
        '0x3db1790': ['0x37c0740', '0x43bd910', '0x63f0a50', '0x64df480', '0x64df498', '0x64df4a0'],
        '0x37c0740': [],
        '0x3cc5bd0': ['0x387b360', '0x3d9a120', '0x4370370', '0x4565590', '0x63f0a50',
                      '0x64df4a0', '0x64e9120'],
        '0x3d9a120': [],
    }
    for f, want in want_calls.items():
        if c['body_calls'][f] != want:
            p.append(f'call set of {f}: {c["body_calls"][f]}')
    for f, callers in c['body_callers'].items():
        fs = {g for _, g in callers}
        if f == '0x3cc5bd0':
            ok = fs == {hex(CONVERT), '0x38dfb50'}
        elif f in ('0x3db1790',):
            ok = fs == {hex(CONVERT)}
        elif f in ('0x37c0740',):
            ok = fs == {'0x3db1790'}
        elif f == '0x3d9a120':
            ok = fs == {'0x3cc5bd0'}
        else:
            ok = fs <= {hex(r) for r in ID_MAP_READERS}
        if not ok:
            p.append(f'callers of {f}: {sorted(fs)}')
    if sorted({g for f in BUILDERS for _, g in c['body_callers'][hex(f)]}) != sorted(hex(r) for r in ID_MAP_READERS):
        p.append('builder callers are not the thirteen ID-map readers')
    if c['builder_cmps'] != [list(x) for x in BUILDER_CMPS] and c['builder_cmps'] != BUILDER_CMPS:
        p.append(f'builder compare set: {c["builder_cmps"]}')
    if [tuple(x) for x in c['builder_tests']] != [('0x2da0d3f', 'test rax, rax'), ('0x2da0e6a', 'test rax, rax')]:
        p.append(f'builder test set: {c["builder_tests"]}')
    # The fold's flag setters touch iterator registers only; the tier values
    # live in r13 (bound), rbp (deduction) and r8 (leverage).
    for _, asm in c['fold_flag_setters']:
        regs = set(re.findall(r'\b(r\w+)\b', asm.split(' ', 1)[1]))
        if not regs <= {'r9', 'r10', 'r14', 'rdx', 'rax', 'r15'}:
            p.append(f'fold compares a value register: {asm}')
    for f, t in c['builder_twins'].items():
        if t != {'size': 442, 'differences': 0}:
            p.append(f'builder twin {f}: {t}')
    reader_set = {hex(r) for r in READERS}
    for e in c['table_expecting']:
        if e['text'].encode('latin1') != TABLE_EXPECTING_TEXT or len(e['slots']) != 1:
            p.append(f"expecting string {e['string']}")
        callers = {g for v in e['visitors'] for _, g in e['visitor_callers'][v]}
        # Each visitor is called by a reader, or by the other visitor of its family.
        if not callers <= reader_set | set(e['visitors']):
            p.append(f"visitor callers of {e['string']}: {sorted(callers - reader_set)}")
    if rec['constants'] != {'flat_max_tiers': '0x40', 'flat_max_ids': '0x40', 'duplicate_key_len': '0xd'}:
        p.append(f"constants {rec['constants']}")
    # S1: the seed is reached only through its slot, from one non-loader FDE.
    seed_fdes = sorted({f for _, f in c['seed_slot_users']})
    if c['seed_direct'] or c['seed_slots'] != [hex(SEED_SLOT)] or seed_fdes != [hex(SEED_CALLER)]:
        p.append(f'seed reached otherwise: {c["seed_direct"]} {c["seed_slots"]} {seed_fdes}')
    if loader & set(seed_fdes):
        p.append('a loader FDE calls the seed')
    # R1: search, LazyLock init call and unwrap failure only.
    if c['resolver_calls'] != ['0x4556c50', hex(emulate.UNWRAP_FAILED_SLOT), '0x64df9f0']:
        p.append(f'resolver call set: {c["resolver_calls"]}')
    return p


def rust_problems(rec):
    p = []
    text = RUST_TEST.read_text()
    i = text.find(emulate.BEGIN)
    j = text.find(emulate.END)
    if i < 0 or j < 0 or text[i:j + len(emulate.END) + 1] != emulate.rust_block(rec['vectors']):
        p.append('Rust vector block differs from the emulated vectors')
    mod = RUST_MODULE.read_text()
    if f"pub const SNAPSHOT_FLAT_MAX: usize = {int(rec['constants']['flat_max_tiers'], 16)};" not in mod:
        p.append('SNAPSHOT_FLAT_MAX not bound to the target threshold')
    if 'pub const DUPLICATE_KEY: &str = "duplicate key";' not in mod:
        p.append('DUPLICATE_KEY not bound to the target string')
    return p


def vector_problems(rec):
    p = []
    for v in rec['vectors']['convert']:
        if v['tiers_out']['kind'] != 'flat':
            p.append(f"{v['name']}: not flat")
    names = {v['name']: v for v in rec['vectors']['convert']}
    # Registration would reject each of these; the conversion keeps them.
    keep = {'empty_tiers': 0, 'first_bound_nonzero': 1, 'leverage_above_50': 1, 'leverage_increasing': 2,
            'five_tiers': 5, 'description_300': 1}
    for n, rows in keep.items():
        if names[n]['tiers_out']['len'] != rows:
            p.append(f'{n}: row count')
    dup = [r for r in rec['vectors']['id_map'] if r['result'] == 'duplicate']
    if [r['ids_in'] for r in dup] != [[51, 51], [60, 52, 60]]:
        p.append('duplicate-ID results changed')
    # R1: below 50 the built-in row wins even for a loaded ID; a loaded ID 50 is
    # returned as stored (first bound 7, leverage 200); a missing ID >= 50 panics.
    res = {r['name']: {q['id']: q for q in r['queries']} for r in rec['vectors']['resolve']}
    kinds = {n: {i: q['result'] for i, q in qs.items()} for n, qs in res.items()}
    want = {'id_50_loaded': {0: 'builtin', 7: 'builtin', 49: 'builtin', 50: 'loaded',
                             51: 'panic', 0xffffffff: 'panic'},
            'id_50_absent': {0: 'builtin', 7: 'builtin', 49: 'builtin', 50: 'panic',
                             51: 'panic', 0xffffffff: 'panic'}}
    if kinds != want:
        p.append(f'resolver arms changed: {kinds}')
    else:
        q = res['id_50_loaded'][50]
        if (q['borrows_map_entry'], q['name_len'], q['metadata'], q['rows']) != (True, 5, 3, [[7, 0, 0, 0, 200]]):
            p.append(f'loaded ID 50 result: {q}')
        for qs in res.values():
            for i in (0, 7, 49):
                if qs[i]['name_and_metadata'] != [1, 0, emulate.DEFAULT_METADATA]:
                    p.append(f'built-in arm for {i}: {qs[i]}')
    return p


PINNED = {'path': 'artifacts/node/115/hl-node', 'sha256': SHA256, 'size': SIZE}


def claim_problems(image):
    """problems_in() on a corrupted image with the target identity pinned, so
    only a claim check can reject it (review finding 3 on 2502d0975)."""
    r = json.loads(json.dumps(derive(image, False), sort_keys=True))
    r['target'] = dict(PINNED)
    return problems_in(r)


def controls(data, rec):
    """In-memory corruptions that must be rejected, each by the problem it targets."""
    results = []

    def expect(name, probs, *needles):
        results.append((name, all(any(n in q for q in probs) for n in needles)))

    s = next(s for s in elf_index.sections(data) if s['name'] == '.text')

    def patched(at, raw):
        bad = bytearray(data)
        o = s['offset'] + at - s['address']
        bad[o:o + len(raw)] = raw
        return bytes(bad)

    # 1. One flipped byte per anchor claim group: the anchor at that VA must fail.
    seen = set()
    for a in rec['anchors']:
        if a['claim'] in seen:
            continue
        seen.add(a['claim'])
        va = int(a['va'], 16)
        bad = bytearray(data)
        bad[s['offset'] + va - s['address']] ^= 0x01
        expect(f"flip {a['va']} ({a['claim']})", claim_problems(bytes(bad)), f"anchor {a['va']}:")
    # 2. A direct call to the validator planted in the conversion body.
    at = 0x3896e57
    expect('planted validator call in 0x3896d80',
           claim_problems(patched(at, b'\xe8' + struct.pack('<i', VALIDATOR - (at + 5)))),
           'validator reached other than through its one slot')
    # 3. A validator-slot call planted in the ID-map builder.
    at = 0x2da0dfa
    expect('planted validator-slot call in 0x2da0cd0',
           claim_problems(patched(at, b'\xff\x15' + struct.pack('<i', VALIDATOR_SLOT - (at + 6)))),
           'a loader FDE calls the validator')
    # 4-6. Emulation of one part each, compared with that part of the record:
    # the dedup branch (je -> jne at 0x3d9a148) in the conversion, the
    # duplicate-ID branch (jne -> je at 0x2da0d22) in the ID-map builder, and
    # the resolver bound moved from 50 to 51 (cmp edx, 0x33 at 0x3c4315d). A
    # halt does not count: the part's own results must differ.
    for name, part, patch in (('dedup branch inverted', 'convert', {0x3d9a148: 0x75}),
                              ('duplicate-ID branch inverted', 'id_map', {0x2da0d22: 0x74}),
                              ('resolver bound moved to 51', 'resolve', {0x3c4315f: 0x33})):
        try:
            got = json.loads(json.dumps(emulate.run(patch, (part,)), sort_keys=True))[part]
        except (emulate.x.Halt, emulate.x.Panicked) as exc:
            got = None
            results.append((name, False))
            print(f'control {name}: halted: {exc}', file=sys.stderr)
            continue
        results.append((name, len(got) == len(rec['vectors'][part]) and got != rec['vectors'][part]))
    # 7. A changed vector row, a changed threshold and a changed loaded ID 50 row.
    alt = json.loads(json.dumps(rec, sort_keys=True))
    alt['vectors']['convert'][1]['tiers_out']['rows'][0][4] = 51
    expect('vector row changed', rust_problems(alt), 'Rust vector block differs')
    alt = json.loads(json.dumps(rec, sort_keys=True))
    alt['constants']['flat_max_tiers'] = '0x41'
    expect('threshold changed', rust_problems(alt) + problems_in(alt),
           'SNAPSHOT_FLAT_MAX not bound', 'constants ')
    alt = json.loads(json.dumps(rec, sort_keys=True))
    alt['vectors']['resolve'][0]['queries'][3]['rows'][0][4] = 50
    expect('loaded ID 50 row changed', rust_problems(alt) + vector_problems(alt),
           'Rust vector block differs', 'loaded ID 50 result')
    return results


def main():
    data = TARGET.read_bytes()
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit('target identity mismatch')
    rec = derive(data)
    rec = json.loads(json.dumps(rec, sort_keys=True))
    path = HERE / 'records.json'
    if sys.argv[1:] == ['--write']:
        path.write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
    stored = json.loads(path.read_text())
    probs = problems_in(rec) + rust_problems(rec) + vector_problems(rec)
    if stored != rec:
        probs.append('records.json differs from the re-derived record')
    ctl = controls(data, rec)
    rejected = sum(ok for _, ok in ctl)
    for name, ok in ctl:
        if not ok:
            probs.append(f'control not rejected: {name}')
    print(json.dumps({'problems': probs, 'anchors': len(rec['anchors']),
                      'vectors': [len(rec['vectors']['convert']), len(rec['vectors']['id_map']),
                                  len(rec['vectors']['resolve'])],
                      'controls_rejected': f'{rejected}/{len(ctl)}'}, indent=1, sort_keys=True))
    sys.exit(1 if probs else 0)


if __name__ == '__main__':
    main()
