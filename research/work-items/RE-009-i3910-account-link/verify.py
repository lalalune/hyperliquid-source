"""Predict the three dependency placements from Rust output and disjoint ELF evidence."""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import cache
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs

from extract import PROBES, check, encoded, one, sha, word

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path('tools').resolve()))
from elf_index import unwind_index

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOTS = {'body': 0x3262b90, 'pin': 0x3d5e960, 'contract': 0x3046600}
EDGES = {
    'body': [(0x3d48330, 0x3d4837b)],
    'pin': [(0x38c2a40, 0x38c2bfd), (0x3d48700, 0x3d4876c),
            (0x3d48830, 0x3d4889c), (0x3d48970, 0x3d489e0)],
    'contract': [(0x3916520, 0x39167e3)],
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
STRUCT, FIELD, U64 = 'struct DbAccountInfo', 'field identifier', 'u64'
LEA = re.compile(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]')


def decode(raw, address=0):
    ins = list(MD.disasm(raw, address))
    check(sum(x.size for x in ins) == len(raw), ('partial decode', address))
    return ins


def relocate(raw, base, fields, mapping):
    buf = bytearray(raw)
    for pos, _, add, name in fields:
        struct.pack_into('<i', buf, pos, mapping[name] + add - (base + pos))
    return bytes(buf)


def destinations(raw, address, refs):
    return {p: address + p + word(raw, p) - add for p, _, add, _ in refs}


def intervals(raw, fields):
    at = 0
    for k in sorted(fields):
        check(at <= k <= len(raw)-4 and raw[k:k+4] == bytes(4), ('unplaced field', k))
        yield at, k, raw[at:k]
        at = k+4
    yield at, len(raw), raw[at:]


class Blind:
    """Erase every root and its FDE before exposing sections to address selection."""

    def __init__(self, buf, objects, fill):
        secs, rows = unwind_index(buf)
        self.base = {}
        self.data = {}
        for s in secs:
            if s['name'] in ('.text', '.rodata', '.data.rel.ro', '.eh_frame', '.gcc_except_table',
                             '.got', '.plt', '.dynstr', '.dynsym', '.rela.plt', '.rela.dyn'):
                self.base[s['name']] = s['address']
                self.data[s['name']] = buf[s['offset']:s['offset']+s['size']]
        ptr = {r['start']: r['fde'] for r in rows if r['section'] == '.text'}
        self.fde = {}
        self.by_size = defaultdict(list)
        self.frame_ptr = {a: ptr[a] for a in ROOTS.values()}
        self.holes = []
        for section in ('.text', '.eh_frame'):
            part = bytearray(self.data[section])
            for k, a in ROOTS.items():
                n = PROBES[k][1]
                if section == '.text':
                    self.holes.append((a, a+n))
                else:
                    a, n = ptr[a], len(bytes.fromhex(objects[k]['fde']))
                i = a-self.base[section]
                part[i:i+n] = bytes([fill])*n
            self.data[section] = bytes(part)
        eh = self.data['.eh_frame']
        for a, f in ptr.items():
            if a in self.frame_ptr:
                continue
            at = f-self.base['.eh_frame']
            n = word(eh, at+12)
            if at < 0 or n <= 0 or f+8+word(eh, at+8) != a:
                continue
            if any(a < hi and lo < a+n for lo, hi in self.holes):
                continue
            self.fde[a] = n
            self.by_size[n].append(a)
        self.starts = sorted(self.fde)
        self.rel = {}
        self.imports = {}
        strings, syms = self.data['.dynstr'], self.data['.dynsym']
        for sn in ('.rela.dyn', '.rela.plt'):
            for p, info, add in struct.iter_unpack('<QQq', self.data[sn]):
                kind = info & 0xffffffff
                if kind == 8:
                    self.rel[p] = add
                if kind in (6, 7):
                    off = word(syms, (info >> 32)*24)
                    name = strings[off:strings.index(0, off)].decode()
                    if (kind == 7 and name == '_Unwind_Resume' or
                            kind == 6 and name in ('memcpy', 'strlen', 'free')):
                        check(name not in self.imports, 'named dynamic relocation')
                        self.imports[name] = p
        b, plt = self.base['.plt'], self.data['.plt']
        self.stub = one((b+i for i in range(0, len(plt), 16) if plt[i:i+2] == b'\xff\x25'
                         and b+i+6+word(plt, i+2) == self.imports['_Unwind_Resume']), 'PLT')
        self.got = {a: v for a, v in self.rel.items() if self.inside('.got', a)}

    def inside(self, sec, addr, n=1):
        lo = self.base[sec]
        return lo <= addr <= lo + len(self.data[sec]) - n

    def read(self, sec, addr, n):
        check(self.inside(sec, addr, n), ('address', sec, addr, n))
        i = addr-self.base[sec]
        return self.data[sec][i:i+n]

    def code(self, a):
        return self.read('.text', a, self.fde[a])

    def positions(self, sec, raw):
        data, base = self.data[sec], self.base[sec]
        pos = data.find(raw)
        while pos >= 0:
            yield base+pos
            pos = data.find(raw, pos+1)

    def hits(self, raw, fields):
        ranges = sorted(intervals(raw, fields), key=lambda item: -len(item[2]))
        return [a for a in self.by_size[len(raw)] if all(self.read('.text', a+i, j-i) == v
                                                       for i, j, v in ranges)]

    def templates(self, child):
        return self.hits(bytes.fromhex(child['raw']), [r[0] for r in child['refs']])

    @cache
    def slot(self, dest):
        return one((p for p, v in self.got.items() if v == dest), ('GOT', dest))

    def references(self, a, child):
        return destinations(self.code(a), a, child['refs'])

    def transfer(self, caller, pc):
        call = one((i for i in decode(self.code(caller), caller) if i.address == pc), 'call start')
        check(call.size == 5 and call.bytes[0] == 0xe8, 'near call')
        return call.operands[0].imm

    def locations(self, text, raw):
        addrs = set(self.positions('.rodata', text.encode()))
        check(addrs, 'filename or EOF text')
        result = []
        for a, ptr in self.rel.items():
            if not self.inside('.data.rel.ro', a, 24):
                continue
            n = ptr - min(addrs)
            if n > max(addrs)-min(addrs) or n < -512:
                continue
            actual = self.read('.data.rel.ro', a, 24)
            length = word(actual, 8)
            if actual[:8] != bytes(8) or actual[16:] != raw[16:] or not 0 < length < 512:
                continue
            if text.endswith('.rs'):
                if ptr+length-len(text) in addrs:
                    result.append(a)
            elif actual == raw and ptr in addrs and length == len(text):
                result.append(a)
        return result

    def external(self, candidates):
        """Scan all four alignments, then require real disjoint instruction witnesses."""
        code, base = self.data['.text'], self.base['.text']
        sites = defaultdict(list)
        view = memoryview(code)
        # All allowed references in these classes end in a PC-relative s32.
        for lane in range(4):
            lo = base+lane
            end = len(code) - ((len(code)-lane) % 4)
            for i, (delta,) in enumerate(struct.iter_unpack('<i', view[lane:end])):
                a = lo + i*4
                target = a + 4 + delta
                if target in candidates:
                    sites[target].append(a)
        result = {}
        for target, locations in sites.items():
            for at in sorted(locations):
                parent = self.starts[bisect_right(self.starts, at)-1]
                if parent+self.fde[parent] < at+4:
                    continue
                ins = next((i for i in MD.disasm(self.code(parent), parent)
                            if i.address+i.size >= at+4), None)
                if ins is None or ins.address + ins.size != at+4:
                    continue
                if (ins.bytes[0] in (0xe8, 0xe9) and ins.size == 5 or
                        ins.disp_offset+4 == ins.size and any(
                            op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                            for op in ins.operands)):
                    result[target] = (parent, at)
                    break
        check(set(sites) == set(result), ('unconfirmed incidental hits', set(sites)-set(result)))
        return result


def anchors(e):
    src = json.loads((HERE / 'anchors.json').read_bytes())
    result = {}
    for name, rec in src.items():
        desc = rec['source']
        data = Path(desc['path']).read_bytes()
        off = desc.get('offset', 0)
        raw = data[off:off+desc['length']]
        check(sha(raw) == desc['body_sha256'] and desc['encoding'] == 'binary', 'source ' + name)
        matches = e.hits(raw, rec.get('fields', []))
        result[name] = one(matches, name)
    return result


def frame(e, obj, a, personality):
    """Place the Rust CIE and FDE, using the header PC and a unique entire LSDA."""
    cie, fde, lsda = [bytearray.fromhex(obj[x]) for x in ('cie', 'fde', 'lsda')]
    p = e.frame_ptr[a]
    check(cie[9:14] == b'zPLR\0' and cie[18:25] == b'\x9b\0\0\0\0\x1b\x1b'
          and fde[8:12] == bytes(4) and fde[16:21] == b'\x04\0\0\0\0', 'unwind encoding')
    slot = one((k for k, v in e.rel.items() if v == personality), 'personality slot')
    c = one((i for i in e.positions('.eh_frame', cie[:19])
             if i+19+word(e.read('.eh_frame', i+19, 4)) == slot), 'CIE')
    struct.pack_into('<i', cie, 19, slot-c-19)
    check(e.read('.eh_frame', c, len(cie)) == cie, 'placed CIE')
    table = one(e.positions('.gcc_except_table', lsda), 'LSDA')
    struct.pack_into('<I', fde, 4, p+4-c)
    struct.pack_into('<i', fde, 8, a-p-8)
    struct.pack_into('<i', fde, 17, table-p-17)
    check(word(fde, 12) == len(bytes.fromhex(obj['raw'])), 'extent')
    return dict(fde=hex(p), placed_fde=fde.hex(), cie=hex(c), placed_cie=cie.hex(),
                personality=hex(slot), lsda=hex(table), lsda_bytes=len(lsda), lsda_sha256=sha(lsda))


def role(symbol):
    name = symbol.split('17h')[0]
    return name.rsplit('Visitor', 1)[-1]


class Placement:
    def __init__(self, e, objects):
        self.e = e
        self.obj = objects
        self.a = objects['body']
        self.s = anchors(e)
        self.refs = {k: {off: name for off, _, _, name in obj['fields']}
                     for k, obj in objects.items()}
        self.res = defaultdict(dict)
        self.proof = dict(library={k: hex(v) for k, v in self.s.items()},
                          imports={k: hex(v) for k, v in e.imports.items()}, stub=hex(e.stub))
        self.shared = {}
        for key, obj in objects.items():
            for off, kind, add, name in obj['fields']:
                if name == '_Unwind_Resume':
                    self.bind(key, name, e.stub, 'JUMP_SLOT and PLT')
                elif name in e.imports:
                    self.bind(key, name, e.imports[name], 'GLOB_DAT')
                elif kind == 9 and '7any_num' not in name:
                    self.bind(key, name, self.got(name), 'library RELATIVE')
                elif 'do_reserve_and_handle' in name:
                    self.bind(key, name, self.s['do_reserve_and_handle'], 'library FDE')

    def got(self, symbol):
        return self.e.slot(self.s[one((k for k in self.s if symbol.endswith(k)), symbol)])

    def bind(self, key, name, addr, why):
        check(self.res[key].setdefault(name, (addr, why))[0] == addr, ('inconsistent', name))

    def matched(self, key, name, addr, why):
        """An independently identified disjoint helper also predicts shared references."""
        obj = self.obj[key]
        child = obj['children'][name]
        check(addr in self.e.templates(child), ('helper', why))
        fields = self.e.references(addr, child)
        for p, _, add, sym in child['refs']:
            if sym == name or sym not in self.refs[key].values():
                continue
            self.bind(key, sym, fields[p], f'{addr:#x}+{p:#x} shared symbol')
        self.bind(key, name, addr, why)

    def vtables(self, descriptor):
        code = bytes.fromhex(descriptor['code'])
        table = bytes.fromhex(descriptor['table'])
        label = descriptor['label'].encode()
        text = one(self.e.positions('.rodata', label), 'literal ' + str(label))
        fmts = [a for a in self.e.hits(code, [14]) if a+18+word(self.e.code(a), 14) == text]
        allowed = set(fmts)
        return {p-24: dest for p, dest in self.e.rel.items()
                if dest in allowed and self.e.inside('.data.rel.ro', p-24, 32)
                and self.e.read('.data.rel.ro', p-24, 32) == table}

    def cold(self, label, table=None):
        methods = {name: v for name, v in self.a['children'].items()
                   if v.get('expected', {}).get('label') == label}
        check(len(methods) == 3, 'expected three visitors')
        info = next(iter(methods.values()))['expected']
        tables = self.vtables(info)
        if table is None:
            table = one(tables, 'struct vtable')
        check(table in tables, 'field vtable')
        witness = self.proof.setdefault('expected', {})
        witness[label] = dict(table=hex(table), alternatives=len(tables),
                              formatter=hex(tables[table]), visitors=[])
        for name, child in methods.items():
            check(child['expected'] == info, 'same Expected type')
            hits = self.e.templates(child)
            off = child['refs'][0][0]
            pick = one((a for a in hits if self.e.references(a, child)[off] == table),
                       ('visitor', role(name)))
            self.matched('body', name, pick, 'Expected ' + label)
            witness[label]['visitors'].append([role(name), hex(pick), len(hits)])
        return table

    def siblings(self):
        """Follow the exact symbol shared by the account visitor and other instantiations."""
        def at(off):
            return self.refs['body'][off]

        def current(name):
            return self.res['body'][name][0]

        self.struct_table = self.cold(STRUCT)
        custom = at(0x1619)
        self.custom = current(custom)
        self.matched('body', custom, self.custom, 'struct failure conversion')
        converter = self.a['children'][custom]
        calls = self.e.references(self.custom, converter)
        malloc = one((p for p, _, _, sym in converter['refs'] if sym == 'malloc'), 'malloc')
        check(calls[malloc] == self.e.slot(self.s['_rjem_malloc']), 'allocator difference')
        self.proof['conversion'] = dict(disjoint=hex(self.custom), object_malloc=hex(malloc),
                                        target_rjem_slot=hex(calls[malloc]))
        siblings = {}
        for off, anchor in [(0x2fe, custom), (0x1f7, at(0xb32)), (0x31f, at(0xb32)),
                            (0x43e, at(0xb32)), (0x3b5, at(0xb32)), (0x17e, at(0x43e))]:
            name = at(off)
            child = self.a['children'][name]
            offsets = [p for p, _, _, symbol in child['refs'] if symbol == anchor]
            check(offsets, ('shared symbol', hex(off)))
            hits = self.e.templates(child)
            addr = one((pc for pc in hits if all(self.e.references(pc, child)[j] == current(anchor)
                                                  for j in offsets)), ('helper', hex(off)))
            siblings[hex(off)] = dict(hits=list(map(hex, hits)), anchor=hex(current(anchor)),
                                      selected=hex(addr), fields=offsets)
            self.matched('body', name, addr, 'shared ' + hex(current(anchor)))
        self.proof['siblings'] = siblings
        self.eof = current(at(0xb32))
        for off in (0x65f, 0xf17):
            name = at(off)
            child = self.a['children'][name]
            picked = one(self.e.templates(child), 'derived visitor')
            self.matched('body', name, picked, 'unique disjoint compiler template')
        self.proof['error_drop'] = dict(address=hex(current(at(0x70d))),
                                         compiled_bytes=len(self.a['children'][at(0x70d)]['raw'])//2,
                                         target_bytes=self.e.fde[current(at(0x70d))])

    def account_data(self):
        e = self.e
        writer = self.s['compact_account']
        code = e.code(writer)
        refs = {i.address+i.size-writer-4: i.address+i.size+i.disp for i in decode(code, writer)
                if i.disp_offset+4 == i.size and any(op.type == cs.x86.X86_OP_MEM and
                   op.mem.base == cs.x86.X86_REG_RIP for op in i.operands)}
        keys = {b'b': refs[0x104], b'n': refs[0x14a], b'c': refs[0x1f5]}
        check(all(e.read('.rodata', v, 1) == k for k, v in keys.items()), 'account key names')
        check(len({writer+j+4+word(code, j) for j in (0x111, 0x157, 0x202)}) == 1, 'map writer')
        self.writer_keys = keys
        self.key_names = {}
        for name, val in self.a['values'].items():
            if 'addends' in val:
                self.jump_table(name, val['addends'])
                continue
            raw = bytes.fromhex(val['raw'])
            if 'texts' in val:
                locs = e.locations(one(val['texts'], 'descriptor'), raw)
                addr = self.res['body'][name][0]
                check(addr in locs, ('descriptor', name, addr, locs))
                self.proof.setdefault('descriptors', []).append(dict(
                    address=hex(addr), alternatives=len(locs), pointer=hex(e.rel[addr]),
                    target=e.read('.data.rel.ro', addr, 24).hex()))
            elif raw in keys:
                self.key_names[raw] = name
            else:
                addr = one(e.positions('.rodata', raw), 'literal')
                if len(raw) == 32:
                    check(e.read('.rodata', refs[0x6f], 16) + e.read('.rodata', refs[0x67], 16)
                          == raw, 'empty code hash halves')
                self.bind('body', name, addr, 'unique compiled literal')

    def jump_table(self, name, addends):
        start = ROOTS['body']
        raw = bytes.fromhex(self.a['raw'])
        groups = sorted(add+4 for _, _, add, s in self.a['fields'] if s == name)
        check(groups[0] == 0 and len(groups) == 5 and len(addends) == 481, 'switch structure')
        ins = {i.address for i in decode(raw)}
        for j, add in enumerate(addends):
            group = max(i for i in groups if i <= 4*j)
            check(add-4*j+group in ins, 'switch entry')
        base, ro = self.e.base['.rodata'], self.e.data['.rodata']
        fmt = '<%di' % len(addends)
        def expected(addr):
            return struct.pack(fmt, *(start+v-4*j-addr for j, v in enumerate(addends)))
        def candidates():
            for i, (x,) in enumerate(struct.iter_unpack('<i', memoryview(ro)[:len(ro)//4*4])):
                a = base+4*i
                if a+x == start+addends[0] and ro[4*i:4*(i+len(addends))] == expected(a):
                    yield a
        base = one(candidates(), 'complete switch')
        check(self.e.read('.rodata', base+4, 4*len(addends)) != expected(base), 'switch shift')
        self.proof['switch'] = dict(address=hex(base), groups=groups, cells=len(addends),
                                    sha256=sha(expected(base)))
        self.bind('body', name, base, '481 PC32 equations')

    def display(self):
        """Find disjoint instances of the compiled duplicate-field error sequence."""
        r = self.refs['body']
        name = r[0x15fb]
        child = self.a['children'][name]
        display = set(self.e.templates(child))
        literal = self.res['body'][r[0x160f]][0]
        text, base = self.e.data['.text'], self.e.base['.text']
        found = defaultdict(list)
        for match in LEA.finditer(text):
            pos = match.end()
            if (base+pos+4+word(text, pos) != literal or text[pos+9] != 0xe8
                    or base+pos+14+word(text, pos+10) != self.custom):
                continue
            for lea in LEA.finditer(text, pos-33, pos-3):
                p = lea.end()
                addr = base+p+4+word(text, p)
                if addr in display:
                    found[addr].append(base+lea.start())
        addr = one(found, 'duplicate formatter')
        check(len(found[addr]) >= 2 and self.e.references(addr, child)[15]
              == self.e.slot(self.s['Formatter3pad']), 'formatter')
        peers = defaultdict(lambda: defaultdict(list))
        for site in found[addr]:
            parent = self.e.starts[bisect_right(self.e.starts, site)-1]
            ins = decode(self.e.code(parent), parent)
            index = one((i for i, op in enumerate(ins) if op.address == site), 'LEA start')
            seq = ins[index:index+8]
            check(any(op.mnemonic == 'lea' and op.address+op.size+op.disp == literal for op in seq)
                  and any(op.bytes[0] == 0xe8 and op.operands[0].imm == self.custom for op in seq),
                  'disjoint format sequence')
            # Identify a one-byte &str by the two stack stores of pointer and
            # length. Follow either a fall-through LEA or a direct branch.
            for j in range(max(0, index-10), index-1):
                store, length = ins[j:j+2]
                if not (store.mnemonic == length.mnemonic == 'mov'
                        and store.operands[1].type == cs.x86.X86_OP_REG
                        and length.operands[1].type == cs.x86.X86_OP_IMM
                        and length.operands[1].imm == 1
                        and all(op.operands[0].type == cs.x86.X86_OP_MEM and
                                op.operands[0].mem.base == cs.x86.X86_REG_RSP and
                                op.operands[0].size == 8 for op in (store, length))
                        and store.disp+8 == length.disp):
                    continue
                for i in range(max(0, j-40), j):
                    lea, after = ins[i:i+2]
                    if not (lea.mnemonic == 'lea' and lea.operands[1].mem.base == cs.x86.X86_REG_RIP
                            and lea.operands[0].reg == store.operands[1].reg
                            and (i+1 == j or after.mnemonic == 'jmp' and
                                 after.operands[0].type == cs.x86.X86_OP_IMM and
                                 after.operands[0].imm == store.address)):
                        continue
                    target = lea.address+lea.size+lea.disp
                    raw = self.e.read('.rodata', target, 1)
                    if raw in self.key_names:
                        peers[raw][target].append(list(map(hex, [parent, lea.address, store.address, site])))
        for raw, sym in self.key_names.items():
            value, refs = one(peers[raw].items(), 'duplicate field ' + str(raw))
            check(value != self.writer_keys[raw] and len(set(x[0] for x in refs)) >= 2,
                  'repeated one-byte key')
            self.proof.setdefault('key_peers', {})[raw.decode()] = dict(
                selected=hex(value), other_writer=hex(self.writer_keys[raw]), references=refs)
            self.bind('body', sym, value, 'one-byte keys in disjoint duplicate errors')
        self.proof['display'] = dict(candidates=len(display), witnessed=len(found[addr]),
                                     sites=list(map(hex, found[addr][:4])))
        self.bind('body', name, addr, 'duplicate-field siblings')

    def numeric(self):
        """Index numeric dispatchers by the types in the error arms of their visitors."""
        helpers = {name: ch for name, ch in self.a['children'].items() if '7any_num' in name}
        qualifiers = {}
        for name, child in helpers.items():
            methods = {sym for _, _, _, sym in child['refs'] if '2de7Visitor' in sym}
            # The struct has no numeric implementation. The field visitor
            # accepts unsigned indices. The nonce also accepts nonnegative signed values.
            if any('visit_u64' in sym for sym in methods):
                label = STRUCT
            elif any('visit_i64' in sym for sym in methods):
                label = FIELD
            else:
                label = U64
            qualifiers[label] = name, len(methods), bytes.fromhex(child['raw'])[:15]
        check(set(qualifiers) == {STRUCT, FIELD, U64}, 'numeric visitor types')
        self.num_names = {k: name for k, (name, _, _) in qualifiers.items()}
        ex = {ch['expected']['label']: ch['expected'] for ch in self.a['children'].values()
              if 'expected' in ch}
        tables = {a: label for label, ref in ex.items() for a in self.vtables(ref)}
        # Same Expected::fmt body with a three-byte label for the u64 nonce.
        fmt = bytearray.fromhex(ex[STRUCT]['code'])
        struct.pack_into('<I', fmt, 19, 3)
        possible = set(self.e.positions('.rodata', b'u64'))
        fmts = {a for a in self.e.hits(bytes(fmt), [14])
                if a+18+word(self.e.code(a), 14) in possible}
        tables.update({p-24: U64 for p, v in self.e.rel.items() if v in fmts
                       and self.e.inside('.data.rel.ro', p-24, 32)
                       and self.e.read('.data.rel.ro', p-24, 32) == bytes.fromhex(ex[STRUCT]['table'])})

        def leas(a, code):
            return [a+m.end()+4+word(code, m.end()) for m in LEA.finditer(code)
                    if m.end()+4 <= len(code)]

        def calls(a, code):
            return {a+m.end()+4+word(code, m.end()) for m in re.finditer(b'\xe8', code)
                    if m.end()+4 <= len(code)}

        @cache
        def expected(a):
            if a not in self.e.fde:
                return None
            code = self.e.code(a)
            if self.custom not in calls(a, code):
                return None
            hits = set(leas(a, code)) & tables.keys()
            return next(iter(hits)) if len(hits) == 1 else None

        result = defaultdict(dict)
        for slot, a in self.e.got.items():
            if a not in self.e.fde:
                continue
            raw = self.e.code(a)
            if not any(raw.startswith(v[2]) for v in qualifiers.values()) or self.eof not in leas(a, raw):
                continue
            users = defaultdict(set)
            for method in calls(a, raw):
                vt = expected(method)
                if vt:
                    users[vt].add(method)
            for vt, methods in users.items():
                label = tables[vt]
                _, count, prefix = qualifiers[label]
                if len(methods) == count and raw.startswith(prefix):
                    result[label][slot] = (a, vt, methods)
        return result

    def confirm_numeric(self, label, slot, record):
        a, vt, expected = record
        calls = {i.operands[0].imm for i in decode(self.e.code(a), a) if i.bytes[0] == 0xe8}
        check(expected <= calls and self.e.slot(a) == slot, 'numeric calls')
        for fn in expected:
            code = decode(self.e.code(fn), fn)
            check(any(i.mnemonic == 'lea' and i.address+i.size+i.disp == vt for i in code)
                  and any(i.bytes[0] == 0xe8 and i.operands[0].imm == self.custom for i in code),
                  'numeric error visitor')
        name = self.num_names[label]
        raw, actual = bytes.fromhex(self.a['children'][name]['raw']), self.e.code(a)
        fields = [row[0] for row in self.a['children'][name]['refs']]
        outside = [j for lo, hi, _ in intervals(raw, sorted(fields)) for j in range(lo, hi)
                   if j < len(actual) and raw[j] != actual[j]]
        self.proof.setdefault('numeric', {})[label] = dict(slot=hex(slot), destination=hex(a),
            compiled_size=len(raw), target_size=self.e.fde[a], expected_table=hex(vt),
            calls=list(map(hex, sorted(expected))), first_non_field_diff=min(outside, default=None),
            non_field_diffs_in_common_extent=len(outside))
        self.bind('body', name, slot, 'numeric visitors ' + label)
        if label == FIELD:
            self.cold(FIELD, vt)
        if label == STRUCT:
            check(self.struct_table == vt, 'account Expected')

    def cross_references(self):
        """Resolve repeated data and destructor copies by excluding other live users."""
        e = self.e
        nums = self.numeric()
        contract = self.obj['contract']
        ptrs = one((s for s, x in contract['values'].items() if 'texts' in x), 'pointer table')
        lengths = one((s for s in contract['values'] if s != ptrs), 'length table')
        table = contract['values'][ptrs]
        sizes = bytes.fromhex(contract['values'][lengths]['raw'])
        text = [t.encode() for t in table['texts']]
        check(bytes.fromhex(table['raw']) == bytes(24) and sizes == struct.pack('<QQQ', *map(len, text)),
              'message lengths')
        msgs = [one(e.positions('.rodata', t), 'error literal') for t in text]
        arrays = [p for p, v in e.rel.items() if v == msgs[0] and e.inside('.data.rel.ro', p, 24)
                  and e.read('.data.rel.ro', p, 24) == bytes(24)
                  and [e.rel.get(p+8*j) for j in range(3)] == msgs]
        pin = self.obj['pin']
        cleanup, helper = one(pin['children'].items(), 'read options cleanup')
        diagnostic, value = one(pin['values'].items(), 'options diagnostic')
        slots = {sym: self.got(sym) for _, _, _, sym in helper['refs']}
        drops = [a for a in e.templates(helper) if
                 relocate(bytes.fromhex(helper['raw']), a, helper['refs'], slots) == e.code(a)]
        potential = {
            'lengths': list(e.positions('.rodata', sizes)),
            'messages': arrays,
            'diagnostic': list(e.positions('.rodata', bytes.fromhex(value['raw']))),
            'cleanup': drops,
            'field': sorted(nums[FIELD]),
            'account': sorted(nums[STRUCT]),
        }
        check(all(potential.values()), 'empty reference class')
        probes = set().union(*potential.values())
        occupied = e.external(probes)
        live = set(e.rel.values())
        picks = {}
        for name, group in potential.items():
            left = set(group)-occupied.keys()-live
            pick = one(left, 'unreferenced survivor ' + name)
            picks[name] = pick
            self.proof.setdefault('reference_classes', {})[name] = dict(
                candidates=len(group), selected=hex(pick),
                occupied={hex(v): list(map(hex, occupied[v])) for v in group if v in occupied},
                dynamic=list(map(hex, sorted(set(group) & live))))
        # The visible length arrays and pointer arrays belong to the same
        # EIP-7702 conversions. A visible getter also owns its matching cleanup.
        def other(n):
            return one((x for x in potential[n] if x in occupied), 'other ' + n)
        pc, ptr = occupied[other('lengths')], occupied[other('messages')]
        check(pc[0] == ptr[0] and ptr[1]-pc[1] == 11, 'paired switch users')
        peer = occupied[other('diagnostic')][0]
        check(peer in {occupied[a][0] for a in drops if a in occupied}
              and e.fde[peer] == 576, 'get_pinned peer')
        self.bind('contract', lengths, picks['lengths'], 'lengths after other users')
        self.bind('contract', ptrs, picks['messages'], 'three ABS64s after other users')
        self.bind('pin', diagnostic, picks['diagnostic'], 'diagnostic after other users')
        self.bind('pin', cleanup, picks['cleanup'], 'ReadOptions drop after other users')
        self.proof['messages'] = list(map(hex, msgs))
        for label, choice in [(FIELD, picks['field']), (STRUCT, picks['account']),
                              (U64, one(nums[U64], 'nonce numeric'))]:
            self.confirm_numeric(label, choice, nums[label][choice])


TYPES = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL'}


def source_inputs():
    src = 'research/work-items/RE-009-'
    d = src + 'node115-db-table-delete/'
    items = [src+'i3910-account-visitor/'+x for x in ('account.rs', 'main.rs')]
    items += [src+'i3910-pinned-account-read/main.rs',
              'src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/include/rocksdb/c.h']
    items += [d+x for x in ('Cargo.toml', 'Cargo.lock', 'src/main.rs', 'rocks-sys/Cargo.toml',
                            'rocks-sys/src/lib.rs', 'rocks-sys/build.rs')]
    inputs = {path: sha(Path(path).read_bytes()) for path in items}
    for path in ['anchors.json', 'compiler.json', 'error.rs', 'rebuild.sh', 'extract.py', 'verify.py']:
        inputs[str(Path('research/work-items') / HERE.name / path)] = sha((HERE/path).read_bytes())
    return inputs


def predict(elf, objects):
    sol = Placement(elf, objects)
    routes = [(0x3d4acf0, 0x3d4af52, 0x3d48330), (0x3d48830, 0x3d488d8, 0x3d484f0),
              (0x3d4b410, 0x3d4b675, 0x3d484f0), (0x3d484f0, 0x3d48536, 0x3916520)]
    check(all(elf.transfer(a, p) == b for a, p, b in routes), 'checkpoint and point-read xrefs')
    for fn in (0x3d48330, 0x3d484f0):
        check(any(op.mnemonic == 'mov' and op.operands[0].type == cs.x86.X86_OP_MEM
                  and op.operands[0].mem.base == cs.x86.X86_REG_RSP
                  and op.operands[0].size == 2 and op.disp == 0x42
                  and op.operands[1].type == cs.x86.X86_OP_IMM and op.operands[1].imm == 32
                  for op in decode(elf.code(fn), fn) if op.address < fn+70), 'depth limit')
    sol.proof['routes'] = [list(map(hex, row)) for row in routes]
    sol.siblings()
    sol.account_data()
    sol.display()
    sol.cross_references()
    rows = {}
    placed = bytearray()
    for key, addr in ROOTS.items():
        obj = objects[key]
        code = bytes.fromhex(obj['raw'])
        tag, n, digest = PROBES[key]
        check(tag in obj['symbol'] and n == len(code) and obj['sha256'] == sha(code) == digest, 'object')
        refs = obj['fields']
        list(intervals(code, [x[0] for x in refs]))
        code_at = {i.address+i.size-4: i for i in decode(code)}
        bindings = []
        for off, kind, add, sym in refs:
            instruction = code_at[off]
            check((kind == 4 and instruction.bytes[0] == 0xe8 and instruction.size == 5
                   or kind == 2 and instruction.mnemonic == 'lea'
                   and instruction.operands[1].mem.base == cs.x86.X86_REG_RIP
                   or kind == 9 and instruction.bytes[:2] == b'\xff\x15' and instruction.size == 6),
                  ('field type', key, off))
            position, why = sol.res[key][sym]
            b = dict(offset=off, instruction=hex(addr+instruction.address), type=TYPES[kind],
                     addend=add, symbol=sym, symbol_address=hex(position), basis=why)
            if kind == 9 and position in elf.got:
                b['through_slot'] = hex(elf.got[position])
            bindings.append(b)
        mapping = {s: pair[0] for s, pair in sol.res[key].items()}
        raw = relocate(code, addr, refs, mapping)
        check(all(elf.transfer(caller, pc) == addr for caller, pc in EDGES[key]), 'caller')
        row = dict(start=hex(addr), end=hex(addr+n), length=n, instructions=len(code_at),
                   symbol=obj['symbol'], object_sha256=sha(code), placed_sha256=sha(raw),
                   fields=bindings, field_counts=dict(Counter(f['type'] for f in bindings)),
                   unique_symbols=len(set(x[3] for x in refs)), offset=len(placed),
                   callers=[list(map(hex, e)) for e in EDGES[key]],
                   unwind=frame(elf, obj, addr, sol.s['rust_eh_personality']))
        rows[key] = row
        placed.extend(raw)
    check(len(placed) == 6695 and sum(len(x['fields']) for x in rows.values()) == 95, 'denominator')
    return bytes(placed), dict(placements=rows, witnesses=sol.proof)


def equal_count(x, y):
    check(len(x) == len(y), 'length')
    return sum(a == b for a, b in zip(x, y))


def corruptions(expected, observed):
    check(expected == observed, 'unmasked mismatch')
    changed = bytearray(expected)
    for i in range(len(changed)):
        changed[i] ^= 1
        check(changed != observed, ('mutation', i))
        changed[i] ^= 1
    return len(changed)


def compare(buf, objects, placed, prediction):
    from elf_index import sections
    sec = {r['name']: r for r in sections(buf)}

    def read(name, a, n):
        s = sec[name]
        offset = a-s['address']
        check(0 <= offset <= s['size']-n, 'comparison range')
        p = s['offset']+offset
        return buf[p:p+n]

    proof = prediction['witnesses']
    rows = {}
    for key, addr in ROOTS.items():
        row = prediction['placements'][key]
        obj = objects[key]
        i, n = row['offset'], row['length']
        raw = bytes.fromhex(obj['raw'])
        linked = placed[i:i+n]
        actual = read('.text', addr, n)
        check(len(linked) == n and actual == linked, ('text', key))
        unmutated = sum(len(z) for _, _, z in intervals(raw, [f['offset'] for f in row['fields']]))
        check(all(read('.text', addr+d, n) != linked for d in (-1, 1)), 'shift')
        check(actual != raw and actual != linked[:-1], 'original or truncated')
        fields = obj['fields']
        mapping = {x['symbol']: int(x['symbol_address'], 16) for x in row['fields']}
        for sym, val in mapping.items():
            check(relocate(raw, addr, fields, dict(mapping, **{sym: val+4})) != actual,
                  ('wrong symbol', sym))
        for p, kind, add, sym in fields:
            trial = bytearray(linked)
            struct.pack_into('<i', trial, p, mapping[sym]+add+1-(addr+p))
            check(trial != actual, ('wrong addend', p))
        alternatives = 0
        for rec in proof['reference_classes'].values():
            selected = int(rec['selected'], 16)
            for sym, val in mapping.items():
                if val != selected:
                    continue
                for other in sorted(set(rec['occupied']) | set(rec['dynamic'])):
                    wrong = dict(mapping, **{sym: int(other, 16)})
                    check(relocate(raw, addr, fields, wrong) != actual, ('used alternative', sym))
                    alternatives += 1
        if key == 'body':
            for rec in proof['key_peers'].values():
                sym = one((s for s, v in mapping.items() if v == int(rec['selected'], 16)), 'key')
                wrong = dict(mapping, **{sym: int(rec['other_writer'], 16)})
                check(relocate(raw, addr, fields, wrong) != actual, 'other key copy')
                alternatives += 1
        frame = row['unwind']
        metadata = {}
        for label, section, expected in [
                ('cie', '.eh_frame', bytes.fromhex(frame['placed_cie'])),
                ('fde', '.eh_frame', bytes.fromhex(frame['placed_fde'])),
                ('lsda', '.gcc_except_table', bytes.fromhex(obj['lsda']))]:
            location = int(frame[label], 16)
            observed = read(section, location, len(expected))
            check(read(section, location+1, len(expected)) != expected, 'metadata shift')
            metadata[label] = dict(sha256=sha(observed), bytes=len(expected),
                                   rejected_mutations=corruptions(expected, observed))
        rows[key] = dict(target_body_sha256=sha(actual), unplaced_equal=equal_count(raw, actual),
                         non_field_equal=unmutated, placed_equal=equal_count(linked, actual),
                         metadata=metadata,
                         rejected=dict(body_low_bit=corruptions(linked, actual),
                                       shifted_starts=2, shifted_symbols=len(mapping),
                                       wrong_addends=len(fields), wrong_copy=alternatives))
        print(key, row['start'], 'raw', rows[key]['unplaced_equal'], 'placed', n, 'of', n,
              'fields', len(fields), 'CIE/FDE/LSDA', *(r['bytes'] for r in metadata.values()),
              'SHA-256', sha(linked))
    switch = proof['switch']
    a = int(switch['address'], 16)
    addends = one((r['addends'] for r in objects['body']['values'].values() if 'addends' in r),
                  'account switch addends')
    desired = b''.join(struct.pack('<i', ROOTS['body']+delta-(a+4*i)) for i, delta in enumerate(addends))
    current = read('.rodata', a, len(desired))
    check(desired == current and sha(desired) == switch['sha256'], 'switch')
    return dict(results=rows, switch_rejected_mutations=corruptions(desired, current))


def check_export(objects):
    """The Cargo root can change the byte length of the source filename."""
    canonical = json.loads((HERE/'compiler.json').read_bytes())
    for name, descriptor in objects['body']['values'].items():
        if descriptor.get('texts') != ['rmp-serde/src/decode.rs']:
            continue
        original = bytes.fromhex(canonical['body']['values'][name]['raw'])
        fresh = bytes.fromhex(descriptor['raw'])
        check(len(fresh) == 24 and 0 < struct.unpack_from('<Q', fresh, 8)[0] < 512, 'location')
        canonical['body']['values'][name]['raw'] = (original[:8]+fresh[8:16]+original[16:]).hex()
    check(objects == canonical, 'compiler export differs')


def main():
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument('--write', action='store_true', help='write comparison and generated code')
    ap.add_argument('--compiler', type=Path, default=HERE/'compiler.json', help='fresh extract')
    ap.add_argument('--fill', choices=['cc', '90'], default='cc')
    args = ap.parse_args()
    buf = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(buf) == SHA, 'node #115 digest')
    objects = json.loads(args.compiler.read_bytes())
    check_export(objects)
    print('Linux x86-64 node #115', SHA, 'root and FDE fill', args.fill)
    blind = Blind(buf, objects, int(args.fill, 16))
    placed, prediction = predict(blind, objects)
    print('prediction SHA-256', sha(encoded(prediction)), 'placed SHA-256', sha(placed), flush=True)
    del blind
    result = compare(buf, objects, placed, prediction)
    doc = dict(node_sha256=SHA, architecture='Linux x86-64', compiler_inputs=source_inputs(),
               placed_sha256=sha(placed), prediction_sha256=sha(encoded(prediction)),
               placement='conditional disjoint observations', **prediction, **result)
    for name, data in [('comparison.json', encoded(doc)), ('placed.bin', placed)]:
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
        print(name, len(data), sha(data))


if __name__ == '__main__':
    main()
