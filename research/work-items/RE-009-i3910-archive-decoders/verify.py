"""RE-009 #3910. Predict 310 RELAs with all three comparison bodies hidden."""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import cache
from pathlib import Path
import json
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from extract import UNITS, i32, require, sha

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS / 'RE-009-i3910-archive-tx-placement'))
from check import SHA, addresses
from elf_index import unwind_index

BASE = {'bin': 0x183e710, 'evm': 0x1968f20, 'misc': 0x1fba100}
SOURCE = {
    'bin': ('RE-009-i3910-archive-bin', 0),
    'evm': ('RE-008-alt-state-type-decoders', 45737),
    'misc': ('RE-008-alt-state-type-decoders', 110169),
}
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def one(values, where):
    result = list(values)
    require(len(result) == 1, (where, len(result), result[:6]))
    return result[0]


def rip(i):
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return i.address + i.size + op.mem.disp
        if op.type == X86_OP_IMM and i.mnemonic in ('call', 'jmp', 'jne'):
            return op.imm
    return None


def decode(raw, va):
    ins = list(MD.disasm(raw, va))
    require(sum(i.size for i in ins) == len(raw), ('short decode', hex(va)))
    return ins


def template(body, refs):
    """Convert only compiler-reported four-byte operand fields to gaps."""
    spans = []
    at = 0
    for off, kind, addend, *_ in refs:
        require(kind in (2, 4, 9) and at <= off <= len(body) - 4
                and body[off:off+4] == bytes(4), ('bad field', off, kind, addend))
        if at < off:
            spans.append((at, body[at:off]))
        at = off + 4
    if at < len(body):
        spans.append((at, body[at:]))
    return spans


def load_object(name, rec):
    work, offset = SOURCE[name]
    typ, size, digest = UNITS[name]
    root = rec['sections'][rec['symbol']]
    body = (ITEMS / work / 'bodies.bin').read_bytes()[offset:offset + size]
    require(sha(body) == digest == root['sha256'] and typ in rec['symbol'], 'object identity')
    fields = root['refs']
    template(body, fields)
    codes = decode(body, BASE[name])
    operands = set()
    for i in codes:
        # Capstone 5.0.7 reports disp_size=2 for 66 0f 74 05/0d.
        # In long mode RIP-relative mod=00 r/m=101 still takes disp32.
        if rip(i) is not None:
            off = i.disp_offset or i.imm_offset
            if off and i.size - off == 4:
                operands.add(i.address + off - BASE[name])
    require(all(x[0] in operands for x in fields), (name, 'field is not a rel32 operand',[hex(r[0]) for r in fields if r[0] not in operands]))
    return body


class Blind:
    """All text available to prediction has holes for the three entire FDEs."""

    def __init__(self, image, sections, anchors):
        self.data = image
        self.sec = sections
        self.dyn, self.resume = addresses(image, sections)
        self.text = self.sec['.text']['address']
        self.ro = self.sec['.rodata']['address']
        self.sizes = defaultdict(list)
        self.fde = {}
        for e in anchors:
            a, p = e['start'], e['fde']
            initial, size = struct.unpack_from('<ii', image, self.off('.eh_frame', p) + 8)
            if e['section'] != '.text' or a != p + 8 + initial or size <= 0:
                continue
            self.fde[a] = p, size
            if not any(a < b + UNITS[k][1] and b < a + size for k, b in BASE.items()):
                self.sizes[size].append(a)
        self.witness = {}
        self.tables = {}
        self.filters = {}

    def off(self, section, a):
        s = self.sec[section]
        return a - s['address'] + s['offset']

    def part(self, name):
        s = self.sec[name]
        return self.data[s['offset']:s['offset'] + s['size']]

    def read(self, a, n, section='.text'):
        s = self.sec[section]
        require(s['address'] <= a <= s['address'] + s['size'] - n, ('outside', section, hex(a), n))
        if section == '.text':
            require(not any(a < b + UNITS[k][1] and b < a + n for k, b in BASE.items()),
                    'attempt to read hidden code')
        p = self.off(section, a)
        return self.data[p:p+n]

    def body(self, a):
        return self.read(a, self.fde[a][1])

    @cache
    def xrefs(self, a):
        return {i.address - a: (i.mnemonic, bytes(i.bytes).hex(), rip(i))
                for i in decode(self.body(a), a) if rip(i) is not None}

    def edge(self, a, off, op='call'):
        mnemonic, raw, dest = self.xrefs(a)[off]
        require(mnemonic == op, ('witness opcode', hex(a), hex(off), mnemonic, op))
        entry = self.witness.setdefault(hex(a), dict(fde=hex(self.fde[a][0]),
                   length=self.fde[a][1], sha256=sha(self.body(a)), references={}))
        entry['references'][hex(a+off)] = [raw, op, hex(dest)]
        return dest

    def calls(self, a):
        return {v for m, _, v in self.xrefs(a).values() if m in ('call', 'jmp') and v in self.fde}

    def hits(self, section):
        return self.search(bytes.fromhex(section['raw']), section['refs'])

    def search(self, raw, refs):
        runs = template(raw, refs)
        text = self.sec['.text']
        found = []
        for a in self.sizes[len(raw)]:
            p = a - self.text + text['offset']
            if all(self.data.startswith(r, p + pos) for pos, r in runs):
                found.append(a)
        return found

    def positions(self, content, section='.rodata', align=1):
        raw = self.part(section)
        base = self.sec[section]['address']
        i = -1
        while (i := raw.find(content, i + 1)) >= 0:
            if (base + i) % align == 0:
                yield base + i

    def holds(self, addr, string):
        ro = self.sec['.rodata']
        return (self.ro <= addr <= self.ro + ro['size'] - len(string)
                and self.data.startswith(string, self.off('.rodata', addr)))

    def literal_user(self, a, content):
        return any(self.holds(v, content) for _, _, v in self.xrefs(a).values())

    def expected(self, a, label):
        for _, _, addr in self.xrefs(a).values():
            how, fmt = self.dyn.get(addr+24, (None, None))
            if how == 'relative' and fmt in self.fde and self.literal_user(fmt, label):
                return addr
        return None

    def slot(self, dest, how='relative'):
        s = self.sec['.got']
        return one((a for a, x in self.dyn.items() if x == (how, dest)
                    and s['address'] <= a < s['address'] + s['size']), ('got', dest))

    def switch(self, name, start, symbol, obj, table, raw):
        """Search data for a PC32 section, independently of any caller LEA."""
        rows = table['refs']
        require(table['category'] == 'switch' and bytes.fromhex(table['raw']) == bytes(4 * len(rows)),
                'compiled switch')
        require(symbol == '.rodata.' + obj['symbol'], 'switch owner')
        offsets = sorted(d + 4 for _, k, d, sym in obj['sections'][obj['symbol']]['refs'] if sym == symbol)
        require(offsets[0] == 0 and len(set(offsets)) == len(offsets), 'table base')
        boundaries = {i.address for i in decode(raw, 0)}
        targets = []
        for j, (off, kind, add) in enumerate(rows):
            inner = max(x for x in offsets if x <= off)
            require(kind == 2 and off == 4*j and add - off + inner in boundaries, ('table cell', j))
            targets.append(start + add - off)
        ro = self.part('.rodata')
        first = [self.ro + 4*j for j, (v,) in enumerate(struct.iter_unpack('<i', ro[:len(ro)//4*4]))
                 if v + self.ro + 4*j == targets[0]]
        def emit(base):
            return b''.join(struct.pack('<i', dest - base) for dest in targets)
        base = one((a for a in first if self.holds(a, emit(a))), ('switch', name))
        material = emit(base)
        require(not self.holds(base-4, material) and not self.holds(base+4, material), 'shifted switch')
        self.tables[name] = dict(base=hex(base), subtable_offsets=offsets,
                                 first_cell_hits=len(first), cells=len(rows), sha256=sha(material))
        return base

    def unused(self, lists):
        """Eliminate candidates with a verified disjoint use.

        The byte scan is only a prefilter. A reference counts after a
        linear decode from an FDE start, an exact instruction end, and
        resolving the actual Capstone operand to the candidate.
        """
        wanted = set().union(*lists.values())
        text = self.part('.text')
        starts = sorted(a for family in self.sizes.values() for a in family)
        pending = defaultdict(dict)
        for opcode, delta in ((b'\xe8', 1), (b'\xe9', 1), (b'\x8d', 2),
                              (b'\xff\x15', 2), (b'\xff\x25', 2)):
            i = -1
            while (i := text.find(opcode, i+1, len(text)-5)) >= 0:
                if opcode == b'\x8d' and text[i+1] & 199 != 5:
                    continue
                end = self.text + i + delta + 4
                dst = end + i32(text, i + delta)
                if dst in wanted:
                    caller = starts[bisect_right(starts, self.text + i) - 1]
                    if caller <= self.text + i and end <= caller + self.fde[caller][1]:
                        pending[caller][end] = dst
        occupied = {}
        lite = Cs(CS_ARCH_X86, CS_MODE_64)
        for caller, sites in sorted(pending.items()):
            if all(x in occupied for x in sites.values()):
                continue
            for addr, n, op, _ in lite.disasm_lite(self.body(caller), caller):
                dst = sites.get(addr+n)
                if dst is None or dst in occupied or op not in ('call', 'jmp', 'lea'):
                    continue
                raw = self.read(addr, n)
                insn, = decode(raw, addr)
                if rip(insn) == dst:
                    occupied[dst] = (caller, addr, raw.hex())
        self.eliminations = dict(count=len(occupied),
                                 digest=sha(json.dumps(sorted(occupied.items())).encode()))
        remaining = {k: sorted(set(rows) - occupied.keys()) for k, rows in lists.items()}
        self.filters = {k: dict(candidates=len(v), remaining=list(map(hex, remaining[k])))
                        for k, v in lists.items()}
        return remaining


class Prediction:
    def __init__(self, elf, objects):
        self.elf = elf
        self.objects = objects
        self.raw = {k: load_object(k, v) for k, v in objects.items()}
        self.rows = {k: v['sections'][v['symbol']]['refs'] for k, v in objects.items()}
        self.bound = defaultdict(dict)
        self.constraints = {}

    def symbol(self, k, off):
        return one((s for pos, _, _, s in self.rows[k] if pos == off), (k, off))

    def section(self, k, off):
        return self.objects[k]['sections'][self.symbol(k, off)]

    def literal(self, k, off):
        sec = self.section(k, off)
        require(sec['category'] == 'literal', ('literal', k, off))
        return bytes.fromhex(sec['raw'])

    @cache
    def candidates(self, k, off):
        return self.elf.hits(self.section(k, off))

    def qualifying(self, k, off, predicate):
        return one((a for a in self.candidates(k, off) if predicate(a)), (k, hex(off)))

    def bind(self, k, off, marker, address, why, *, mismatch=False):
        sym = self.symbol(k, off)
        require(marker in sym and sym not in self.bound[k], ('unexpected symbol', k, hex(off), sym))
        obj = self.objects[k]['sections'].get(sym)
        record = dict(field=hex(off), destination=hex(address), basis=why)
        if obj and obj['category'] == 'code':
            how = one(set(t for _, t, _, s in self.rows[k] if s == sym), 'code relocation class')
            func = self.elf.dyn[address][1] if how == 9 else address
            hits = self.candidates(k, off)
            require((func not in hits) == mismatch, ('unexpected helper match', k, hex(off), hex(func)))
            record.update(callee=hex(func), compiler_bytes=len(obj['raw'])//2,
                          target_bytes=self.elf.fde[func][1], template_candidates=len(hits),
                          same_outside_own_fields=func in hits)
        self.bound[k][sym] = record
        return address

    def common(self):
        e = self.elf
        # Distinct registered sibling types. Check the first-party model names
        # through their own data or compiled code before using shared calls.
        self.info = e.edge(0x273ebc0, 0x9e)
        require(e.literal_user(0x273ebc0, b'internally tagged enum NodeInfoRequest')
                and e.literal_user(self.info, b'internally tagged enum FileSnapshotRequest')
                and e.literal_user(self.info, b'outPath'), 'NodeInfoRequest attribution')
        self.system, self.receipt = 0x1be2370, 0x1c49f40
        require(e.literal_user(self.system, b'struct SystemTxWire') or
                e.holds(e.dyn[e.edge(self.system, 0x1150, 'lea')][1], b'struct SystemTxWire'),
                'system type')
        require(e.edge(self.system, 0xcdb) == self.receipt, 'receipt field')
        require(e.literal_user(0x18d0d90, b'state2') and
                e.edge(0x18d0d90, 0x576) == 0x22eb9a0 and
                e.literal_user(0x22eb9a0, b'EvmBlockWire'), 'HyperEvm block decoder')
        for k, refs in self.rows.items():
            for off, _, _, symbol in refs:
                if symbol in self.bound[k]:
                    continue
                if symbol == 'memcpy':
                    self.bind(k, off, symbol, e.slot(symbol, 'glob'), 'GLOB_DAT memcpy')
                if symbol == '_Unwind_Resume':
                    self.bind(k, off, symbol, e.resume, 'JUMP_SLOT _Unwind_Resume to unique PLT stub')
                if symbol == '_rjem_sdallocx':
                    slot = e.edge(self.info, 0x16a)
                    require(slot == e.slot(0x635de30), 'jemalloc GOT')
                    linked = (ITEMS / 'RE-002-node115-jemalloc-source-link/linked-code.bin').read_bytes()
                    body = linked[84307:84307+165]
                    require(body == e.body(0x635de30) and sha(body) ==
                            '714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61',
                            'linked jemalloc implementation')
                    self.bind(k, off, symbol, slot, 'linked jemalloc sdallocx, same slot as info+16a')
                for token, caller, pc in [
                        ('panic_in_cleanup', self.info, 0x1541),
                        ('panic_const_add_overflow', self.system, 0x151c),
                        ('panic_const_sub_overflow', self.system, 0xfd1),
                        ('from_utf8', self.system, 0x656),
                        ('expect_failed', self.info, 0x13ca)]:
                    if token in symbol and symbol.startswith('_RN'):
                        slot = e.edge(caller, pc)
                        require(slot == e.slot(e.dyn[slot][1]), 'duplicate runtime slot')
                        self.bind(k, off, token, slot, f'{caller:x}+{pc:x} unique GOT and runtime body')
        for k, off, origin in [('evm', 0x41d, self.system), ('misc', 0x89a, self.info)]:
            delta = 0x1427 if k == 'evm' else 0xa7d
            self.bind(k, off, 'Display3fmt', e.edge(origin, delta, 'lea'),
                      f'{origin:x}+{delta:x} missing-field display')

    def info_decoder(self):
        e = self.elf
        # Resolve reused content methods through the outer snapshot request.
        for off, pc, token in [
                (0x55, 0x56, 'invalid_type'), (0xdf, 0xea, 'invalid_length'),
                (0x5dc, 0x653, 'Content'), (0x80f, 0x13f8, 'invalid_type'),
                (0x8b0, 0xa99, 'custom'), (0x8e4, 0xf14, 'Drop'),
                (0x98e, 0xfe, 'Drop'), (0xa36, 0xeb6, 'MapDeserializer'),
                (0xa9a, 0x1162, 'deserialize'), (0x11ce, 0x1627, 'MapDeserializer')]:
            self.bind('misc', off, token, e.edge(self.info, pc), f'FileSnapshot parent +{pc:x}')
        for off, token in [(0x108, 'visit_newtype_struct'), (0x12e, 'visit_some'),
                           (0x2ec, 'visit_str'), (0x367, 'visit_byte_buf'),
                           (0xbb4, 'visit_byte_buf')]:
            hit = one(self.candidates('misc', off), ('unique info helper', off))
            self.bind('misc', off, token, hit, 'unique complete FDE outside compiler fields')
        fields = one(self.candidates('misc', 0x2ec), 'variant field visitor')
        for off, delta in [(0x87b, 0x54), (0x9aa, 0x7d), (0xf3c, 0xa2), (0xf4a, 0x35)]:
            target = e.edge(fields, delta, 'lea')
            require(e.holds(target, self.literal('misc', off)), 'field name')
            self.bind('misc', off, '', target, f'FileSnapshot field visitor +{delta:x}')
        # The held reader compiles with an inlined newtype. Look for the
        # independently compiled, outlined Option discriminant and follow its
        # repeated conversion down to a string, distinguishing it from Text.
        packet = ITEMS / 'RE-002-node115-ser-encode-wave14-census'
        row = one((w for w in json.loads((packet / 'census.json').read_text(encoding="utf-8"))['windows']
                   if w['source_body_sha256'] ==
                   'bcc6b1c1faf4486197e0fe12e14a60bb27ec86ea1b6a46a08c0a8521399d4571'
                   and w['start'] == 0x2009f00), 'option source')
        off = row['source_body_offset']
        raw = (packet / 'bodies.bin').read_bytes()[off:off+257]
        require(sha(raw) == row['source_body_sha256'] and 'deserialize_option' in row['source_symbol'],
                'option body digest')
        all_opts = e.search(raw, [(r['offset'], r['type'], r['addend']) for r in row['relocations']])
        content = e.edge(self.info, 0x653)
        same_cgu = [v for v in all_opts if content in e.calls(v)]
        matches = []
        for opt in same_cgu:
            newtype = one(e.calls(opt) - {content}, 'outlined newtype')
            if e.fde[newtype][1] == 344 and len(e.calls(newtype)) == 1:
                string = one(e.calls(newtype), 'string')
                if e.expected(string, b'a string') and content in e.calls(string):
                    matches.append(opt)
        addr = one(matches, 'Option<newtype String>')
        newtype = e.edge(addr, 0x54)
        string = e.edge(newtype, 0x53)
        require(newtype == e.edge(addr, 0x80) != e.edge(0x2009f00, 0x54) and
                e.edge(newtype, 0x89) == string == e.edge(newtype, 0xb9), 'string conversion')
        self.constraints['coin'] = dict(option_candidates=list(map(hex, all_opts)),
                                        same_content=list(map(hex, same_cgu)), newtype=hex(newtype),
                                        string=hex(string), expected=hex(e.expected(string, b'a string')))
        self.bind('misc', 0x709, 'Coin', addr, 'outlined Option -> newtype -> string', mismatch=True)


    def archive_decoder(self):
        e = self.elf
        typ, receipt, system = 0x22eb9a0, self.receipt, self.system
        for off, pc, token in [(0x1d5, 0x2c, 'EvmBlockWire'), (0x4d0, 0x73, 'try_from'),
                               (0xcfa, 0x100, 'ConvertError')]:
            dst = e.edge(typ, pc)
            self.bind('evm', off, token, dst, f'disjoint EvmBlock decoder +{pc:x}',
                      mismatch=off != 0x1d5)
        require(e.dyn[e.edge(typ, 0x73)] == ('relative', 0x41d5d90) and
                e.edge(0x17bbcf0, 0xe9) == e.edge(typ, 0x73) and
                e.edge(0x17bbcf0, 0x1cb) == e.edge(typ, 0x100), 'EvmBlock alternate caller')
        for off, caller, pc, token in [(0x43c, system, 0x1445, 'custom'),
                                        (0xb98, system, 0xae9, 'IgnoredAny'),
                                        (0xbc6, receipt, 0x433, 'ext_len'),
                                        (0x119d, receipt, 0x7d8, 'Error'),
                                        (0x1416, system, 0xbc2, 'FixedVisitor'),
                                        (0x157f, system, 0x116b, 'invalid_length')]:
            self.bind('evm', off, token, e.edge(caller, pc), f'{caller:x}+{pc:x} sibling decoder')
        self.bind('bin', 0x3a, 'invalid_length', e.edge(system, 0x116b),
                  'SystemTxWire missing element')
        self.bind('evm', 0x670, 'SeqDeserializer', BASE['bin'],
                  'paired Rust byte-visitor entry, independently checked below', mismatch=True)
        for k, off, token in [('evm', 0x10e3, 'visit_bytes'), ('evm', 0x2328, 'Address'),
                              ('bin', 0x8e, 'U8Deserializer')]:
            self.bind(k, off, token, one(self.candidates(k, off), (k, off)),
                      'unique complete FDE outside compiler fields')
        error = e.edge(system, 0x1445)
        require(e.edge(one(self.candidates('bin', 0x8e), 'byte enum'), 0x6c) == error, 'enum error')

        # Each sequence has two independent witnesses: its element decoder
        # under ordinary arrays, and the expected-type diagnostic under bin.
        def vector(off, element, call_offset, diagnostic, token):
            def accepts(a):
                child = e.xrefs(a)[0x1b7][2]
                return element in e.calls(child)
            va = self.qualifying('evm', off, accepts)
            require(e.edge(e.edge(va, 0x1b7), call_offset) == element, 'vector element decoder')
            binary = e.edge(va, 0x4b2)
            visitor = e.edge(binary, 0x10e) if off == 0x8f4 else binary
            require(e.expected(visitor, diagnostic), 'binary vector diagnostic')
            return self.bind('evm', off, token, va,
                             f'array element {element:x} and {diagnostic.decode()} in bin helper')
        sysvec = vector(0x8f4, system, 0xca, b'struct SystemTxWire', 'SystemTxWire')
        recvec = vector(0xae2, receipt, 0xc5, b'struct ReceiptWire', 'ReceiptWire')

        # The map visitor parses the same fixed-length Address as the sender.
        address = e.edge(system, 0xbc2)
        def map_shapes(a):
            site = a + 0x135
            call = e.read(site, 5)
            require(call[0] == 0xe8, 'map candidate call')
            visitor = site + 5 + i32(call, 1)
            body = e.body(visitor)
            # Cheap prefilter, then verify instruction boundaries below.
            for i, b in enumerate(body[:-4]):
                if b == 0xe8 and visitor + i + 5 + i32(body, i+1) == address:
                    return address in e.calls(visitor) and e.literal_user(visitor, b'duplicate key')
            return False
        mapset = [a for a in self.candidates('evm', 0x9b9) if map_shapes(a)]
        def nested(a):
            visitor = e.xrefs(a)[0x135][2]
            return 0x1bca080 in e.calls(visitor)
        outer = one((a for a in mapset if nested(a)), 'address to precompile input map')
        user = e.edge(outer, 0x135)
        require(e.edge(user, 0xc9) == address and e.edge(user, 0x121) == 0x1bca080 and
                e.literal_user(e.edge(outer, 0x4f8), b'duplicate key'), 'map key/value')
        self.constraints['nested_map'] = dict(address_maps=list(map(hex, mapset)),
                                              fixed_address=hex(address), inner=hex(0x1bca080))
        self.bind('evm', 0x9b9, 'ReadPrecompileInput', outer,
                  'map with Address key, inner precompile map and duplicate-key guard')

        # Generic u8 visitors look the same in hundreds of instantiations.
        # Compare the Expected vtable used by other methods of this visitor.
        for off, parent, pc, label, marker in [
                (0x168, recvec, 0x12e, b'a sequence', 'ReceiptWire'),
                (0x1e9, sysvec, 0x12e, b'a sequence', 'SystemTxWire'),
                (0x368, outer, 0x653, b'a map or a sequence of tuples', 'L1Map')]:
            sibling = e.edge(parent, pc)
            table = e.expected(sibling, label)
            require(table is not None, 'missing vector Expected')
            va = self.qualifying('bin', off, lambda a: table in (r[2] for r in e.xrefs(a).values()))
            require(e.expected(va, label) == table, 'visitor table')
            self.bind('bin', off, marker, va, f'{parent:x}+{pc:x} sibling Expected vtable {table:x}')
        for off, tag in [(0x15ec, 'visit_newtype_struct'), (0x178f, 'visit_bytes'),
                         (0x1a19, 'visit_str')]:
            va = self.qualifying('evm', off, lambda a: e.expected(a, b'struct EvmArchiveBlock'))
            self.bind('evm', off, tag, va, 'diagnostic struct EvmArchiveBlock via Expected::fmt')
        self.drops(sysvec, recvec, outer)
        self.disambiguate(error)

    def drops(self, sysvec, recvec, outer):
        e = self.elf
        # Typed operations inside the two vector visitors select the element
        # and container cleanup bindings, independently of the three roots.
        syswrap, recwrap = (e.edge(vec, 0x16d) for vec in (sysvec, recvec))
        systems = e.edge(e.edge(sysvec, 0x1b7), 0x1e3)
        receipt = e.edge(e.edge(recvec, 0x1b7), 0x18d)
        require(e.edge(syswrap, 7) == systems and e.edge(recwrap, 0x2d) == receipt,
                'vector cleanup coherence')
        mapping = e.edge(outer, 0x1a2)
        hyper = 0x18d0d90
        block_body = e.edge(hyper, 0xf8f)
        evmblock = e.edge(hyper, 0x2685)
        require(e.edge(evmblock, 0x2b, 'jmp') == e.edge(evmblock, 0x3d) == block_body,
                'EvmBlock body cleanup')
        # Two other users share the exact same compound release. Follow
        # both the tree node destructor and the row destructor below it.
        rpc = 0x2a2cb70
        tree, queue = e.edge(rpc, 0x1c5e), e.edge(rpc, 0x1dea)
        require(e.edge(rpc, 0x194f) == systems and e.edge(rpc, 0x1bad) == receipt and
                e.edge(tree, 0x56) == e.edge(mapping, 0x95) and
                e.edge(queue, 0x4d) == e.edge(mapping, 0xb9), 'nested collection cleanup')
        rows = e.edge(0x2a26d40, 0xcbb)
        require(e.edge(0x2a26d40, 0x71b) == systems and e.edge(0x2a26d40, 0xadd) == receipt and
                e.edge(rows, 0x2d) == receipt, 'receipt vector destructor')
        for lhs, rhs, tok, dest, reason, diff1, diff2 in [
                (0x5c4, 0x25cc, 'BTreeMap', tree, 'tree release', True, True),
                (0x5d0, 0x25db, 'VecDeque', queue, 'row release', False, False),
                (0x5f0, 0x2601, 'SystemTxWire', systems, 'array system release', False, True),
                (0x68b, 0xe6f, 'BlockBodyWire', block_body, 'HyperEvm block body', True, True),
                (0x728, 0x2c9c, 'ReadPrecompileInput', mapping, 'precompile map', True, True),
                (0x737, 0x2cec, 'SystemTxWire', syswrap, 'system wrapper', False, True),
                (0x746, 0x2cf9, 'ReceiptWire', recwrap, 'receipt wrapper', False, True),
                (0x7a7, 0x21b3, 'EvmBlock', evmblock, 'HyperEvm block', False, False)]:
            self.bind('bin', lhs, tok, dest, reason, mismatch=diff1)
            self.bind('evm', rhs, tok, dest, reason, mismatch=diff2)
        self.bind('bin', 0x63e, 'ReceiptWire', receipt, 'array receipt element cleanup')
        self.bind('evm', 0x2632, 'ReceiptWire', rows, 'receipt vector release', mismatch=True)

        # This independent registration deliberately left the 696-byte
        # destructor unnamed. Require all six releases in one FDE.
        packet = ITEMS / 'RE-002-node115-harness-rematch-06'
        digest = 'd956fc505476cabb119ec7b70b13c66de5bc955174fccc0b638f7cededf8c7d6'
        rec = one((w for w in json.loads((packet / 'census.json').read_text(encoding="utf-8"))['records']
                   if w['source_body_sha256'] == digest and w['start'] == 0x18a49a0), 'drop template')
        raw = (packet / 'bodies.bin').read_bytes()[rec['source_offset']:rec['source_offset']+696]
        require(sha(raw) == digest, 'archive destructor source')
        hits = e.search(raw, [(r['offset'], r['kind'], r['addend']) for r in rec['relocations']])
        wants = {block_body, receipt, systems, recwrap, syswrap, mapping}
        archive = one((a for a in hits if wants <= e.calls(a)), 'archive destructor graph')
        for off, dest in ((0x2a, block_body), (0x4d, receipt), (0x84, systems),
                          (0x23e, recwrap), (0x290, syswrap), (0x29f, mapping)):
            require(e.edge(archive, off) == dest, 'compound release order')
        self.constraints['aggregate_drop'] = dict(compiler_hits=list(map(hex, hits)),
                                                   releases=list(map(hex, sorted(wants))))
        self.bind('evm', 0x2507, 'EvmArchiveBlock', archive,
                  'compound release matches six independently anchored drops', mismatch=True)
        result = self.qualifying('evm', 0x2c64, lambda a: e.xrefs(a)[3][2] == archive)
        require(e.edge(result, 3, 'jne') == archive, 'Result tail branch')
        self.bind('evm', 0x2c64, 'Result', result, 'Result release branches to compound destructor')


    def disambiguate(self, error):
        e = self.elf
        # Candidates must match the compiler body and the independent
        # diagnostic, error convention and GOT / vtable layout.
        groups = {}
        for off in (0xc7, 0x7d6):
            targets = set(self.candidates('evm', off))
            groups[hex(off)] = [p for p, (how, v) in e.dyn.items()
                                if how == 'relative' and v in targets and
                                e.sec['.got']['address'] <= p < e.sec['.got.plt']['address']]
        for k, off, label in [('evm', 0xc22, b'field identifier'),
                              ('evm', 0xd46, b'field identifier'),
                              ('evm', 0x127d, b'field identifier'),
                              ('bin', 0x433, b'option')]:
            body = self.section(k, off)
            def matches(va):
                def value(r):
                    pos, _, add = r
                    return va + pos + i32(e.read(va + pos, 4), 0) - add
                if value(body['refs'][-1]) != error:
                    return False
                slot = value(body['refs'][0]) + 24
                how, fmt = e.dyn.get(slot, (None, None))
                return how == 'relative' and fmt in e.fde and e.literal_user(fmt, label)
            groups[hex(off)] = [a for a in self.candidates(k, off) if matches(a)]
        field_vtable = e.edge(self.info, 0x141e, 'lea')
        fmt = e.dyn[field_vtable + 24]
        require(e.literal_user(fmt[1], b'field identifier'), 'field formatter')
        groups['field_vtable'] = [p - 24 for p, v in e.dyn.items() if v == fmt]
        free = e.unused(groups)
        # The two earlier complete MessagePack structs independently show
        # that the struct slot is immediately followed by the field slot.
        for a, x, y in [(self.system, 0xb9, 0x2e2), (self.receipt, 0xc0, 0x25e)]:
            require(e.edge(a, y) == e.edge(a, x) + 8, 'numeric slot pairing')
        numeric = one(free['0xc7'], 'numeric struct')
        key = one((p for p in free['0x7d6'] if p == numeric + 8), 'paired numeric key')
        for off, slot, label, token, delta in [
                (0xc7, numeric, b'struct EvmArchiveBlock', '___Visitor', 0x52),
                (0x7d6, key, b'field identifier', '___FieldVisitor', 0x4e)]:
            callee = e.dyn[slot][1]
            visitor = e.edge(callee, delta)
            require(e.expected(visitor, label) and slot == e.slot(callee), 'numeric diagnostic')
            self.bind('evm', off, token, slot, 'unreferenced numeric slot pair and nested Expected')
        field_tables = set()
        for off, token in [(0xc22, 'visit_newtype_struct'), (0xd46, 'visit_map'),
                           (0x127d, 'visit_seq')]:
            va = one(free[hex(off)], 'field error')
            field_tables.add(e.expected(va, b'field identifier'))
            self.bind('evm', off, token, va, 'unreferenced matching field-identifier method')
        require(None not in field_tables and len(field_tables) == 1, 'one field error vtable')
        self.field_vtable = one(free['field_vtable'], 'content field vtable')
        option = one(free['0x433'], 'option visitor')
        self.bind('bin', 0x433, 'OptionVisitor', option, 'unreferenced matching option visitor')
        require(e.expected(option, b'option') == e.expected(0x26e5f50, b'option'),
                'system-sequence option error table')

    def data_bindings(self):
        e = self.elf
        # String pool layout: the unmerged keys directly precede the arity
        # message. The "receipts" key is in the fixed 8-byte constant pool.
        keys = [0x3f2, 0x2a7d, 0x2ad0, 0x29d1]
        label = b'struct EvmArchiveBlock with 5 elements'
        run = b''.join(self.literal('evm', off) for off in keys) + label
        cursor = one(e.positions(run), 'archive key run')
        for off in keys:
            self.bind('evm', off, '', cursor, 'contiguous keys before five-element diagnostic')
            cursor += len(self.literal('evm', off))
        # Fixed-width constants assembled into one cst pool by the linker.
        # Derive a neighbourhood from two independently placed cst16s,
        # before looking for the repeated 8- and 16-byte fragments.
        anchors = [one(e.positions(self.literal('evm', off), align=16), 'constant anchor')
                   for off in (0x138a, 0x1397)]
        for off in (0x138a, 0x1397, 0x13b6, 0x13c3, 0x1817):
            value = self.literal('evm', off)
            choices = list(e.positions(value, align=len(value)))
            key = one((x for x in choices if all(abs(x - v) < 65536 for v in anchors)), 'fixed pool')
            self.constraints[f'cst_{off:x}'] = list(map(hex, choices))
            self.bind('evm', off, '', key, 'aligned cst within 64 KiB of both independent anchors')
        msg = e.edge(self.info, 0x13b7, 'lea')
        require(e.holds(msg, self.literal('misc', 0xf06)), 'next-key message')
        self.bind('misc', 0xf06, '', msg, 'MapAccess diagnostic also used by parent')
        for k, obj in self.objects.items():
            for off, kind, _, sym in self.rows[k]:
                if sym in self.bound[k]:
                    continue
                sec = obj['sections'][sym]
                require(kind == 2, ('unbound code', k, hex(off)))
                if sec['category'] == 'literal':
                    value = self.literal(k, off)
                    addr = one(e.positions(value), ('pooled format', k, hex(off)))
                    self.bind(k, off, '', addr, 'unique complete format bytes')
                elif sec['category'] == 'switch':
                    table = e.switch(k, BASE[k], sym, obj, sec, self.raw[k])
                    self.bind(k, off, '.rodata.', table, 'unique complete PC32 switch section')
                else:
                    self.record(k, off, sec)

    def record(self, k, off, obj):
        e = self.elf
        require(obj['category'] == 'record', 'unexpected record')
        (where, kind, add, referent), = obj['refs']
        require(kind == 1 and add == 0 and where in (0, 24), 'R_X86_64_64 reference')
        payload = self.objects[k]['sections'][referent]
        raw = bytes.fromhex(obj['raw'])
        if where == 0:
            text = bytes.fromhex(payload['raw'])
            require(payload['category'] == 'literal' and len(text) == i32(raw, 8), 'literal length')
            if len(raw) == 24 and text.startswith(b'/'):
                require(text.startswith(b'/home/ubuntu/hl/code_Mainnet/z_vendor/'), 'path remap')
            def accepts(a):
                how, ptr = e.dyn.get(a, (None, None))
                return how == 'relative' and e.holds(ptr, text)
            candidates = [a for a in e.positions(raw, '.data.rel.ro', 8) if accepts(a)]
            basis = text.decode('ascii')
            if len(candidates) == 1:
                linked = candidates[0]
            else:
                # The same Location record often appears in several CGUs.
                # Bind against an earlier sibling's corresponding use.
                origin, pc = {
                    ('bin', 0x697): (0x267fd40, 0x21b),
                    ('evm', 0x64): (self.system, 0x54),
                    ('evm', 0x184): (self.system, 0x176),
                    ('evm', 0x1e05): (self.system, 0xfca),
                    ('evm', 0x2bb4): (self.system, 0x2211),
                    ('evm', 0x2c37): (self.system, 0x2291),
                    ('misc', 0xf0d): (self.info, 0x13be),
                    ('misc', 0x1058): (0x1fcfbe0, 0x1304),
                }[k, off]
                if k == 'misc':
                    require(e.edge(0x1fcfbe0, 0x1166, 'lea') == e.edge(self.info, 0x13be, 'lea'),
                            'shared serde Location cluster')
                linked = e.edge(origin, pc, 'lea')
                require(linked in candidates, 'sibling record')
                basis += f' at {origin:x}+{pc:x} ({len(candidates)} copies)'
        else:
            require('Expected3fmt' in referent and len(raw) == 32, 'Expected vtable')
            if off in (0x33, 0x156d):
                linked = e.edge(self.system, 0x1157, 'lea')
            elif off == 0x45:
                def is_ours(a):
                    return e.literal_user(a, b'struct variant FileSnapshotRequest::L4Snapshots')
                fmt = one((a for a in e.hits(payload) if is_ours(a)), 'L4Snapshots ::expecting')
                linked = one((p - 24 for p, v in e.dyn.items() if v == ('relative', fmt)), 'L4 vtable')
            elif off == 0x80a:
                linked = self.field_vtable
            else:
                linked = e.edge(self.info, {0xd8:0xe1, 0xeb0:0x126e, 0xfba:0x13e2}[off], 'lea')
            require(e.dyn[linked + 24][1] in e.hits(payload), 'Expected formatter code')
            basis = 'vtable and matched Expected formatter'
        require(e.read(linked, len(raw), '.data.rel.ro') == raw, 'record payload')
        how, pointer = e.dyn[linked + where]
        require(how == 'relative', 'record RELATIVE')
        self.bind(k, off, '', linked, basis)
        self.bound[k][self.symbol(k, off)].update(pointer=hex(pointer), pointer_offset=where)


    def ownership(self):
        e = self.elf
        require(e.edge(0x26985d0, 0x48) == BASE['evm'], 'storage caller')
        require(e.edge(self.info, 0x764) == e.edge(self.info, 0xa07) == BASE['misc'],
                'two FileSnapshotRequest content calls')
        tag = e.edge(self.info, 0x715)
        require(tag == e.edge(self.info, 0x9b4), 'paired tag decode')
        seed = e.edge(tag, 0x3ca)
        require(seed == e.edge(tag, 0x5e3), 'paired seed')
        choice = e.edge(seed, 0xc1)
        require(choice == e.edge(seed, 0xdd), 'paired tag visitor')
        table = e.edge(choice, 0xfe, 'lea')
        require(table == e.edge(seed, 0x9a, 'lea'), 'snapshot variants table')
        variants = []
        for offset, tag in [(0, b'referrerStates'), (16, b'l4Snapshots')]:
            t = table + offset
            mode, a = e.dyn[t]
            require(mode == 'relative' and e.holds(a, tag) and
                    e.read(t, 16, '.data.rel.ro') == struct.pack('<QQ', 0, len(tag)), 'snapshot variant')
            variants.append((hex(a), tag.decode()))
        self.constraints['snapshot'] = dict(visitor=hex(choice), variants=variants, table=hex(table))

    def relocate(self):
        output = {}
        for name, body in self.raw.items():
            fields = self.rows[name]
            require(set(self.bound[name]) == {s for _, _, _, s in fields}, 'residual symbols')
            out = bytearray(body)
            for off, kind, add, symbol in fields:
                address = int(self.bound[name][symbol]['destination'], 16)
                if kind == 9:
                    require(address in self.elf.dyn, 'unresolved GOT')
                struct.pack_into('<i', out, off, address + add - BASE[name] - off)
            output[name] = bytes(out)
        return output


def predict(image, sections, anchors, objects):
    """Caller supplies a redacted image. No target body hashes or operands here."""
    e = Blind(image, sections, anchors)
    p = Prediction(e, objects)
    p.common()
    p.info_decoder()
    p.archive_decoder()
    p.data_bindings()
    p.ownership()
    return p, p.relocate()


def unwinding(e, name, doc):
    a = BASE[name]
    at, size = e.fde[a]
    require(size == UNITS[name][1], 'function extent')
    cie, fde, lsda = [bytearray.fromhex(doc[x]) for x in ('cie', 'fde', 'lsda')]
    require(cie[9:14] == b'zPLR\x00' and cie[18:25] == b'\x9b\0\0\0\0\x1b\x1b', 'CIE encoding')
    require(fde[16] == 4 and i32(fde, 12) == size and not any(fde[8:12] + fde[17:21]), 'FDE operands')
    personality = one((p for p, v in e.dyn.items() if v == ('relative', 0x5cad7b0)), 'personality')
    def placed_cie(p):
        buf = bytearray(cie)
        struct.pack_into('<i', buf, 19, personality - p - 19)
        return buf
    c = one((p for p in e.positions(cie[:19], '.eh_frame')
             if e.read(p, len(cie), '.eh_frame') == placed_cie(p)), 'CIE placement')
    table = one(e.positions(lsda, '.gcc_except_table'), ('LSDA placement', name))
    struct.pack_into('<I', fde, 4, at + 4 - c)
    struct.pack_into('<i', fde, 8, a - at - 8)
    struct.pack_into('<i', fde, 17, table - at - 17)
    require(e.read(at, len(fde), '.eh_frame') == fde, 'complete placed FDE')
    require(e.read(table+1, len(lsda), '.gcc_except_table') != lsda, 'LSDA shift')
    return dict(cie=hex(c), personality=hex(personality), fde=hex(at), placed_fde=fde.hex(),
                lsda=hex(table), lsda_size=len(lsda), lsda_sha256=sha(lsda))


def controls(placed, target, surrounding, refs):
    """Run after the equality check. Include relocation bytes in the denominator."""
    require(placed != target[:-1] and placed != target[1:] and placed != surrounding[:-2]
            and placed != surrounding[2:], 'boundary control')
    bad = bytearray(placed)
    for j in range(len(bad)):
        bad[j] ^= 1
        require(bad != target, ('byte flip', j))
        bad[j] ^= 1
    for off, *_ in refs:
        old = i32(placed, off)
        struct.pack_into('<i', bad, off, old + 1)
        require(bad != target, ('binding shift', off))
        struct.pack_into('<i', bad, off, old)
    require(bad == target, 'undo controls')
    return dict(shifted_starts=2, truncations=2, low_bit_flips=len(target), shifted_bindings=len(refs))


def verify(target, plan, placed):
    results, pool = {}, bytearray()
    e = plan.elf
    for k, va in BASE.items():
        body = plan.raw[k]
        off = e.off('.text', va)
        actual = target[off:off + len(body)]
        rival = placed[k]
        diffs = [i for i, (u, v) in enumerate(zip(actual, rival)) if u != v]
        require(not diffs and actual == rival, ('mismatch after placement', k, list(map(hex, diffs[:16]))))
        rows = plan.rows[k]
        raw_equal = sum(u == v for u, v in zip(actual, body))
        checks = controls(rival, actual, target[off-1:off+len(body)+1], rows)
        frame = unwinding(e, k, plan.objects[k])
        results[k] = dict(start=hex(va), end=hex(va+len(body)), source=SOURCE[k], raw_sha256=sha(body),
                          raw_equal=raw_equal, length=len(body), placed_offset=len(pool),
                          placed_sha256=sha(rival), classes=dict(sorted(Counter(r[1] for r in rows).items())),
                          bindings=list(plan.bound[k].values()), residual_fields=[], controls=checks,
                          unwind=frame)
        pool += rival
        print(f'{k} {va:#x} {len(rows)} fields {raw_equal} -> {len(rival)}/{len(body)} equal '
              f'FDE {frame["fde"]} LSDA {frame["lsda"]} {frame["lsda_size"]} bytes')
        print(' ', sha(rival), 'controls', checks)
    return results, bytes(pool)


def negative_controls(plan, placed):
    """Try real alternatives and malformed compiler records, not just bit flips."""
    e = plan.elf
    # All alternatives are real #115 destinations. A plausible but wrong
    # helper must change the materialized caller, even when it differs only
    # in its own relocated operands, or the formatter table aliases another.
    alternatives = []
    def change(k, off, wrong, reason):
        symbol = plan.symbol(k, off)
        old = plan.bound[k][symbol]['destination']
        require(old != hex(wrong), 'control must be distinct')
        try:
            plan.bound[k][symbol]['destination'] = hex(wrong)
            other = plan.relocate()[k]
        finally:
            plan.bound[k][symbol]['destination'] = old
        diffs = [i for i, (x, y) in enumerate(zip(placed[k], other)) if x != y]
        require(diffs and all(any(pos <= i < pos + 4 and sym == symbol
                                  for pos, _, _, sym in plan.rows[k]) for i in diffs),
                'wrong alias not confined to affected fields')
        alternatives.append(dict(unit=k, first=hex(off), actual=old, alternative=hex(wrong),
                                 changed_bytes=len(diffs), reason=reason))

    for k, a, b in [('bin', 0x168, 0x1e9), ('evm', 0x8f4, 0xae2)]:
        for off, other in ((a, b), (b, a)):
            wrong = int(plan.bound[k][plan.symbol(k, other)]['destination'], 16)
            require(wrong in plan.candidates(k, off), 'not a real matching vector rival')
            change(k, off, wrong, 'receipt/system visitor swap')
    change('evm', 0x2507, 0x2781840, 'second full 696-byte cleanup template')
    change('misc', 0x709, 0x2009f00, 'newtype with another conversion')
    change('evm', 0x7d6, 0x64e4878, 'nonadjacent, also unreferenced numeric field slot')
    for off, wrong in [(0x13c3, 0x5ca790), (0x1817, 0x941178)]:
        require(e.holds(wrong, plan.literal('evm', off)), 'constant control')
        change('evm', off, wrong, 'identical constant outside the cst neighbourhood')
    alt = e.edge(plan.info, 0x141e, 'lea')
    require(e.read(alt, 32, '.data.rel.ro') == e.read(plan.field_vtable, 32, '.data.rel.ro')
            and e.dyn[alt+24] == e.dyn[plan.field_vtable+24], 'vtable alias')
    change('misc', 0x80a, alt, 'byte-identical parent vtable with same formatter')

    rejected = []
    def must_reject(label, op):
        try:
            op()
        except ValueError:
            rejected.append(label)
            return
        raise ValueError(('control passed', label))

    for k, doc in plan.objects.items():
        refs = plan.rows[k]
        duplicate = [refs[0], *refs]
        must_reject(k + ' overlapping fields', lambda: template(plan.raw[k], duplicate))
        invalid = [[refs[0][0], 1, refs[0][2], refs[0][3]], *refs[1:]]
        must_reject(k + ' wrong field kind', lambda: template(plan.raw[k], invalid))
        for name, index in [('lsda', 1), ('cie', 18), ('fde', 12)]:
            record = bytearray.fromhex(doc[name])
            record[index] ^= 1
            corrupt = {**doc, name: record.hex()}
            must_reject(k + ' corrupt ' + name, lambda: unwinding(e, k, corrupt))
    # Redirect the typed receipt witness to the system visitor. The
    # independent cleanup graph must now disagree about that field.
    caller, offset = 0x2677f20, 0x18d
    require(e.edge(caller, offset) == 0x2310540, 'receipt witness')
    saved = e.data
    corrupted = bytearray(saved)
    field = caller + offset + 1
    struct.pack_into('<i', corrupted, e.off('.text', field), 0x2327e80 - field - 4)
    original_witnesses = e.witness
    try:
        e.data = bytes(corrupted)
        e.witness = {}
        e.xrefs.cache_clear()
        check = Prediction(e, plan.objects)
        must_reject('redirected receipt witness', lambda: check.drops(0x196d300, 0x1a3cfa0, 0x18c9bc0))
    finally:
        e.data = saved
        e.witness = original_witnesses
        e.xrefs.cache_clear()
    print('Rejected', len(alternatives), 'real alternate bindings and', len(rejected),
          'malformed compiler, exception or witness inputs')
    return dict(alternatives=alternatives, malformed=rejected)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--nop-fill', action='store_true')
    ap.add_argument('--objects', type=Path, default=HERE / 'objects.json')
    args = ap.parse_args()
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(sha(raw) == SHA, 'node digest')
    sections, anchors = unwind_index(raw)
    sections = {s['name']: s for s in sections}
    print('RE-009 #3910 node #115', SHA)
    compiler = args.objects.read_bytes()
    objects = json.loads(compiler)
    print('Rust object extract', sha(compiler))
    # Hold out every byte of all three .text windows, even for disjoint xref
    # scans. Keep using this redacted image throughout candidate selection.
    holes = bytearray(raw)
    code = sections['.text']
    for k, va in BASE.items():
        begin = va - code['address'] + code['offset']
        size = UNITS[k][1]
        holes[begin:begin+size] = bytes([0x90 if args.nop_fill else 0xcc]) * size
    plan, predicted = predict(bytes(holes), sections, anchors, objects)
    del holes
    report, placed = verify(raw, plan, predicted)
    rejections = negative_controls(plan, predicted)
    result = dict(node115=SHA, objects_sha256=sha(compiler), windows=report, negative_controls=rejections,
                  witnesses=plan.elf.witness, disjoint_filters=plan.elf.filters,
                  switches=plan.elf.tables, constraints=plan.constraints, disjoint_uses=plan.elf.eliminations)
    for path, body in [('placed.bin', placed),
                       ('comparison.json', (json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n').encode())]:
        if args.write:
            (HERE / path).write_bytes(body)
        require((HERE / path).read_bytes() == body, f'drift in {path}')
        print(path, len(body), sha(body))
    print('PASS', sum(len(v) for v in plan.rows.values()), 'independently predicted fields,',
          len(placed), 'code bytes, no residual mask')


if __name__ == '__main__':
    main()
