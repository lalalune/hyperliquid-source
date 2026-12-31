#!/usr/bin/env python3
"""Static, digest-bound comparison of independently linked Rust vtables and slot bodies."""
# SPDX-License-Identifier: MIT
import argparse
import bisect
import collections
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone
import portability
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/data-windows/ob-vtable.json"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-001-node115-fde-component-ownership")]
import ownership
import byte_progress as bp

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, *why):
    if not ok:
        raise ValueError(" ".join(map(str, why)))


def one(values):
    values = sorted(set(values))
    check(len(values) == 1, "expected exactly one", values)
    return values[0]


class Image:
    def __init__(self, path=None):
        if path:
            self.data = path.read_bytes()
            elf = ELFFile(io.BytesIO(self.data))
            check(elf['e_machine'] == 'EM_X86_64' and elf['e_type'] == 'ET_DYN', path)
            self.sections = {s.name: (s['sh_addr'], s['sh_offset'], s['sh_size'])
                             for s in elf.iter_sections() if s['sh_flags'] & 2}
            self.names = collections.defaultdict(list)
            self.fde = {}
            syms = elf.get_section_by_name('.symtab')
            for s in syms.iter_symbols():
                if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                    va = s['st_value']
                    self.names[va].append(s.name)
                    self.fde[va] = va + s['st_size']
            self.pc = {}
            for r in elf.get_section_by_name('.rela.text').iter_relocations():
                self.pc[r['r_offset']] = (r['r_info_type'], r['r_addend'],
                                          syms.get_symbol(r['r_info_sym'])['st_value'])
        else:
            self.data = ownership.TARGET.read_bytes()
            check(sha(self.data) == TARGET, "wrong node")
            self.sections = ownership.Image(self.data).sections
            self.fde = dict(ownership.load_fdes(self.data))
        self.dyn = {}
        _, off, size = self.sections['.rela.dyn']
        for va, info, addend in struct.iter_unpack('<QQq', self.data[off:off+size]):
            check(va not in self.dyn, "duplicate relocation", hex(va))
            self.dyn[va] = (info & 0xffffffff, addend)
        self.tables = collections.defaultdict(list)
        if path:
            for p, (kind, value) in self.dyn.items():
                if kind == 8 and self.inside(p-24, '.data.rel.ro'):
                    self.tables[value].append(p-24)

    def inside(self, va, section):
        base, _, size = self.sections[section]
        return base <= va < base + size

    def read(self, va, n):
        for base, off, size in self.sections.values():
            if base <= va and va + n <= base + size:
                pos = off + va - base
                return self.data[pos:pos+n]
        raise ValueError(f'unmapped {va:#x}/{n}')

    def word(self, va):
        return struct.unpack('<Q', self.read(va, 8))[0]

    def relative(self, va):
        check(va in self.dyn and self.dyn[va][0] == 8 and self.word(va) == 0,
              "expected zero RELATIVE", hex(va))
        return self.dyn[va][1]

    def code(self, fn):
        check(fn in self.fde, "missing complete body", hex(fn))
        return self.read(fn, self.fde[fn] - fn)

    def relocations(self, fn):
        return [dict(offset=p-fn, kind=self.pc[p][0], addend=self.pc[p][1])
                for p in range(fn, self.fde[fn]) if p in self.pc]

    def data_fields(self, va, n):
        check(va % 8 == 0 and self.inside(va, '.data.rel.ro')
              and self.inside(va+n-1, '.data.rel.ro'), "vtable section", hex(va))
        return {i: self.relative(va+i) for i in range(-7, n) if va+i in self.dyn}

    def resolve(self, fn, r):
        """Resolve the actual four-byte instruction operand, including GOT loads."""
        pos, kind = fn + r['offset'], r['kind']
        dest = pos + 4 + struct.unpack('<i', self.read(pos, 4))[0]
        check(kind in (2, 4, 9), "unknown PC relocation", r)
        if kind == 9:
            check(self.inside(dest, '.got'), 'bad GOT', hex(dest))
            dest = self.relative(dest)
        if hasattr(self, 'pc'):
            check(dest == self.pc[pos][2] + r['addend'] + 4,
                  "linked destination differs from emitted relocation", hex(pos), hex(dest))
        return dest

    def slots(self, trait, ty):
        """Use the compiler's v0 symbol AND its address-taken RELATIVE slot."""
        depth = ty.count('&')
        parts = re.findall(r'\w+', ty)
        names = [str(len(p)) + p for p in parts]
        for va, symbols in self.names.items():
            if not self.tables.get(va):
                continue
            for sym in symbols:
                if '8ob_slots' not in sym or trait + '3fmt' not in sym:
                    continue
                if trait == 'Expected':
                    if '8visitors' + names[0] + 'Nt' not in sym:
                        continue
                elif depth:
                    if '3fmt' + depth*'R' + ('I' if len(parts) > 1 else '') + 'Nt' not in sym:
                        continue
                    if '8ob_slots' + names[0] + ('Nt' if len(parts) > 1 else 'NtB') not in sym:
                        continue
                elif '3fmtR' in sym:
                    continue
                if not all(part in sym for part in names):
                    continue
                if ty.startswith('Option') and ('8separate' in sym) != ('separate' in ty):
                    continue
                for addr in self.tables[va]:
                    yield addr, sym


def xrefs(node, scope):
    """Prefilter RIP-relative LEAs and require an actual decoded FDE instruction."""
    starts = sorted(node.fde)
    base, off, n = node.sections['.text']
    refs = collections.defaultdict(list)
    for hit in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', node.data[off:off+n]):
        va = base + hit.start()
        dest = va + 7 + struct.unpack_from('<i', node.data, off+hit.start()+3)[0]
        if dest not in scope:
            continue
        fn = starts[bisect.bisect_right(starts, va)-1]
        if not fn <= va < node.fde[fn]:
            continue
        if any(pc == va and size == 7 and op == 'lea' and 'rip' in args
               for pc, size, op, args in CS.disasm_lite(node.code(fn), fn)):
            refs[dest].append(dict(user_fde=hex(fn), instruction=hex(va)))
    check(refs.keys() == scope, 'missing LEAs', scope - refs.keys())
    return refs


def table(node, va, src, addr, n=32):
    check(n in (32, 48), "invalid vtable extent", n)
    t, s = node.data_fields(va, n), src.data_fields(addr, n)
    expect = set(range(24, n, 8)) | ({0} if 0 in s else set())
    check(t.keys() == s.keys() == expect, 'wrong slot shape', hex(va), hex(addr), t, s)
    rel = [dict(offset=i, kind=8, width=8, addend=t[i]) for i in t]
    raw = src.read(addr, n)
    target = node.read(va, n)
    score = bp.compare_data(raw, target, rel, {va+i: node.dyn[va+i] for i in t}, va)
    check(score['raw_equal'], 'header mismatch', hex(va), hex(addr), raw.hex(), target.hex())
    return dict(address=hex(va), compiler_address=hex(addr), node_sha256=sha(target),
                source_sha256=sha(raw), relocations=rel, source_slots={i: hex(s[i]) for i in s},
                comparison=score)


def allocator_tls(src):
    elf = ELFFile(io.BytesIO(src.data))
    sym = elf.get_section_by_name(".symtab")
    tls = one((s['st_value'], s['st_size']) for s in sym.iter_symbols()
              if s['st_info']['type'] == 'STT_TLS' and s['st_size'] == 2632)
    offset, size = tls
    return elf.get_section_by_name(".tdata").data()[offset:offset+size]


def method(node, fn, src, sym, required=True):
    raw, target = src.code(sym), node.code(fn)
    rel = src.relocations(sym)
    row = dict(address=hex(fn), compiler_address=hex(sym), symbols=sorted(src.names[sym]),
               node_size=len(target), source_size=len(raw), node_sha256=sha(target),
               source_sha256=sha(raw), operands=rel)
    if len(raw) == len(target):
        # Both linked images already contain LE immediates. Keep this
        # difference visible, never call it a fresh IE-to-LE relaxation.
        allowed = [r for r in rel if r["kind"] != 22]
        row['comparison'] = bp.compare(raw, target, allowed)
        if len(allowed) != len(rel):
            check(row["symbols"] == ["_rjem_sdallocx"], 'unexpected TLS edge')
            tls = one(r["offset"] for r in rel if r["kind"] == 22)
            prior = HERE.parent / 'RE-002-node115-jemalloc-source-link/linked-code.bin'
            excerpt = prior.read_bytes()[84307:84307+165]
            check(excerpt == target and fn == 0x635de30, 'allocator source link')
            row["allocator_source_link"] = dict(
                window="node115-native-w3-tls-0320", raw_equal=True, digest=sha(excerpt))
            row["tls"] = {}
            initializer = allocator_tls(src)
            for image, name, code in [(src, "source", raw), (node, "node", target)]:
                elf = ELFFile(io.BytesIO(image.data))
                segment, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
                data = elf.get_section_by_name(".tdata").data()
                offset = data.rfind(initializer)
                check(offset >= 0 and data.count(initializer) == 1, 'TLS initializer')
                check(code[tls-3:tls] == bytes.fromhex("49c7c0"), 'TLS opcode')
                disp = struct.unpack_from("<i", code, tls)[0]
                check(disp == offset - segment["p_memsz"], 'TLS base')
                row["tls"][name] = dict(offset=offset, memsz=segment["p_memsz"], immediate=disp)
            diffs = row["comparison"]["non_relocation_difference_offsets"]
            check(diffs and set(diffs) <= set(range(tls, tls+4)), "unexpected TLS diff", diffs)
    if required:
        check(row.get('comparison', {}).get('relocation_qualified'),
              "method bytes", hex(fn), hex(sym), row['symbols'], len(raw), len(target))
    return row


def operands(image, fn, rel):
    """Cross-check every emitted relocation against real operand boundaries."""
    insns = list(CS.disasm(image.code(fn), fn))
    check(insns[-1].address + insns[-1].size == image.fde[fn], 'undecoded body', hex(fn))
    fields = set()
    for ins in insns:
        if ins.disp_size == 4 and 'rip' in ins.op_str:
            fields.add(ins.address + ins.disp_offset - fn)
        if ins.imm_size == 4 and ins.mnemonic in ('call', 'jmp'):
            fields.add(ins.address + ins.imm_offset - fn)
    check({r['offset'] for r in rel} <= fields, 'non-PC mask', hex(fn))
    return [image.resolve(fn, r) for r in rel]


FIELDS = {
    'BookOrder': 'prev_key next_key is_position_tpsl resting_sz orig_sz priority_rate user tif core oid',
    'OrderCore': 'timestamp sz reduce_only relationships description cloid builder side limit_px',
    'Level': 'first_key last_key priority_key_to_order_key priority_deque zero_region_front summary',
    'PriorityDequeEntry': 'time key',
    'PriorityKey': 'priority_rate oid',
    'UserState': 'book_order_keys reduce_only_oids untriggered_orders',
    'UserCloidTracker': 'oid_to_cloid cloid_to_oid',
}


def spellings(trait, ty):
    name = ty.lstrip('&').split('<')[0]
    if trait == "Expected":
        return ["struct " + ty]
    if name == 'VecDeque':
        return ["[", "]"]
    if name == 'UntriggeredOrder':
        return ["Static", "(", "Trailing", "(", "(\n", "(\n", ",\n", ")"]
    if name in FIELDS:
        return [name] + FIELDS[name].split() + [" }", "}"]
    return [name, "(", "(\n", ",\n", ")"]


def text_at(img, addr, label):
    check(img.inside(addr, '.rodata') and img.read(addr, len(label)) == label.encode(),
          "wrong literal", hex(addr), repr(label), repr(img.read(addr, len(label))))


def same_spelling(node, fn, src, sym, dest, expected):
    refs = [(x, y) for x, y in dest if node.inside(x, '.rodata')]
    check(len(refs) == len(expected), 'literal count', hex(fn), refs, expected)
    for (x, y), label in zip(refs, expected):
        text_at(node, x, label)
        text_at(src, y, label)
    if len(expected) == 1:
        for image, start in ((node, fn), (src, sym)):
            check(any(i.mnemonic == "mov" and i.op_str.startswith('edx, ')
                      and i.operands[1].imm == len(expected[0])
                      for i in CS.disasm(image.code(start), start)),
                  'Expected length mismatch', expected)


def qualified(row):
    return row.get("comparison", {}).get("relocation_qualified", False)


def pairs(node, fn, src, sym, row):
    x = operands(node, fn, row['operands'])
    y = operands(src, sym, row['operands'])
    for r, a, b in zip(row['operands'], x, y):
        r.update(node=hex(a), source=hex(b))
    return list(zip(x, y))


def mapped(node, fn, src, sym, alt):
    """Always keep the actual primary result when testing a second build."""
    row = method(node, fn, src, sym, False)
    if qualified(row):
        return row, src, sym
    if any('5L1Map' in name and '5Debug3fmt' in name for name in src.names[sym]):
        new = one(a for a, names in alt.names.items() if set(names) & set(src.names[sym]))
        extra = method(node, fn, alt, new)
        row['lower_import_limit'] = extra
        return row, alt, new
    return row, src, sym


def market_path(node, fn, src, sym, alt, ty):
    """Follow the typed quantity's &str fat pointer, even across an L1Map."""
    label = ty.split('<')[1][:-1]
    steps = {
        'OrderCore': ['price'],
        'Level': ['summary', 'size'],
        'BookOrder': ['size'],
        'UntriggeredOrder': ['trailing', 'core', 'price'],
        'UserState': ['map', 'untriggered', 'trailing', 'core', 'price'],
    }[ty.lstrip('&').split('<')[0]]
    primary = src
    path = []
    for step in steps + ['market']:
        row, used, new = mapped(node, fn, src, sym, alt)
        if used is alt and src is not alt:
            src, sym = used, new
            row = row['lower_import_limit']
        check(qualified(row), "missing market edge", hex(fn), step)
        edges = pairs(node, fn, src, sym, row)
        path.append(dict(method=hex(fn), compiler_method=hex(sym), step=step,
                         profile="map" if src is alt else "main"))
        d = [(x, y) for x, y in edges if node.inside(x, '.data.rel.ro')]
        if step == 'market':
            va, addr = one((x, y) for x, y in d if node.word(x+8) == 4)
            for image, p in [(node, va), (src, addr)]:
                check(image.word(p+8) == len(label), "market length")
                text_at(image, image.relative(p), label)
            path[-1].update(descriptor=hex(va), compiler_descriptor=hex(addr), value=label)
        elif step == 'trailing':
            fn, sym = one((x, y) for x, y in edges if node.inside(x, '.text')
                          and any('17TrailingStopOrder' in name for name in src.names[y]))
        else:
            def role(p):
                token = dict(price='2Px', size='2Sz', summary='12LevelSummary',
                             core='9OrderCore', untriggered='16UntriggeredOrder', map='5L1Map')[step]
                return any(token in name and 'Debug3fmt' in name
                           and (step != 'size' or '6Option' not in name)
                           for name in src.names[src.relative(p+24)])
            va, addr = one((x, y) for x, y in d if y+24 in src.dyn and role(y))
            table(node, va, src, addr)
            path[-1].update(vtable=hex(va), compiler_vtable=hex(addr))
            fn, sym = node.relative(va+24), src.relative(addr+24)
            if step == 'untriggered':
                # The alternate map's value slot preserves the v0 type identity.
                # Continue with the same exact symbol in the primary image.
                named = set(src.names[sym])
                sym = one(a for a, names in primary.names.items() if named & set(names))
                src = primary
    return path


class Review:
    def __init__(self, node, src, alt):
        self.node, self.src, self.alt = node, src, alt
        self.bodies = {}
        self.nested = {}
        self.callees = {}

    def child(self, fn, sym):
        key = f"{fn:x}:{sym:x}"
        if key not in self.callees:
            row, _, _ = mapped(self.node, fn, self.src, sym, self.alt)
            if not qualified(row) and 'lower_import_limit' not in row:
                if fn == 0x635de30:
                    check(row['allocator_source_link']['raw_equal'], 'allocator unresolved')
                else:
                    # Independent, already linked public IndexMap drop probes.
                    # These are cross-checks only. Keep our own extent failures.
                    offsets = {0x2776be0: 6404, 0x4de8a80: 22240}
                    check(fn in offsets and any("drop_in_place" in n and "6SeqMap" in n
                                                for n in self.src.names[sym]),
                          "unexpected child mismatch", key)
                    prior = HERE.parent/'RE-002-node115-indexmap-drop-link/linked-code.bin'
                    excerpt = prior.read_bytes()[offsets[fn]:offsets[fn]+172]
                    check(excerpt == self.node.code(fn), 'IndexMap link mismatch', key)
                    row['indexmap_source_link'] = dict(
                        window=f'node115-w20-vendored-deps-{fn:x}', raw_equal=True,
                        digest=sha(excerpt), offset=offsets[fn])
            self.callees[key] = row
        return key

    def nested_table(self, va, addr):
        key = f"{va:x}:{addr:x}"
        if key not in self.nested:
            n = 48 if va == 0x64078f8 else 32  # fmt::Write has three methods
            row = table(self.node, va, self.src, addr, n)
            fields = self.src.data_fields(addr, n)
            row['checked_bodies'] = {i: self.child(self.node.relative(va+i), s)
                                     for i, s in fields.items()}
            self.nested[key] = row
        return key

    def body(self, fn, sym, trait, ty, drop):
        key = f"{fn:x}:{sym:x}"
        if key in self.bodies:
            return key
        row = method(self.node, fn, self.src, sym)
        edges = pairs(self.node, fn, self.src, sym, row)
        if drop:
            check(all('drop_in_place' in n for n in row['symbols']), "unexpected drop", key)
            expected = []
        else:
            expected = spellings(trait, ty)
            if '<Spot>' in ty or '<Perp>' in ty:
                row['market'] = market_path(self.node, fn, self.src, sym, self.alt, ty)
        same_spelling(self.node, fn, self.src, sym, edges, expected)
        labels = iter(expected)
        for r, (d, m) in zip(row['operands'], edges):
            if self.node.inside(d, '.rodata'):
                r['literal'] = next(labels)
            elif self.node.inside(d, '.data.rel.ro'):
                r['table'] = self.nested_table(d, m)
            else:
                check(self.node.inside(d, '.text'), "untyped destination", key, d)
                r['callee'] = self.child(d, m)
        self.bodies[key] = row
        return key

    def scoped(self, item, refs):
        va = int(item['address'], 16)
        ty, trait = item['type'], item['trait']
        options = sorted(self.src.slots(trait, ty))
        check(len(options), 'no compiled vtable', ty)
        addr, symbol = options[0]
        row = table(self.node, va, self.src, addr)
        row.update(item, symbol=symbol, users=refs[va])
        row['checked_bodies'] = {i: self.body(self.node.relative(va+i), s, trait, ty, i == 0)
                                 for i, s in self.src.data_fields(addr, 32).items()}
        return row


TIF = ['Alo', 'Ioc', 'Gtc', 'FrontendMarket', 'LiquidationMarket']


def tif_array(image, lengths, pointers, names):
    check(image.inside(lengths, '.rodata'), 'Tif length section')
    check(image.data_fields(pointers, 40).keys() == set(range(0, 40, 8)), 'Tif slots')
    for i, label in enumerate(names):
        check(image.word(lengths+8*i) == len(label), "Tif length", hex(lengths))
        text_at(image, image.relative(pointers+8*i), label)


def tif(review, va, separate):
    """Resolve the four Option<Tif> users independently, without registering them."""
    node, src = review.node, review.src
    ty = 'Option<separate::Tif>' if separate else 'Option<Tif>'
    addr, sym = one(src.slots('Debug', ty))
    row = table(node, va, src, addr)
    fn, m = node.relative(va+24), src.relative(addr+24)
    row['method'] = method(node, fn, src, m)
    edges = pairs(node, fn, src, m, row['method'])
    row['compiler_type'] = ty
    for img, f in [(node, fn), (src, m)]:
        check(any(i.mnemonic == 'cmp' and i.op_str.endswith(', 5')
                  for i in CS.disasm(img.code(f), f)), 'Tif sentinel', hex(f))
    if separate:
        same_spelling(node, fn, src, m, edges, ['None', 'Some', '(', '(\n', ',\n', ')'])
        fn, m = one((x,y) for x,y in edges if node.inside(x,'.text'))
        row['helper'] = method(node, fn, src, m, False)
        if not qualified(row['helper']):
            # A relative lookup table uses signed i32 entries in rodata.
            # Verify its contents, then test the other emitted &Tif symbol.
            l, p = operands(src, m, row['helper']['operands'])
            check(src.inside(p, '.rodata'), 'expected signed relative Tif array')
            for i, label in enumerate(TIF):
                check(src.word(l+8*i) == len(label), 'Tif relative length')
                text_at(src, p+struct.unpack('<i', src.read(p+4*i,4))[0], label)
            m = one(a for a, names in src.names.items()
                    if any('3fmtR' in n and '8ob_slots3TifNt' in n for n in names))
            row['other_emitted_helper'] = method(node, fn, src, m)
            refs = pairs(node, fn, src, m, row['other_emitted_helper'])
        else:
            refs = pairs(node, fn, src, m, row['helper'])
    else:
        refs = [(x,y) for x,y in edges if node.inside(x,'.data.rel.ro')
                or (node.inside(x,'.rodata') and node.word(x) == 3)]
        check(refs[:2] == refs[2:], 'Tif pretty vs compact')
        same_spelling(node, fn, src, m, [e for e in edges if e not in refs],
                      ['None', 'Some', '(', '(\n', ',\n', ')'])
        refs = refs[:2]
    (lengths, our_lengths), (pointers, our_pointers) = refs
    tif_array(node, lengths, pointers, TIF)
    tif_array(src, our_lengths, our_pointers, TIF)
    row['names'] = TIF
    row['lengths'] = hex(lengths)
    row['pointers'] = hex(pointers)
    return row


def corrupt(raw, pos):
    return raw[:pos] + bytes([raw[pos] ^ 1]) + raw[pos+1:]


def controls(review, rows):
    """Count rejections. All mutations are in memory and isolated from evidence."""
    node, src = review.node, review.src
    rejected = collections.Counter()

    def reject(test, name):
        try:
            test()
        except ValueError:
            rejected[name] += 1
            return
        raise ValueError("unexpected successful mutation: " + name)

    for row in rows:
        v = int(row['address'], 16)
        a = int(row['compiler_address'], 16)
        raw, target = src.read(a, 32), node.read(v, 32)
        rel = row['relocations']
        actual = {v+r['offset']: (8, r['addend']) for r in rel}
        for i in range(len(raw)):
            try:
                score = bp.compare_data(corrupt(raw, i), target, rel, actual, v)
            except ValueError:
                rejected['nonzero_relative_byte'] += 1
            else:
                check(not score['relocation_qualified'], "corrupt data accepted", v, i)
                rejected['non_relocation_data_byte'] += 1
        for i, r in enumerate(rel):
            omitted = rel[:i] + rel[i+1:]
            wrong = omitted + [dict(r, addend=r['addend']+1)]
            reject(lambda: bp.compare_data(raw, target, omitted, actual, v), "omitted_slot")
            reject(lambda: bp.compare_data(raw, target, wrong, actual, v), "wrong_addend")
        reject(lambda: table(node, v, src, a, 24), "short_header")
    for r in review.bodies.values():
        fn, m = int(r['address'], 16), int(r['compiler_address'], 16)
        raw, target = src.code(m), node.code(fn)
        rel = r['operands']
        masked = {i for q in rel for i in range(q['offset'], q['offset']+4)}
        for i in range(len(raw)):
            if i in masked:
                continue
            check(not bp.compare(corrupt(raw, i), target, rel)['relocation_qualified'],
                  "undetected code mutation", hex(fn), i)
            rejected['non_relocation_code_byte'] += 1
        reject(lambda: operands(node, fn, [dict(rel[0], offset=0)]), "opcode_mask")
    # The same-shape wrong market passes the mechanical byte check.
    a, _ = min(src.slots('Debug', '&Level<Spot>'))
    fn, sym = node.relative(0x6433300+24), src.relative(a+24)
    method(node, fn, src, sym)
    reject(lambda: market_path(node, fn, src, sym, review.alt, '&Level<Spot>'),
           'swapped_market')
    p, _ = one(src.slots('Expected', 'TwapState'))
    fn, sym = node.relative(0x6425270+24), src.relative(p+24)
    row = method(node, fn, src, sym)
    edges = pairs(node, fn, src, sym, row)
    reject(lambda: same_spelling(node, fn, src, sym, edges, ['struct TwapState']),
           'same_length_wrong_visitor')
    reject(lambda: tif_array(node, 0x5f2648, 0x6433d50, [TIF[1], TIF[0], *TIF[2:]]),
           'swapped_tif_variants')
    return dict(rejected)


def already_registered(rows):
    """The exclusion list applies only to publication, never to reconstruction."""
    by_address = {r['address']: r for r in rows}
    with (HERE/'already-registered.tsv').open() as stream:
        existing = list(csv.DictReader(stream, delimiter='\t'))
    ids = {r['data_window'] for r in existing}
    check(len(ids) == len(existing), 'duplicate prior registration id')
    excluded = {}
    for r in existing:
        va = int(r['address'], 16)
        check(va not in excluded and hex(va) in by_address, 'invalid prior address', hex(va))
        row = by_address[hex(va)]
        check(r['component'] == 'orderbook' and r['dependency'] == row['dependency']
              and int(r['size']) == 32, 'changed prior geometry or owner', hex(va))
        excluded[va] = [r['data_window'], r['component'],
                        None if r['dependency'] == '-' else r['dependency'], 32]
    return excluded


def shard(rows):
    excluded = already_registered(rows)
    items = []
    for i, row in enumerate(rows):
        v = row['address']
        if int(v, 16) in excluded:
            continue
        item = {
            'id': 'node115-ob-vtable-' + v[2:], 'target': 'node115', 'component': 'orderbook',
            'label': f"{row['trait']} vtable for {row['type']} at {v}",
            'section': '.data.rel.ro', 'address': int(v, 16), 'size': 32,
            'target_body_sha256': row['node_sha256'],
            'source': dict(path=REL+'/vtables.bin', encoding='binary', length=32,
                           offset=row['source_offset'], body_sha256=row['source_sha256']),
            'source_kind': 'rustc 1.95.0 linked Rust trait object from ' + REL + '/main.rs',
            'boundary_basis': 'Complete drop, size, alignment and one ' + row['trait']
                              + '::fmt slot. Rebuilt RELATIVE fields and decoded LEA users.',
            'evidence': REL+'/records.json',
            'relocations': dict(path=REL+'/records.json', pointer=['vtables', i, 'relocations']),
        }
        if row['dependency'] != '-':
            item['dependency'] = row['dependency']
        items.append(item)
    check(len(items) + len(excluded) == len(rows), 'registration partition')
    print('registration', len(items), 'new,', len(excluded), 'already registered')
    return dict(schema_version=1, windows=[], data_windows=items)


def check_registry(node, doc):
    """Check the live registry and direct inventory independently of the frozen scope."""
    code = bp.load_registry(ROOT)['windows']
    methods = {r['start']: r for r in code if r['target'] == 'node115'
               and r.get('comparison_mode') != 'extent-mismatch'}
    data = bp.load_registry(ROOT, 'research/data-windows.json')['data_windows']
    prior = [r for r in data if r['target'] == 'node115'
             and r['evidence'] != REL + '/records.json']
    intervals = sorted((r['address'], r['address'] + r['size']) for r in prior)
    selected = {int(r['address'], 16) for r in doc['vtables']}
    existing = {r['address']: [r['id'], r['component'], r.get('dependency'), r['size']]
                for r in prior if r['address'] in selected}
    direct = HERE.parent / 'RE-006-i3915-orderbook-data-inventory/data.tsv'
    with direct.open() as f:
        entries = [x for x in csv.DictReader(f, delimiter='\t') if x['kind'] == 'vtable']
    check_live(node, doc, methods, intervals, entries, existing)


def check_live(node, doc, methods, intervals, entries, existing):
    rows = doc['vtables']
    excluded = already_registered(rows)
    check(existing == excluded, 'existing vtable registry identity differs')
    check(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])),
          'overlapping baseline intervals')
    slots = {int(r['address'], 16) for tag in ('slot_methods', 'child_bodies')
             for r in doc[tag].values()}
    for t in doc['tif']:
        slots.add(int(t['method']['address'], 16))
        if 'helper' in t:
            slots.add(int(t['helper']['address'], 16))
    for fn in slots:
        check(fn in methods and methods[fn]['end'] == node.fde[fn],
              'missing or changed method/child extent', hex(fn))
    print('all slot, child and Tif method extents', len(slots))
    starts = [start for start, end in intervals]

    def open_window(v, size):
        i = bisect.bisect_left(starts, v+size)
        return not i or intervals[i-1][1] <= v

    scope = {int(r['address'], 16) for r in rows}
    for row in rows:
        v = int(row['address'], 16)
        if v in excluded:
            k = bisect.bisect_left(starts, v)
            check(k < len(starts) and tuple(intervals[k]) == (v, v + 32),
                  'expected complete prior interval', hex(v))
        else:
            check(open_window(v, 32), 'existing data overlap', hex(v))
        fn = node.relative(v+24)
        w = methods[fn]
        check((w['id'], w['component'], w.get('dependency', '-'), w['end']) ==
              (row['method_window'], 'orderbook', row['dependency'], node.fde[fn]),
              'changed method ownership or extent', hex(fn))
    census = collections.Counter()
    for entry in entries:
        v = int(entry['address'], 16)
        pointers = [int(x, 16) for x in entry['methods'].split(',')]
        n = 24+8*len(pointers)
        slots = {24+i*8: dest for i, dest in enumerate(pointers)}
        if int(entry['drop'], 16):
            slots[0] = int(entry['drop'], 16)
        check(node.data_fields(v,n) == slots, 'direct slot list', hex(v))
        check(node.word(v+8) == int(entry['size']) and node.word(v+16) == int(entry['align']),
              'direct geometry', hex(v))
        for fn in slots.values():
            check(fn in methods and methods[fn]['end'] == node.fde[fn], 'slot extent', hex(fn))
        census['direct'] += 1
        census['function_slots'] += len(slots)
        if not open_window(v,n):
            census['prior_overlap'] += 1
        elif v in scope:
            census['newly_rebuilt'] += 1
        else:
            census['remaining_' + methods[pointers[0]]['component']] += 1
    print('live direct inventory', dict(census))
    print('scope', len(rows), 'owner and interval checks passed')


def summary(rows, review):
    methods = {r['address']: r for r in review.bodies.values()}
    controls = {'scope': bp.summarize([r['comparison'] for r in rows]),
                'slot_bodies': bp.summarize([r['comparison'] for r in methods.values()]),
                'direct_tables': sum(int(r['direct']) for r in rows),
                'dependencies': sum(r['dependency'] != '-' for r in rows),
                'lea_references': sum(len(r['users']) for r in rows),
                'function_slots': sum(len(r['relocations']) for r in rows),
                'method_operands': sum(len(r['operands']) for r in methods.values()),
                'nested_pairs': len(review.nested),
                'child_pairs': len(review.callees),
                'child_default': sum(qualified(r) for r in review.callees.values()),
                'child_other_profile': sum('lower_import_limit' in r for r in review.callees.values())}
    return controls


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--registry', action='store_true')
    parser.add_argument('--report', type=Path, help='save full current raw report separately')
    args = parser.parse_args()
    node = Image()
    src = Image(args.build / 'main.elf')
    alt = Image(args.build / 'map.elf')
    with (HERE/'scope.tsv').open() as f:
        scope = list(csv.DictReader(f, delimiter='\t'))
    addresses = [int(item['address'],16) for item in scope]
    check(len(scope) == 55 and all(a+32 <= b for a,b in zip(addresses, addresses[1:])),
          "scope changed")
    refs = xrefs(node, set(addresses))
    review = Review(node, src, alt)
    rows = []
    blob = bytearray()
    for item in scope:
        row = review.scoped(item, refs)
        row['source_offset'] = len(blob)
        blob += src.read(int(row['compiler_address'],16), 32)
        rows.append(row)
    cases = [tif(review, v, sep) for v, sep in [(0x64336c8,False), (0x64a39d8,False),
                                               (0x642da20,True), (0x64a1bd8,True)]]
    stats = summary(rows, review)
    negative = controls(review, rows)
    print('target', TARGET)
    print('summary', json.dumps(stats, sort_keys=True))
    print('controls', json.dumps(negative, sort_keys=True))
    print('Tif support only', [r['address'] for r in cases])
    doc = dict(issue=3915, task='RE-006', target_sha256=TARGET, summary=stats,
               controls=negative, vtables=rows, slot_methods=review.bodies,
               nested_tables=review.nested, child_bodies=review.callees, tif=cases)
    report = (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()
    portability.check_report(HERE, report, src, alt, args.write)
    if args.report:
        check(not args.report.resolve().is_relative_to(HERE), 'report must be outside packet')
        args.report.write_bytes(report)
    outputs = {
        HERE/'vtables.bin': bytes(blob),
        SHARD: (json.dumps(shard(rows), indent=1, sort_keys=True)+'\n').encode(),
    }
    for p, data in outputs.items():
        if args.write:
            p.write_bytes(data)
        check(p.read_bytes() == data, 'replay differs', p)
        print(sha(data), p.relative_to(ROOT))
    if args.registry:
        check_registry(node, doc)


if __name__ == '__main__':
    main()
