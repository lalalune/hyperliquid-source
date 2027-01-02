# SPDX-License-Identifier: MIT
"""Compare three info-api functions of node #115 with their Rust rebuilds. Static only.

verify.py               check the stored bodies and records against the target
verify.py BUILD         also extract the functions from the objects of build.sh and require the stored bodies
verify.py BUILD --write store bodies.bin, placed.bin and records.json

No field is masked: every relocation is applied with S + A - P for one named destination, and the result
must equal the target byte for byte. Unwind program, CIE and LSDA are compared as raw bytes.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct

import capstone
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

HERE = Path(__file__).resolve().parent
NODE = HERE.parents[2] / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PC32, PLT32, GOTPCREL = 2, 4, 9
GOT = {9, 41, 42}
INTO_ITER = '86_$LT$alloc..vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop'
RESUME, CLEANUP = 0x63F0A50, 0x64DF4C0


# name, start, end, object folder, symbol fragment, {symbol fragment: destination (a GOT slot for GOT types)}
SPECS = [
    dict(name='token-annotation-collect', start=0x2381930, end=0x2381BD7, build='collector', symbol='SpecFromIterNested',
         to={'8find_map17h': 0x294CB00, '_rjem_malloc': 0x64DF480, '7raw_vec12handle_error': 0x64DF498,
             'do_reserve_and_handle17h': 0x231E050,
             '9collector7destroy': 0x2311360,
             'drop_in_place$LT$alloc..vec..Vec$LT$$LP$u64': 0x22FE6D0,
             '_Unwind_Resume': RESUME, 'panic_in_cleanup': CLEANUP}),
    dict(name='token-annotation-read', start=0x2CFA3F0, end=0x2CFA624, build='reader', symbol='.text.read',
         to={'7collect17h': 0x2381930, '5dedup17h': 0x231A970, '4tree17h': 0x23B1980, '9shrink_to17h': 0x24D64B0,
             '5small17h': 0x26C82B0, 'large': 0x64E7FB8, 'drop_in_place$LT$alloc..vec..Vec$LT$$LP$u64': 0x2DDD210,
             'vec_deque..VecDeque$LT$$LP$u64': 0x2DE1AF0, '_Unwind_Resume': RESUME, 'panic_in_cleanup': CLEANUP}),
    dict(name='all-dex-orders-collect', start=0x23477A0, end=0x2347B95, build='orders', symbol='SpecFromIterNested',
         to={'take..Take$LT$I$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$4next17h': 0x229AFE0,
             INTO_ITER: 0x28287A0, 'do_reserve_and_handle17h': 0x231E050,
             'drop_in_place$LT$orders..Order$GT$': 0x230AF10, 'drop_in_place$LT$core..iter..adapters..take..Take': 0x2308550,
             'drop_in_place$LT$alloc..vec..Vec$LT$orders..Order$GT$$GT$': 0x23107F0,
             '_rjem_malloc': 0x64DF480, 'memcpy': 0x64DF508, '7raw_vec12handle_error': 0x64DF498,
             '_Unwind_Resume': RESUME, 'panic_in_cleanup': CLEANUP}),
]


class Bad(Exception):
    pass


def require(ok, why):
    if not ok:
        raise Bad(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Node:
    """File-backed reads, RELATIVE slots and the binary-search table of .eh_frame_hdr."""

    def __init__(self):
        self.raw = NODE.read_bytes()
        require(sha(self.raw) == SHA, 'not node #115')
        elf = ELFFile(io.BytesIO(self.raw))
        self.sec = [(s['sh_addr'], s['sh_size'], s['sh_offset'], s.name) for s in elf.iter_sections()
                    if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']
        dyn = elf.get_section_by_name('.rela.dyn')
        names = elf.get_section(dyn['sh_link'])
        self.slot = {}
        for off, info, add in struct.iter_unpack('<QQq', dyn.data()):
            kind = info & 0xffffffff
            self.slot[off] = hex(add) if kind == 8 else names.get_symbol(info >> 32).name
        hdr = elf.get_section_by_name('.eh_frame_hdr')
        d, base = hdr.data(), hdr['sh_addr']
        require(d[:4] == bytes((1, 0x1b, 3, 0x3b)), 'eh_frame_hdr encodings')
        count = struct.unpack_from('<I', d, 8)[0]
        self.fde = {base + a: base + b for a, b in struct.iter_unpack('<ii', d[12:12 + 8 * count])}

    def read(self, va, n):
        for a, size, off, _ in self.sec:
            if a <= va and va + n <= a + size:
                return self.raw[off + va - a:off + va - a + n]
        raise Bad(f'unmapped {va:#x}')

    def i32(self, va):
        return struct.unpack('<i', self.read(va, 4))[0]

    def frame(self, start):
        """(end, CIE without personality pointer, CFA program, LSDA address or None)."""
        at = self.fde[start]
        size, back = struct.unpack('<II', self.read(at, 8))
        cie = at + 4 - back
        body = self.read(cie + 8, struct.unpack('<I', self.read(cie, 4))[0] - 4)
        require(at + 8 + self.i32(at + 8) == start, 'FDE start')
        end = start + self.i32(at + 12)
        aug = self.read(at + 16, 1)[0]
        lsda = at + 17 + self.i32(at + 17) if aug == 4 and self.i32(at + 17) else None
        return end, plain_cie(body), self.read(at + 17 + aug, size - 13 - aug), lsda


def plain_cie(body):
    """CIE after its id. The four-byte personality pointer of a zPLR record is dropped; the caller checks it."""
    if body[1:6] != b'zPLR\0':
        return body
    # version, augmentation, code/data alignment, RA, augmentation length, P encoding, pointer, L, R, program
    return body[:11] + body[15:]


class Obj:
    """One relocatable object."""

    def __init__(self, path):
        self.path = path
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))
        self.sym = self.elf.get_section_by_name('.symtab')
        self.frames = {}
        eh = self.elf.get_section_by_name('.eh_frame')
        if not eh:
            return
        d, rel = eh.data(), {r[0]: r for r in self.rela('.eh_frame')}
        at = 0
        while at < len(d):
            size, back = struct.unpack_from('<II', d, at)
            if back:
                cie = at + 4 - back
                n = struct.unpack_from('<I', d, cie)[0]
                _, _, _, add, s = rel[at + 8]
                require(add + s['st_value'] == 0, 'FDE of a function not at its section start')
                aug = d[at + 16]
                pers = [r[2] for o, r in rel.items() if cie <= o < cie + n]
                self.frames[s['st_shndx']] = (struct.unpack_from('<I', d, at + 12)[0], plain_cie(d[cie + 8:cie + 4 + n]),
                                              d[at + 17 + aug:at + 4 + size], rel.get(at + 17), pers)
            at += 4 + size

    def rela(self, name):
        t = self.elf.get_section_by_name('.rela' + name)
        for r in t.iter_relocations() if t else ():
            s = self.sym.get_symbol(r['r_info_sym'])
            label = s.name or self.elf.get_section(s['st_shndx']).name
            yield r['r_offset'], r['r_info_type'], label, r['r_addend'], s

    def functions(self):
        for s in self.sym.iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int) and s['st_size']:
                yield s

    def lsda(self, index):
        r = self.frames[index][3]
        if r is None:
            return None
        sec = self.elf.get_section(r[4]['st_shndx'])
        at = r[4]['st_value'] + r[3]
        ends = [s['st_value'] for s in self.sym.iter_symbols()
                if s['st_shndx'] == r[4]['st_shndx'] and s['st_value'] > at]
        end = min(ends, default=sec['sh_size'])
        require(not [x for x in self.rela(sec.name) if at <= x[0] < end], 'type table relocation')
        return sec.data()[at:end]


def extract(build, spec):
    """The rebuild of one function as plain data."""
    found = []
    for path in sorted((build / spec['build']).glob('*.o')):
        obj = Obj(path)
        for s in obj.functions():
            sec = obj.elf.get_section(s['st_shndx'])
            if spec['symbol'] in sec.name:
                require(s['st_value'] == 0 and s['st_size'] == sec['sh_size'], 'symbol extent')
                found.append((obj, s, sec))
    require(len(found) == 1, f'{spec["name"]}: {len(found)} candidates')
    obj, s, sec = found[0]
    size, cie, cfa, _, pers = obj.frames[s['st_shndx']]
    require(size == sec['sh_size'], 'object FDE size')
    rows = [dict(offset=o, width=4, kind=k, type=k, addend=a, symbol=n) for o, k, n, a, _ in obj.rela(sec.name)]
    return dict(raw=sec.data(), rows=rows, cie=cie, cfa=cfa, lsda=obj.lsda(s['st_shndx']), personality=pers, symbol=s.name)


def destination(spec, symbol):
    hits = [v for k, v in spec['to'].items() if k in symbol]
    require(len(hits) == 1 and hits[0], f'destination of {symbol}')
    return hits[0]


def place(spec, fn, dest=None):
    body = bytearray(fn['raw'])
    for n, r in enumerate(fn['rows']):
        require(r['type'] in GOT | {PC32, PLT32} and r['addend'] == -4, 'relocation form')
        require(body[r['offset']:r['offset'] + 4] == bytes(4), 'placeholder not zero')
        d = dest[n] if dest else destination(spec, r['symbol'])
        struct.pack_into('<i', body, r['offset'], d + r['addend'] - spec['start'] - r['offset'])
    return bytes(body)


def check(node, spec, fn, dest=None):
    """Full comparison of one rebuild with the target. Raises Bad at the first difference."""
    va, n = spec['start'], spec['end'] - spec['start']
    end, cie, cfa, lsda = node.frame(va)
    require(end == spec['end'], 'target FDE end')
    target = node.read(va, n)
    require(len(fn['raw']) == n, f'length {len(fn["raw"])} != {n}')
    fields = {r['offset'] + i for r in fn['rows'] for i in range(4)}
    require(all(a == b for i, (a, b) in enumerate(zip(fn['raw'], target)) if i not in fields), 'code outside fields')
    # Every operand of the target that leaves the function must be a relocated field here, and only those.
    require(outside(target, va) == sorted(r['offset'] for r in fn['rows']), 'set of external operands')
    for r in fn['rows']:
        if r['type'] in GOT:
            require(destination(spec, r['symbol']) in node.slot, 'GOT slot without dynamic relocation')
    placed = place(spec, fn, dest)
    require(placed == target, 'placed code')
    require(fn['cie'] == cie, 'CIE')
    require(fn['personality'] == ['DW.ref.rust_eh_personality'], 'personality')
    require(fn['cfa'] == cfa, 'unwind program')
    require((fn['lsda'] is None) == (lsda is None), 'LSDA presence')
    if lsda:
        require(node.read(lsda, len(fn['lsda'])) == fn['lsda'], 'LSDA')
    return placed, target


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def outside(code, va):
    """Offsets of the rel32 and RIP-relative operands that point outside the function."""
    rows, at = [], 0
    for i in MD.disasm(code, va):
        at = i.address - va + i.size
        if i.mnemonic[0] == 'j' or i.mnemonic == 'call':
            op = i.operands[0]
            if op.type == capstone.x86.X86_OP_IMM and not va <= op.imm < va + len(code):
                rows.append(at - 4)
        if i.modrm_offset and i.modrm & 0xc7 == 5:
            rows.append(i.address - va + i.disp_offset)
    require(at == len(code), 'decoder stopped')
    return rows


def controls(node, spec, fn):
    """Each change must be refused, and for the stated reason. Returns how many were tried."""
    tried = 0

    def refused(reason, change, dest=None):
        nonlocal tried
        tried += 1
        try:
            check(node, spec, {**fn, **change}, dest)
        except Bad as e:
            require(reason in str(e), f'control "{reason}" failed for another reason: {e}')
            return
        raise SystemExit(f'control accepted: {spec["name"]}: {reason}')

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    fields = {r['offset'] + i for r in fn['rows'] for i in range(4)}
    for i in MD.disasm(node.read(spec['start'], spec['end'] - spec['start']), spec['start']):
        o = i.address - spec['start']
        require(o not in fields, 'opcode inside a field')
        refused('code outside fields', dict(raw=flip(fn['raw'], o)))
    dest = [destination(spec, r['symbol']) for r in fn['rows']]
    for n, r in enumerate(fn['rows']):
        rest = fn['rows'][:n] + fn['rows'][n + 1:]
        refused('code outside fields', dict(rows=rest))
        refused('placed code', {}, dest[:n] + [dest[n] + 1] + dest[n + 1:])
    refused('length', dict(raw=fn['raw'] + b'\x90'))
    for i in range(len(fn['cfa'].rstrip(b'\0'))):
        refused('unwind program', dict(cfa=flip(fn['cfa'], i)))
    refused('CIE', dict(cie=flip(fn['cie'], len(fn['cie']) - 3)))
    for i in range(len(fn['lsda'] or b'')):
        refused('LSDA', dict(lsda=flip(fn['lsda'], i)))
    refused('LSDA presence', dict(lsda=None))
    return tried


def callee_bodies(node, build, spec, fn):
    """Destinations whose own body is defined in the same build and equals the target outside its fields."""
    bodies = {}
    for path in sorted((build / spec['build']).glob('*.o')):
        obj = Obj(path)
        for s in obj.functions():
            sec = obj.elf.get_section(s['st_shndx'])
            skip = {r[0] + i for r in obj.rela(sec.name) for i in range(4)}
            bodies.setdefault(s.name.split('.llvm.')[0], []).append((sec.data(), skip))
    result = {}
    for r in fn['rows']:
        name = r['symbol'].removeprefix('.text.').split('.llvm.')[0]
        if r['type'] in GOT or name not in bodies:
            continue
        d = destination(spec, name)
        want = node.read(d, node.frame(d)[0] - d)
        same = [len(b) == len(want) and all(x == y for i, (x, y) in enumerate(zip(b, want)) if i not in skip)
                for b, skip in bodies[name]]
        result[hex(d)] = 'equal outside its fields' if any(same) else 'differs'
    return result


def callers(node, wanted):
    """Direct call/jump sites in .text and 8-byte pointers (file bytes or RELATIVE addends) of each address."""
    base, size, off, _ = next(s for s in node.sec if s[3] == '.text')
    text = node.raw[off:off + size]
    out = {v: [] for v in wanted}
    for op in (0xe8, 0xe9):
        at = text.find(op)
        while 0 <= at <= size - 5:
            d = base + at + 5 + int.from_bytes(text[at + 1:at + 5], 'little', signed=True)
            if d in out:
                out[d].append(base + at)
            at = text.find(op, at + 1)
    taken = {v: sum(x == hex(v) for x in node.slot.values()) + node.raw.count(struct.pack('<Q', v)) for v in wanted}
    return out, taken


CHAIN = {0x23477A0: [0x2B7C62A], 0x2381930: [0x2CFA4E3], 0x2CFA3F0: [0x2A5B352, 0x2A5B470]}
OWNERS = {0x2B7C4B0: (0x2B7C62A,), 0x2CFA3F0: (0x2CFA4E3,), 0x2A5B250: (0x2A5B352, 0x2A5B470)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build', nargs='?', type=Path)
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    node = Node()
    print('target', SHA)
    stored = HERE / 'records.json'
    if a.write:
        require(a.build, '--write needs BUILD')
    else:
        doc = json.loads(stored.read_text(), object_pairs_hook=_strict_object_pairs_268_0134)
        raws, placeds = (HERE / 'bodies.bin').read_bytes(), (HERE / 'placed.bin').read_bytes()
        require(sum(r['length'] for r in doc['records']) == len(raws) == len(placeds), 'stored sizes')
    out, bodies, filled = [], b'', b''
    for n, spec in enumerate(SPECS):
        fn = extract(a.build, spec) if a.build else None
        if not a.write:
            r = r0 = doc['records'][n]
            old = dict(raw=raws[r['source_offset']:][:r['length']],
                       rows=[{k: x[k] for k in ('offset', 'width', 'kind', 'type', 'addend', 'symbol')} for x in r['relocations']],
                       cie=bytes.fromhex(r['cie']), cfa=bytes.fromhex(r['cfa']), lsda=bytes.fromhex(r['lsda']),
                       personality=['DW.ref.rust_eh_personality'], symbol=r['symbol'])
            require(sha(old['raw']) == r['source_body_sha256'], 'stored body digest')
            require(fn is None or fn == old, f'{spec["name"]}: fresh build differs from the stored record')
            fn = old
        placed, target = check(node, spec, fn)
        if not a.write:
            require(placed == placeds[r['source_offset']:][:r['length']], 'stored placed body')
        tried = controls(node, spec, fn)
        raw_equal = sum(x == y for x, y in zip(fn['raw'], target))
        print(f'{spec["start"]:#x}..{spec["end"]:#x} {spec["name"]}: {len(target)} B, raw equal {raw_equal}, '
              f'{len(fn["rows"])} relocations, placed {len(placed)}/{len(target)}, unwind and {len(fn["lsda"])} B LSDA equal, '
              f'{tried} controls refused' + (', fresh build' if a.build else ', stored body'))
        rows = []
        for r in fn['rows']:
            d = destination(spec, r['symbol'])
            row = {**r, 'destination': hex(d)}
            if r['type'] in GOT:
                row['slot_value'] = node.slot[d]
            rows.append(row)
        if a.build:
            bodies_seen = callee_bodies(node, a.build, spec, fn)
            print('  callees defined in the same build:', bodies_seen)
        if not a.write:
            require(rows == r0['relocations'], 'stored destinations or slot values')
            require(a.build is None or bodies_seen == r0['callees_in_build'], 'stored callee results')
            continue
        out.append(dict(name=spec['name'], start=spec['start'], end=spec['end'], length=len(target), symbol=fn['symbol'],
                        source_offset=len(bodies), source_body_sha256=sha(fn['raw']), target_body_sha256=sha(target),
                        raw_equal_bytes=raw_equal, relocation_bytes=4 * len(rows), non_relocation_differences=0,
                        relocations=rows, callees_in_build=bodies_seen, cie=fn['cie'].hex(), cfa=fn['cfa'].hex(), lsda=fn['lsda'].hex()))
        bodies, filled = bodies + fn['raw'], filled + placed
    sites, taken = callers(node, CHAIN)
    require(sites == CHAIN and not any(taken.values()), f'callers changed: {sites} {taken}')
    for f, calls in OWNERS.items():
        end = node.frame(f)[0]
        require(all(f <= c < end for c in calls), 'caller extent')
    print('callers', {hex(k): [hex(x) for x in v] for k, v in sites.items()}, 'no address taken')
    if a.write:
        (HERE / 'bodies.bin').write_bytes(bodies)
        (HERE / 'placed.bin').write_bytes(filled)
        stored.write_text(json.dumps(dict(target='node115', target_sha256=SHA, records=out), indent=1) + '\n')
        print('stored', len(bodies), 'bytes')
    print('PASS')


if __name__ == '__main__':
    try:
        main()
    except Bad as e:
        raise SystemExit(f'FAIL {e}')
