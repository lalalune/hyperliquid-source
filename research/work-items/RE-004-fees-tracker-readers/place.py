"""Compare post-ThinLTO object functions with node #115 and resolve every relocation.

The object bytes are never changed to fit: a body counts only if it has the full FDE length and equals
the target outside the four-byte relocation fields. The destination each target field encodes is then
checked against what the object's relocation names (code, literal, data table, or dynamic symbol).
"""
import bisect
import hashlib
import re
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
GOT = {9: 'GOTPCREL', 41: 'GOTPCRELX', 42: 'REX_GOTPCRELX'}
PC = {2: 'PC32', 4: 'PLT32'}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def library(path):
    """Objects compiled from the toolchain's own rlibs. Their bodies compare, their callees are not followed."""
    return re.match(r'[^.]+\.(std|core|alloc|compiler_builtins|hashbrown|std_detect|gimli|addr2line)-', path) is not None


def uleb(b, i):
    v = n = 0
    while True:
        v |= (b[i] & 127) << n
        i, n = i + 1, n + 7
        if b[i - 1] < 128:
            return v, i


def record(sec, at):
    """One .eh_frame FDE: CIE bytes, fields before the program, and the CFA program without trailing nops."""
    n = int.from_bytes(sec[at:at + 4], 'little')
    c = at + 4 - int.from_bytes(sec[at + 4:at + 8], 'little')
    cie = sec[c + 4:c + 4 + int.from_bytes(sec[c:c + 4], 'little')]
    size = int.from_bytes(sec[at + 12:at + 16], 'little')
    aug, i = uleb(sec, at + 16)
    assert aug in (0, 4)
    return dict(cie=cie, size=size, lsda=i if aug else None, program=sec[i + aug:at + 4 + n].rstrip(b'\0'))


def label(o):
    return o[3]['name'] if isinstance(o[3], dict) else o[3].name


def call_sites(b):
    """The LSDA bytes through the action table of a cleanup-only landing-pad table."""
    assert b[0] == 0xff
    i = 2 if b[1] == 0xff else uleb(b, 2)[1]
    n, i = uleb(b, i + 1)
    return b[:i + n]


class Node:
    def __init__(self):
        path = ROOT / 'artifacts/node/115/hl-node'
        self.blob = path.read_bytes()
        assert sha(self.blob) == SHA256
        self.elf = ELFFile(path.open('rb'))
        self.seg = [(s['p_vaddr'], s['p_vaddr'] + s['p_filesz'], s['p_offset'])
                    for s in self.elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        self.rel = {}
        for s in self.elf.iter_sections():
            if s['sh_type'] == 'SHT_RELA':
                tab = self.elf.get_section(s['sh_link'])
                for r in s.iter_relocations():
                    n = r['r_info_sym']
                    self.rel[r['r_offset']] = (r['r_addend'], tab.get_symbol(n).name if n else None)
        hdr = self.elf.get_section_by_name('.eh_frame_hdr')
        h, a = hdr.data(), hdr['sh_addr']
        assert h[:4] == b'\x01\x1b\x03\x3b'
        pairs = struct.iter_unpack('<ii', h[12:12 + 8 * int.from_bytes(h[8:12], 'little')])
        self.fde = {a + v: a + f for v, f in pairs}
        eh = self.elf.get_section_by_name('.eh_frame')
        self.eh, self.eh_va = eh.data(), eh['sh_addr']
        self.starts = sorted(self.fde)

    def read(self, a, n):
        for s, e, o in self.seg:
            if s <= a and a + n <= e:
                return self.blob[o + a - s:o + a - s + n]
        raise ValueError(hex(a))

    def owner(self, a):
        s = self.starts[bisect.bisect_right(self.starts, a) - 1]
        return s if a < s + self.size(s) else None

    def frame(self, va):
        at = self.fde[va] - self.eh_va
        f = record(self.eh, at)
        assert self.fde[va] + 8 + int.from_bytes(self.eh[at + 8:at + 12], 'little', signed=True) == va
        if f['lsda'] is not None:
            p = f['lsda']
            f['lsda'] = self.eh_va + p + int.from_bytes(self.eh[p:p + 4], 'little', signed=True)
        return f

    def size(self, va):
        at = self.fde[va] - self.eh_va
        return int.from_bytes(self.eh[at + 12:at + 16], 'little')


class Objects:
    def __init__(self, paths):
        self.sym, self.local = {}, {}
        self.names = set()
        for p in sorted(paths):
            if p.read_bytes()[:4] != b'\x7fELF':
                continue  # save-temps bitcode of the standard library
            elf = ELFFile(p.open('rb'))
            rel = {}
            for s in elf.iter_sections():
                if s['sh_type'] == 'SHT_RELA':
                    rel[s['sh_info']] = sorted(s.iter_relocations(), key=lambda r: r['r_offset'])
            tab = elf.get_section_by_name('.symtab')
            for s in tab.iter_symbols():
                if isinstance(s['st_shndx'], int) and s.name and s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT', 'STT_NOTYPE'):
                    o = (elf, tab, rel, s, p.name)
                    if s['st_info']['bind'] == 'STB_LOCAL':
                        self.local[p.name, s.name] = o
                    else:
                        self.sym[s.name] = o
                    self.names.add((p.name, s.name))
        self.pretty, self.index = {}, {}

    def get(self, name, frm=None):
        return self.local.get((frm, name)) or self.sym.get(name)

    def find(self, *parts, size=None):
        """All definitions whose demangled name contains every part."""
        names = sorted(self.names)
        if not self.pretty:
            text = subprocess.run(['c++filt'], input='\n'.join(n for _, n in names), text=True, capture_output=True,
                                  check=True).stdout.splitlines()
            self.pretty = dict(zip(names, text, strict=True))
        got = [self.get(n, f) for f, n in names if all(p in self.pretty[f, n] for p in parts)]
        return [o for o in got if size is None or o[3]['st_size'] == size]

    def symbols(self, o, shndx):
        """Symbols of one object by section, read once."""
        if o[4] not in self.index:
            rows = self.index[o[4]] = {}
            for s in o[1].iter_symbols():
                rows.setdefault(s['st_shndx'], []).append(s)
        return self.index[o[4]].get(shndx, [])

    def body(self, o):
        elf, tab, rel, s, _ = o
        sec = elf.get_section(s['st_shndx'])
        a, n = s['st_value'], s['st_size']
        if sec['sh_type'] == 'SHT_NOBITS':
            return bytes(n), []
        rows = []
        for r in rel.get(s['st_shndx'], []):
            if a <= r['r_offset'] < a + n:
                t = tab.get_symbol(r['r_info_sym'])
                name, add = t.name, r['r_addend']
                if t['st_info']['type'] == 'STT_SECTION' and sec['sh_flags'] & 4 == 0 and r['r_info_type'] == 2:
                    # Jump-table entry: code label minus table base, so the addend is not a field displacement.
                    f, = [x for x in self.symbols(o, t['st_shndx']) if x['st_info']['type'] == 'STT_FUNC']
                    name, add = f.name, add - f['st_value']
                elif t['st_info']['type'] == 'STT_SECTION':
                    name, add = self.at(o, t['st_shndx'], add, r['r_info_type'])
                rows.append((r['r_offset'] - a, r['r_info_type'], name, add))
        return sec.data()[a:a + n], rows

    @staticmethod
    def frame(o):
        """The object's own FDE and call-site table for one function."""
        elf, tab, rel, s, _ = o
        i = next(i for i, x in enumerate(elf.iter_sections()) if x.name == '.eh_frame')
        eh, refs = elf.get_section(i).data(), {r['r_offset']: r for r in rel[i]}
        at = 0
        while at < len(eh):
            n = int.from_bytes(eh[at:at + 4], 'little')
            if n and eh[at + 4:at + 8] != bytes(4):
                r = refs[at + 8]
                t = tab.get_symbol(r['r_info_sym'])
                if t['st_shndx'] == s['st_shndx'] and t['st_value'] + r['r_addend'] == s['st_value']:
                    f = record(eh, at)
                    if f['lsda'] is not None:
                        r = refs[f['lsda']]
                        t = tab.get_symbol(r['r_info_sym'])
                        f['lsda'] = elf.get_section(t['st_shndx']).data()[t['st_value'] + r['r_addend']:]
                    return f
            at += 4 + n
        raise ValueError('no FDE')

    def at(self, o, shndx, add, kind):
        """Name a section-relative reference by its symbol, or by its own section for stripped constants."""
        elf, tab, rel, _, src = o
        pos = add + (4 if kind in PC or kind in GOT else 0)
        for s in self.symbols(o, shndx):
            if s.name and s['st_info']['type'] != 'STT_SECTION' \
                    and s['st_value'] <= pos < s['st_value'] + max(s['st_size'], 1):
                return s.name, add - s['st_value']
        sec = elf.get_section(shndx)
        base, n = 0, sec.data_size
        if sec['sh_flags'] & 0x10 and sec['sh_entsize'] > 1:
            n = sec['sh_entsize']
            base = pos // n * n
        elif sec['sh_flags'] & 0x20:  # mergeable strings: the linker places each one on its own
            d = sec.data()
            base, n = pos, d.index(b'\0', pos) + 1 - pos
        name = f'{sec.name}[{shndx}]+{base:#x}'
        self.local.setdefault((src, name), (elf, tab, rel, dict(
            st_shndx=shndx, st_value=base, st_size=n, name=name,
            st_info=dict(type='STT_OBJECT', bind='STB_LOCAL')), src))
        return name, add - base


class Compare:
    def __init__(self, node, objs):
        self.node, self.objs = node, objs
        self.code, self.data, self.dyn = {}, {}, {}
        self.place, self.todo = {}, []

    def bind(self, name, va, frm):
        key = (frm if (frm, name) in self.objs.local else '', name)
        assert self.place.setdefault(key, va) == va, (name, hex(va), hex(self.place[key]))

    def run(self, o, va):
        """Compare one body and everything it reaches. Callees may mismatch without failing the caller."""
        rec = self.function(o, va)
        while self.todo:
            self.function(*self.todo.pop(0))
        return rec

    def function(self, o, va):
        if va in self.code:
            return self.code[va]
        name, src = label(o), o[4]
        b, rels = self.objs.body(o)
        n = self.node.size(va)
        rec = self.code[va] = dict(start=va, end=va + n, size=n, symbol=name, object_size=len(b))
        if len(b) != n:
            rec['status'] = 'extent-mismatch'
            return rec
        t = self.node.read(va, n)
        mask = {i for r in rels for i in range(r[0], r[0] + 4)}
        diff = [i for i in range(n) if i not in mask and b[i] != t[i]]
        rec.update(raw_equal=sum(x == y for x, y in zip(b, t)), source_body_sha256=sha(b), target_body_sha256=sha(t))
        if diff:
            rec.update(status='differs', different_bytes_outside_fields=len(diff), first=diff[0])
            return rec
        rows = rec['relocations'] = []
        for off, kind, sym, add in rels:
            assert kind in PC or kind in GOT, kind
            field = int.from_bytes(t[off:off + 4], 'little', signed=True)
            dest = va + off + field - add
            row = dict(offset=off, kind=kind, type_name=(PC | GOT)[kind], symbol=sym, addend=add, destination=dest)
            if library(src):
                rows.append(dict(row, basis='inside the standard library, not followed'))
                continue
            row['basis'] = self.dynamic(sym, dest, src) if kind in GOT else self.target(sym, dest, src)
            rows.append(row)
        rec['status'] = 'equal-after-placement'
        placed = bytearray(b)
        for r in rows:
            placed[r['offset']:r['offset'] + 4] = \
                (r['destination'] + r['addend'] - va - r['offset']).to_bytes(4, 'little', signed=True)
        assert bytes(placed) == t
        rec['unwind'] = self.unwind(o, va)
        return rec

    def unwind(self, o, va):
        """Frame program and call-site table; the CIE differs only in its personality pointer."""
        a, b = Objects.frame(o), self.node.frame(va)
        assert a['size'] == b['size']
        if a['program'] != b['program'] or (a['lsda'] is None) != (b['lsda'] is None):
            return 'differs'
        if a['lsda'] is None:
            return 'equal'
        x = call_sites(a['lsda'])
        return 'equal with call sites' if x == self.node.read(b['lsda'], len(x)) else 'call sites differ'

    def dynamic(self, sym, slot, src):
        add, name = self.node.rel[slot]
        if name:
            assert name == sym or name.split('@')[0] == sym, (name, sym)
            return 'dynamic symbol ' + name
        o = self.objs.get(sym, src)
        if o is None:
            self.dyn[sym] = add
            self.bind(sym, add, src)
            return 'GOT slot -> ' + hex(add) + ' (object leaves the symbol external)'
        return 'GOT slot -> ' + hex(add) + ' ' + self.target(sym, add, src)

    def target(self, sym, dest, src):
        o = self.objs.get(sym, src)
        self.bind(sym, dest, src)
        if o is None:
            self.dyn[sym] = dest
            return 'external in the objects'
        if o[3]['st_info']['type'] == 'STT_FUNC':
            assert dest in self.node.fde, (sym, hex(dest))
            if dest not in self.code:
                self.todo.append((o, dest))
            return 'code'
        return 'data: ' + self.table(o, dest)

    def table(self, o, va):
        if va in self.data:
            return self.data[va]['status']
        if o[0].get_section(o[3]['st_shndx'])['sh_type'] == 'SHT_NOBITS':
            self.data[va] = dict(start=va, size=o[3]['st_size'], symbol=label(o), status='zero-initialized')
            return 'zero-initialized'
        b, rels = self.objs.body(o)
        rec = self.data[va] = dict(start=va, size=len(b), symbol=label(o), status='equal')
        t = self.node.read(va, len(b))
        mask = {i for r in rels for i in range(r[0], r[0] + (8 if r[1] == 1 else 4))}
        bad = [i for i in range(len(b)) if i not in mask and b[i] != t[i]]
        if bad:
            rec.update(status='differs', object_hex=b[:96].hex(), target_hex=t[:96].hex())
        rows = []
        for off, kind, sym, add in rels:
            if kind == 2:
                f = int.from_bytes(t[off:off + 4], 'little', signed=True)
                basis = 'code label' + self.target(sym, va + off + f - add, o[4])[4:]
                rows.append(dict(offset=off, symbol=sym, destination=va + f, basis=basis))
                continue
            assert kind == 1
            got, name = self.node.rel[va + off]
            basis = 'dynamic symbol ' + name if name else self.target(sym, got - add, o[4])
            if name:
                assert name == sym
            rows.append(dict(offset=off, symbol=sym, destination=got, basis=basis))
            if basis == 'data: differs' and rec['status'] == 'equal':
                rec['status'] = 'pointee differs'
        rec['pointers'] = rows
        rec['text'] = ''.join(chr(c) if 32 <= c < 127 else '.' for c in t[:80])
        return rec['status']
