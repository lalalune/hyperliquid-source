#!/usr/bin/env python3
"""Compare compiled functions with complete #115 FDEs and look at the target of every relocation field. MIT.

verify.py                          committed bodies against the node (no build)
verify.py --objects DIR [--write]  post-ThinLTO objects of a fresh build against the node and the committed files

Files are only read; nothing that was built and no node code is run."""
import argparse, bisect, hashlib, io, json, struct, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
GOT = (9, 41, 42)
WIDTH = {1: 8, 2: 4, 4: 4, 9: 4, 10: 4, 11: 4, 41: 4, 42: 4}
sha = lambda b: hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit('FAILED: ' + str(why))


class Node:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        need(sha(self.data) == SHA, 'node digest')
        e = ELFFile(io.BytesIO(self.data))
        self.secs = [(s['sh_addr'], s['sh_size'], s['sh_offset'], s.name) for s in e.iter_sections()
                     if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']
        hdr = e.get_section_by_name('.eh_frame_hdr')
        raw, base = hdr.data(), hdr['sh_addr']
        rows = [struct.unpack_from('<ii', raw, 12 + 8 * i) for i in range(struct.unpack_from('<I', raw, 8)[0])]
        self.starts, self.fdes = [base + a for a, _ in rows], [base + b for _, b in rows]
        syms = e.get_section_by_name('.dynsym')
        self.slots = {}
        for off, info, add in struct.iter_unpack('<QQq', e.get_section_by_name('.rela.dyn').data()):
            self.slots[off] = add if info & 0xffffffff == 8 else syms.get_symbol(info >> 32).name

    def read(self, va, n):
        for a, z, o, _ in self.secs:
            if a <= va and va + n <= a + z:
                return self.data[o + va - a:][:n]
        return None

    def end(self, start):
        i = bisect.bisect_left(self.starts, start)
        if i == len(self.starts) or self.starts[i] != start:
            return None
        return start + struct.unpack('<i', self.read(self.fdes[i] + 12, 4))[0]


class Objects:
    """Functions and data of the built objects, with their relocations."""
    def __init__(self, folder):
        self.elfs, self.defs, self.funcs = [], {}, {}
        for p in sorted(Path(folder).rglob('*.rcgu.o')):
            raw = p.read_bytes()
            if raw[:4] != b'\x7fELF':  # bitcode or an object of the host
                continue
            e = ELFFile(io.BytesIO(raw))
            tab = e.get_section_by_name('.symtab')
            if not tab:
                continue
            k = len(self.elfs)
            rel = {}
            for s in e.iter_sections():
                if s['sh_type'] == 'SHT_RELA':
                    rel[s['sh_info']] = [(r['r_offset'], r['r_info_type'], r['r_info_sym'], r['r_addend'])
                                         for r in s.iter_relocations()]
            syms = list(tab.iter_symbols())
            self.elfs.append((e, syms, rel))
            for i, s in enumerate(syms):
                if type(s['st_shndx']) is int and s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT'):
                    if s['st_info']['bind'] != 'STB_LOCAL':
                        self.defs.setdefault(s.name, (k, i))
                    if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                        self.funcs.setdefault(s.name, (k, i))

    def body(self, ref):
        k, i = ref
        e, syms, rel = self.elfs[k]
        s = syms[i]
        n, a, z = s['st_shndx'], s['st_value'], s['st_size']
        sec = e.get_section(n)
        if s['st_info']['type'] == 'STT_SECTION':
            a, z = 0, sec.data_size
        elif not z:  # a constant without a size reaches to the next one or fills an entry of its section
            z = sec['sh_entsize'] or min([t['st_value'] for t in syms if t['st_shndx'] == n and t['st_value'] > a] + [sec.data_size]) - a
        rows = [(o - a, t, (k, j), add) for o, t, j, add in rel.get(n, []) if a <= o < a + z]
        return sec.data()[a:a + z], sorted(rows)

    def name(self, ref):
        s = self.elfs[ref[0]][1][ref[1]]
        return s.name or self.elfs[ref[0]][0].get_section(s['st_shndx']).name

    def resolve(self, ref):
        s = self.elfs[ref[0]][1][ref[1]]
        return ref if type(s['st_shndx']) is int else self.defs.get(s.name)


def outside(code, rows):
    masked = {o + i for o, t, *_ in rows for i in range(WIDTH[t])}
    return [i for i in range(len(code)) if i not in masked]


def location(node, va):
    """A core::panic::Location in the node, as text."""
    raw = node.read(va, 24)
    ptr = node.slots.get(va)
    if not raw or type(ptr) is not int:
        return None
    n, line, col = struct.unpack('<QII', raw[8:])
    path = node.read(ptr, n) if 0 < n < 300 else None
    return f'{path.decode()}:{line}:{col}' if path and path.isascii() and path.endswith(b'.rs') else None


def referent(node, objs, ref, addend, kind, dest):
    """What the field refers to in the node, and how much of that the build also has."""
    name, slot = objs.name(ref), None
    if kind in GOT:
        slot, dest = dest, node.slots.get(dest)
        if type(dest) is str:
            return dict(slot=hex(slot), node=dest, build=name, check='same import' if dest == name else 'other import')
    row = dict(node=hex(dest), build=name)
    if slot:
        row['slot'] = hex(slot)
    here = objs.resolve(ref)
    end = node.end(dest)
    if here is None:
        row['check'] = 'defined outside the build'
        return row
    code, rel = objs.body(here)
    if end:
        target = node.read(dest, end - dest)
        same = len(code) == len(target) and all(code[i] == target[i] for i in outside(code, rel))
        row['check'] = f'body equal outside its fields ({len(code)} bytes)' if same else \
            f'other body: node {len(target)} bytes, build {len(code)}'
        return row
    at = addend + 4 if kind in (2, 4) else 0
    where = location(node, dest)
    if where:
        row['location'] = where
        raw = code[at:at + 24]
        ptr = next(((r, a) for o, t, r, a in rel if o == at), None)
        if ptr and len(raw) == 24:
            n, line, col = struct.unpack('<QII', raw[8:])
            text = objs.body(objs.resolve(ptr[0]))[0][ptr[1]:ptr[1] + n].decode(errors='replace')
            row['check'] = 'same location' if f'{text}:{line}:{col}' == where else f'location {text}:{line}:{col} in the build'
            return row
    data = code[at:]
    target = node.read(dest, len(data))
    if target is None:
        row['check'] = 'writable data, not compared'
    elif rel:
        ok = all(data[i] == target[i] for i in range(len(data)) if i + at in outside(code, rel))
        row['check'] = f'data {"equal" if ok else "differs"} outside its pointers ({len(data)} bytes)'
    else:
        n = next((i for i in range(len(data)) if data[i] != target[i]), len(data))
        row['check'] = f'data equal ({n} bytes)' if n == len(data) else f'data: first {n} of {len(data)} bytes equal'
    return row


def judge(code, target, masks):
    got = compare(code, target, masks)
    return got['relocation_qualified'], got


def flips(code, target, masks):
    """Every byte outside the fields must matter."""
    skip = {m['offset'] + i for m in masks for i in range(m['width'])}
    n = 0
    for i in range(len(target)):
        if i in skip:
            continue
        bad = bytearray(target)
        bad[i] ^= 1
        need(not judge(code, bytes(bad), masks)[0], f'changed byte {i} accepted')
        n += 1
    return n


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--objects')
    p.add_argument('--write', action='store_true')
    a = p.parse_args()
    node, spec = Node(), json.loads((HERE / 'specs.json').read_text())
    if a.objects:
        objs, bodies, records = {}, bytearray(), []
        for w in spec['windows']:
            va = int(w['start'], 16)
            folder = Path(a.objects) / w.get('build', '')
            o = objs.setdefault(folder, Objects(folder))
            # the harness has the same function for other types; their bodies have other lengths
            names = [n for n in o.funcs if w['symbol'] in n and node.end(va) == va + len(o.body(o.funcs[n])[0])]
            need(len(names) == 1, f'{w["symbol"]}: {len(names)} functions')
            code, rel = o.body(o.funcs[names[0]])
            need(node.end(va) == va + len(code), f'{va:#x}: extent, build has {len(code)} bytes')
            target = node.read(va, len(code))
            masks = [dict(offset=off, kind=t, addend=add, width=WIDTH[t]) for off, t, _, add in rel]
            ok, got = judge(code, target, masks)
            need(ok, f'{va:#x} differs outside its fields')
            fields = []
            for off, t, r, add in rel:
                need(t in (2, 4, *GOT), f'field kind {t}')
                dest = va + off + struct.unpack_from('<i', target, off)[0] + 4
                row = referent(node, o, r, add, t, dest)
                note = w.get('operands', {}).get(hex(off)) or spec.get('operands', {}).get(row['node'])
                if note:
                    row['note'] = note
                fields.append(dict(offset=hex(off), **row))
            records.append(dict(start=va, end=va + len(code), role=w['role'], symbol=names[0][:-20], source_offset=len(bodies),
                                source_body_sha256=sha(code), target_body_sha256=sha(target), relocations=masks,
                                referents=fields, comparison={k: v for k, v in got.items() if not k.endswith('offsets')}))
            bodies += code
        doc = json.dumps(dict(node_sha256=SHA, records=records), indent=1).encode() + b'\n'
        for name, data in (('bodies.bin', bytes(bodies)), ('census.json', doc)):
            if a.write:
                (HERE / name).write_bytes(data)
            need((HERE / name).read_bytes() == data, name + ' is not reproduced')
        print('build reproduces bodies.bin and census.json')
    doc, bodies = json.loads((HERE / 'census.json').read_text()), (HERE / 'bodies.bin').read_bytes()
    need(doc['node_sha256'] == SHA, 'census node digest')
    need([(r['start'], r['role']) for r in doc['records']] == [(int(w['start'], 16), w['role']) for w in spec['windows']],
         'census records are not exactly the specs.json windows')
    need([r['source_offset'] for r in doc['records']] ==
         [sum(x['end'] - x['start'] for x in doc['records'][:i]) for i in range(len(doc['records']))], 'record offsets')
    need(len(bodies) == sum(r['end'] - r['start'] for r in doc['records']), 'bodies.bin length')
    for r in doc['records']:
        va, n = r['start'], r['end'] - r['start']
        need(node.end(va) == r['end'], 'extent')
        code, target = bodies[r['source_offset']:][:n], node.read(va, n)
        need(sha(code) == r['source_body_sha256'] and sha(target) == r['target_body_sha256'], 'digest')
        ok, got = judge(code, target, r['relocations'])
        need(ok, f'{va:#x} differs outside its fields')
        print(f"{va:#x} {r['role']}: {n} bytes, raw equal {got['raw_equal_bytes']}, outside fields "
              f"{got['equal_non_relocation_bytes']}/{got['non_relocation_bytes']}, "
              f"{flips(code, target, r['relocations'])} byte changes rejected")
        for f in r['referents']:
            print(f"  +{int(f['offset'], 16):#05x} {f['node']} {f['check']}" + (f" [{f['location']}]" if 'location' in f else '')
                  + (f" ({f['note']})" if 'note' in f else ''))


if __name__ == '__main__':
    main()
