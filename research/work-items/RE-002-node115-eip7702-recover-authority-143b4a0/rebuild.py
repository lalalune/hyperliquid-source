#!/usr/bin/env python3
"""rebuild.py CASES.json OBJDIR...: compare the listed functions of post-ThinLTO objects with complete #115 FDEs.

Every relocation field is resolved in the node and tied to what the object names there: an import by name, a function by
its own compiled body or by a registered window at that address, a constant by its bytes, a panic location by file, line
and column, a jump table arm by arm. A field that cannot be tied is an error unless the case lists it under "open"."""
import argparse, collections, hashlib, json, re, struct, sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'tools/byte_progress.py').is_file())
sys.path[:0] = [str(ROOT / 'research/work-items/RE-008-alt-state-decoders'), str(ROOT / 'tools')]
import census  # noqa: E402
import byte_progress  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402

sha = lambda b: hashlib.sha256(b).hexdigest()


class Node(census.Target):
    def __init__(self):
        super().__init__()
        from elftools.elf.elffile import ELFFile
        with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name('.dynsym')
            self.imports = {r['r_offset']: syms.get_symbol(r['r_info_sym']).name
                            for n in ('.rela.dyn', '.rela.plt') for r in elf.get_section_by_name(n).iter_relocations()
                            if r['r_info_type'] in (6, 7)}
        self.labels = {}
        for w in byte_progress.load_registry(ROOT)['windows']:
            if w.get('target') == 'node115':
                self.labels.setdefault(w['start'], w['label'])

    def plt(self, a):
        """import name of a lazy PLT entry"""
        b = self.read(a, 6)
        return self.imports.get(a + 6 + struct.unpack('<i', b[2:])[0]) if b[:2] == b'\xff\x25' else None


def load(folder):
    paths = sorted(p for p in Path(folder).rglob('*.rcgu.o') if p.read_bytes()[:4] == b'\x7fELF')
    objs = []
    for p in paths:
        objs.append(census.Obj(p))
        objs[-1].path = p
    return Objects(objs)


def masked(body, rel):
    skip = {o + i for o, *_ in rel for i in range(4)}
    return bytes(0 if i in skip else c for i, c in enumerate(body))


def equal(t, fn, a):
    return t.fde.get(a) == a + len(fn[1]) and masked(fn[1], fn[2]) == masked(t.read(a, len(fn[1])), fn[2])


def registered(name, label):
    """A registered window at the destination; its label must name the symbol, otherwise the row says so."""
    last = [w for w in re.findall(r'[A-Za-z_]\w{3,}', re.sub(r'17h[0-9a-f]{16}E.*', '', census.demangle([name])[0]).split('>::')[-1])]
    return ('registered: ' if last and last[-1] in label else 'registered, label names no symbol: ') + label[:160]


def relocated(t, obj, i, at, size, dest):
    """Tie relocated data (vtable, Location, &str) at an object offset to node data at dest; returns a description or None."""
    raw, rows = obj.bytes(i)[at:at + size], sorted((x - at, r) for x, r in obj.relocs[i].items() if at <= x < at + size)
    node = t.read(dest, size)
    skip = {x + k for x, _ in rows for k in range(8)}
    notes = []
    for x, (kind, sym, add) in rows:
        if kind != 1:
            return None
        ref = obj.referent(sym, add)
        have = t.rel.get(dest + x)
        if have is None and dest + x not in t.imports:
            return None
        if ref is None or obj.sections[ref[0]]['sh_flags'] & 4:
            notes.append(f'{sym.name}->{have:#x}' if have else f'{sym.name}->{t.imports[dest + x]}')
            continue
        n = struct.unpack_from('<Q', raw, x + 8)[0] if x + 16 <= size else 0
        want = obj.bytes(ref[0])[ref[1]:ref[1] + n]
        got = t.read(have, struct.unpack_from('<Q', node, x + 8)[0]) if x + 16 <= size else b''
        if size == 24 and x == 0 and want.endswith(b'.rs'):      # panic Location: the build roots differ, the file does not
            tail = lambda s: re.split(rb'/(?:z_vendor|index\.crates\.io-[0-9a-f]+|library|vendor)/', s)[-1]
            strip = lambda s: re.sub(rb'^([a-z0-9_-]+?)-\d+\.\d+\.\d+/', rb'\1/', tail(s))
            if strip(want) != strip(got) or raw[16:24] != node[16:24]:
                return None
            notes.append('%s:%d:%d' % (strip(got).decode(), *struct.unpack('<II', node[16:24])))
            skip |= set(range(8, 16))
        elif want != got:
            return None
        else:
            notes.append(repr(got[:60]))
    if any(raw[k] != node[k] for k in range(size) if k not in skip):
        return None
    return ' '.join(notes) or 'plain'


class Objects(list):
    """The post-ThinLTO objects of one build with their functions by name and the data symbols promoted between them."""

    def __init__(self, items):
        super().__init__(items)
        self.code, self.data = collections.defaultdict(list), {}
        for o in self:
            for f in o.funcs if o.st else ():
                self.code[f[0]].append(f)
            for s in o.st.iter_symbols() if o.st else ():
                if s.name and isinstance(s['st_shndx'], int) and not o.sections[s['st_shndx']]['sh_flags'] & 4:
                    self.data.setdefault(s.name, (o, s))


def bind(t, objs, obj, fn, a, dests=None, only=None):
    """One record per relocation field; dests overrides the decoded node destination (used by the controls)."""
    out, bad = [], []
    for j, (off, kind, sym, add) in enumerate(fn[2]):
        if only is not None and j != only:
            continue
        slot = None
        dest = a + off - add + struct.unpack('<i', t.read(a + off, 4))[0] if dests is None else dests[j]
        first, name = dest, sym.name or obj.sections[sym['st_shndx']].name
        how = None
        if kind in census.GOT:
            slot, dest = dest, t.rel.get(dest)
            if dest is None:
                got = t.imports.get(slot)
                how = f'import {got}' if got and got == name else None
                out.append(dict(offset=off, symbol=name, slot=slot, dest=None, how=how)); bad += [] if how else [(off, name)]
                continue
        home, near = obj, sym
        if sym['st_shndx'] == 'SHN_UNDEF' and dest not in t.fde and not t.plt(dest):
            home, near = objs.data.get(sym.name) or (obj, sym)
        ref = home.referent(near, 0 if kind in census.GOT else add + 4)
        code = ref is None or home.sections[ref[0]]['sh_flags'] & 4
        if code and dest in t.fde:
            if any(equal(t, f, dest) for f in objs.code.get(name, ())):
                how = 'same-build body'
            elif dest in t.labels:
                how = registered(name, t.labels[dest])
        elif code and t.plt(dest):
            how = f'plt {t.plt(dest)}' if t.plt(dest) == name else None
        elif code and dest in t.labels:
            how = registered(name, t.labels[dest])
        elif code and slot is not None and ref is None:
            how = 'data slot'
        elif not code:
            i, at, size = ref
            s = home.sections[i]
            if s['sh_flags'] & 1 and not home.relocs.get(i):
                want = home.bytes(i)[at:at + size]
                inside = any(t.sec[n][0] <= dest < t.sec[n][0] + t.sec[n][2] for n in ('.data', '.bss') if n in t.sec)
                how = f'writable static, {size} initial bytes' if inside and size and (bytes(size) if dest >= t.sec['.bss'][0] else t.read(dest, size)) == want else None
            else:
                counts, wrong, _ = census.operand_check(t, home, (fn[0], fn[1], [(off, kind, near, add)], fn[3], fn[4]), a)
                if dests is not None or not wrong:
                    if i in home.relocs and any(at <= x < at + (size or len(home.bytes(i))) for x in home.relocs[i]) and 'jump-table' not in counts:
                        how = relocated(t, home, i, at, size or len(home.bytes(i)) - at, dest)
                    elif 'jump-table' in counts:
                        how = 'jump table' if dests is None else None
                    elif size or counts.get('constant'):
                        n = size
                        if not n:
                            n = s['sh_entsize'] - at % s['sh_entsize'] if s['sh_flags'] & 16 and not s['sh_flags'] & 32 else len(home.bytes(i)) - at
                            if s['sh_flags'] & 32:
                                n = home.bytes(i).index(b'\0', at) - at
                        want = home.bytes(i)[at:at + n]
                        how = f'{n} constant bytes' if t.read(dest, n) == want else None
        out.append(dict(offset=off, symbol=name, slot=slot, dest=dest, how=how))
        if not how:
            bad.append((off, name))
    return out, bad


def compare(t, objs, case):
    a = int(case['start'], 16)
    end = t.fde[a]
    found = [(o, f) for o in objs for f in o.funcs if re.search(case['symbol'], f[0])]
    good = [(o, f) for o, f in found if equal(t, f, a)]
    assert good, (case['start'], [len(f[1]) for _, f in found], end - a)
    obj, fn = good[0]
    rel = census.rows_for(fn)
    native = t.read(a, end - a)
    r = byte_progress.compare(fn[1], native, rel)
    assert r['relocation_qualified'] and all(k in census.PC + census.GOT for _, k, _, _ in fn[2])
    rows, bad = bind(t, objs, obj, fn, a)
    assert {b[1] for b in bad} <= set(case.get('open', [])), bad
    names = collections.defaultdict(set)
    for x, (_, kind, sym, add) in zip(rows, fn[2]):
        names[x['symbol'], obj.referent(sym, add + 4)[1] if not sym.name else 0, kind in census.GOT].add(x['slot'] or x['dest'])
    assert all(len(v) == 1 for v in names.values()), {k: v for k, v in names.items() if len(v) > 1}
    if not hasattr(t, 'image'):
        t.image = unwind.load_target()
    compiled = unwind.Object(obj.path.read_bytes())
    frame = next(compiled.frame(n, o) for names_, n, o, size in compiled.functions() if fn[0] in names_ and size == end - a)
    different = unwind.differences(frame, t.image.frame(a))
    # controls
    ok = lambda b, n, f: len(b) == len(n) and byte_progress.compare(b, n, f)['relocation_qualified']
    assert not ok(fn[1], t.read(a + 1, end - a), rel) and not ok(fn[1][:-1], native, rel)
    free = next(i for i in range(len(native)) if not any(q['offset'] <= i < q['offset'] + 4 for q in rel))
    assert not ok(bytes([fn[1][k] ^ (k == free) for k in range(len(native))]), native, rel)
    omitted = sum(not ok(fn[1], native, rel[:i] + rel[i + 1:]) for i in range(len(rel)))
    moved = 0
    base = [x['slot'] or x['dest'] for x in rows]
    skipped = {x['offset'] for x in rows if not x['how'] or x['how'] in ('jump table', 'data slot') or x['how'].startswith(('writable', 'registered, '))}
    for i, x in enumerate(rows):
        if x['offset'] in skipped:
            continue
        d = list(base)
        d[i] += 16 if x['slot'] is None else 8
        moved += bind(t, objs, obj, fn, a, d, i)[0][0]['how'] != x['how']
    return obj, fn, dict(start=a, end=end, component=case['component'], dependency=case.get('dependency'),
                         symbol=census.demangle([fn[0]])[0][:400], mangled=fn[0], body_sha256=sha(fn[1]),
                         target_body_sha256=sha(native), raw_equal_bytes=r['raw_equal_bytes'],
                         equal_non_relocation_bytes=r['equal_non_relocation_bytes'],
                         relocations=[{k: v for k, v in q.items() if k != 'symbol'} for q in rel], bindings=rows,
                         unwind_differences=sorted(different), omitted_field_rejected=omitted, moved_destination_rejected=[moved, len(rows) - len(skipped)])


def run(t, cases, folder):
    objs = load(folder)
    pool, rows, where = bytearray(), [], {}
    for case in cases:
        _, fn, row = compare(t, objs, case)
        row['offset'] = where.setdefault(fn[1], len(pool))
        if row['offset'] == len(pool):
            pool += fn[1]
        rows.append(row)
    return bytes(pool), dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=sum(w['end'] - w['start'] for w in rows),
                             raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows), windows=rows)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('packet', type=Path)
    p.add_argument('dirs', nargs='+', type=Path)
    p.add_argument('--write', action='store_true')
    a = p.parse_args()
    assert __debug__
    t = Node()
    cases = json.loads((a.packet / 'cases.json').read_text(encoding="utf-8"))
    pool, doc = run(t, cases, a.dirs[0])
    norm = lambda d: re.sub(r'(17h[0-9a-f]{16}E|\.llvm\.\d+|Cs[0-9A-Za-z]{8,13}_|anon\.[0-9a-f]+\.)', '', json.dumps(d))
    for d in a.dirs[1:]:
        other = run(t, cases, d)
        assert other[0] == pool and norm(other[1]) == norm(doc), 'builds differ'
    text = json.dumps(doc, indent=1) + '\n'
    if a.write:
        (a.packet / 'bodies.bin').write_bytes(pool)
        (a.packet / 'census.json').write_text(text, encoding="utf-8")
    assert (a.packet / 'bodies.bin').read_bytes() == pool and norm(json.loads((a.packet / 'census.json').read_text(encoding="utf-8"))) == norm(doc)
    for w in doc['windows']:
        n = w['end'] - w['start']
        print(f"{w['start']:#x}-{w['end']:#x} {n} B, {w['raw_equal_bytes']} raw equal, {w['equal_non_relocation_bytes']}/{n - 4 * len(w['relocations'])}"
              f" outside {len(w['relocations'])} fields; {w['omitted_field_rejected']} omitted fields and"
              f" {w['moved_destination_rejected'][0]}/{w['moved_destination_rejected'][1]} moved destinations rejected; unwind"
              f" {'differs in ' + ' '.join(w['unwind_differences']) if w['unwind_differences'] else 'equal'}; {w['symbol'][:120]}")
        for b in w['bindings']:
            print(f"  +{b['offset']:#x} {hex(b['slot']) + ' -> ' if b['slot'] else ''}{hex(b['dest']) if b['dest'] else '-'} {b['how']}")
    print('windows', doc['windows_total'], 'bytes', doc['bytes_total'], 'raw', doc['raw_equal_bytes'], 'builds', len(a.dirs))


if __name__ == '__main__':
    main()
