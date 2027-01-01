#!/usr/bin/env python3
"""cap.py TAG DIR...: pair the compiled functions of one build with the audited windows (whole body equal outside relocation
fields) and store what each compiled operand refers to. The windows' own operands are not read here."""
import gzip, json, lzma, os, sys
from collections import defaultdict
from pathlib import Path
import lib
from lib import objects, spans, mask
import capstone
from capstone import x86
HERE = Path(__file__).resolve().parent
OUT = Path(os.environ.get('CAPS', HERE / 'caps'))


def windows():
    f = OUT.parent / 'windows.json.gz'
    if not f.exists():
        import engine as E, byte_progress as bp
        img = E.Image(); W = []
        for w in bp.load_registry(lib.ROOT)['windows']:
            if w['target'] == 'node115' and w.get('component') in ('transport', 'bridge', 'fees', 'action-wire') and not w.get('dependency'):
                W.append([w['start'], img.read(w['start'], w['end'] - w['start']).hex()])
        f.write_bytes(gzip.compress(json.dumps(W, sort_keys=True).encode()))
    by = defaultdict(list); every = OUT.parent / 'windows.all.xz'      # win.py: windows of every component, so that owner moves leave no gap
    for a, h in json.loads(lzma.decompress(every.read_bytes()) if every.exists() else gzip.decompress(f.read_bytes())):
        by[len(h) // 2].append((a, bytes.fromhex(h)))
    return by


def load(paths):
    seen = set()
    for p in paths:
        p = Path(p)
        for f in [p] if p.is_file() else sorted(p.rglob('*')):
            if not f.is_file() or 'no-opt' in f.name: continue
            if f.name.endswith('.gz'):
                got = [(f.name, gzip.decompress(f.read_bytes()))]
            elif f.suffix in ('.o', '.a', '.rlib') or f.suffix == '' and f.read_bytes()[:4] == b'\x7fELF':
                got = objects.archive(f)
            else: continue
            for name, d in got:
                if d[:6] == b'\x7fELF\x02\x01' and d[16:20] == b'\x01\x00\x3e\x00':
                    h = hash(d)
                    if h in seen: continue
                    seen.add(h); yield objects.Object(name, d)


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True


def tails(body):
    out = {}
    for i in md.disasm(body, 0):
        if i.disp_offset and any(p.type == x86.X86_OP_MEM and p.mem.base == x86.X86_REG_RIP for p in i.operands):
            out[i.address + i.disp_offset] = i.size - i.disp_offset
    return out


def run(tag, paths, by=None):
    by = by or windows()
    objs = list(load(paths)); c = lib.Compiled(objs); hits, table, index = defaultdict(list), [], {}
    done = {}
    for o in objs:
        rel = defaultdict(list)
        for _, f in o.funcs:
            if f[5] not in by: continue
            if f[3] not in rel: rel[f[3]] = o.rela(f[3])
            body = o.body(f[3])[f[4]:f[4] + f[5]]
            holes = [spans(k, off - f[4]) for off, k, _, _ in rel[f[3]] if f[4] <= off < f[4] + f[5]]
            m = mask(body, holes)
            same = [a for a, b in by[f[5]] if mask(b, holes) == m]
            if not same: continue
            fl = c.fields(o, f, tails(body))
            key = json.dumps(fl, sort_keys=True)
            if key not in index: index[key] = len(table); table.append(fl)
            for a in same:
                if (a, index[key]) in done: continue
                done[a, index[key]] = 1; hits[a].append([f[0], index[key]])
    OUT.mkdir(exist_ok=True)
    part = OUT / f'{tag}.part'; part.write_bytes(gzip.compress(json.dumps({'tag': tag, 'objects': len(objs), 'hits': {str(a): v for a, v in sorted(hits.items())}, 'fields': table}, sort_keys=True).encode(), 6)); part.rename(OUT / f'{tag}.json.gz')
    print(f'cap {tag}: {len(objs)} objects, {len(hits)} windows, {len(table)} field sets', flush=True)


if __name__ == '__main__':
    run(sys.argv[1], sys.argv[2:])
