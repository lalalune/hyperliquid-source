#!/usr/bin/env python3
"""Rebuild the harness of this packet and compare functions with node #115 (files are only read, nothing is executed).

check.py              recheck bodies.bin and records.json against the node binary, with corruption controls
check.py --rebuild    also build the harness (rustc 1.95.0, no linker needed) and require the same bodies and records
check.py --write      build and write bodies.bin and records.json
"""
import argparse, bisect, hashlib, io, json, os, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

GOT, WIDTH = (9, 41, 42), {1: 8, 2: 4, 4: 4, 9: 4, 10: 4, 11: 4, 41: 4, 42: 4}
sha = lambda b: hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        assert sha(self.data) == SHA, 'wrong target'
        self.sec = [s for s in sections(self.data) if s.get('address', s.get('addr', 0))]
        self.key = 'address' if 'address' in self.sec[0] else 'addr'
        rows = fde_extents(self.data)[1]

        self.fde = {r['start']: r['end'] for r in rows}
        self.rel = {}
        for s in self.sec:
            if s['name'] == '.rela.dyn':
                raw = self.data[s['offset']:s['offset'] + s['size']]
                self.rel = {o: a for o, i, a in struct.iter_unpack('<QQq', raw) if i & 0xffffffff == 8}

    def read(self, a, n):
        for s in self.sec:
            if s[self.key] <= a < s[self.key] + s['size'] and s['name'] not in ('.bss', '.tbss'):
                o = s['offset'] + a - s[self.key]
                return self.data[o:o + n]
        return b''


class Obj:
    """Minimal ELF64 relocatable reader: functions, data sections, relocations."""
    def __init__(self, path):
        d = self.d = Path(path).read_bytes()
        off, = struct.unpack_from('<Q', d, 40); n, = struct.unpack_from('<H', d, 60); names, = struct.unpack_from('<H', d, 62)
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', d, off + 64 * i) for i in range(n)]
        st = lambda t, o: d[self.sh[t][4] + o:d.index(b'\0', self.sh[t][4] + o)].decode()
        self.name = [st(names, s[0]) for s in self.sh]
        self.sym, self.rela = [], {}
        for s in self.sh:
            if s[1] == 2:
                for k in range(s[5] // 24):
                    nm, info, _, shn, val, size = struct.unpack_from('<IBBHQQ', d, s[4] + 24 * k)
                    self.sym.append((st(s[6], nm), info & 15, shn, val, size))
        for s in self.sh:
            if s[1] == 4:
                self.rela[s[7]] = [struct.unpack_from('<QQq', d, s[4] + 24 * k) for k in range(s[5] // 24)]

    def bytes(self, sec, a=0, n=None):
        s = self.sh[sec]
        return b'\0' * s[5] if s[1] == 8 else self.d[s[4] + a:s[4] + (s[5] if n is None else a + n)]

    def rows(self, sec, a, n):
        out = []
        for o, i, ad in sorted(self.rela.get(sec, [])):
            if a <= o < a + n:
                y = self.sym[i >> 32]
                out.append((o - a, i & 0xffffffff, ad, y))
        return out

    def functions(self):
        for y in self.sym:
            if y[1] == 2 and 0 < y[2] < 0xff00:
                yield y


def unpack(archive, out):
    d, at, n = archive.read_bytes(), 8, 0
    while at < len(d):
        size = int(d[at + 48:at + 58]); body = d[at + 60:at + 60 + size]; at += 60 + size + (size & 1); n += 1
        if body[:4] == b'\x7fELF': (out / f'{n:04}.o').write_bytes(body)


class Build:
    def __init__(self, cfg, out):
        keep = out / 'objects'; keep.mkdir()
        link = out / 'keep.sh'
        link.write_text('#!/bin/bash\nfor a in "$@"; do case "$a" in @*) while IFS= read -r l; do l="${l//\\"/}"; case "$l" in *.rcgu.o) cp "$l" "%s/";; esac; done < "${a#@}";; *.rcgu.o) cp "$a" "%s/";; esac; done\nprev=""; for a in "$@"; do [ "$prev" = -o ] && : > "$a"; prev="$a"; done; exit 0\n' % (keep, keep))
        link.chmod(0o755)
        if 'cargo' in cfg:  # a workspace: build a copy, keep the objects of the final link
            shutil.copytree(HERE / cfg['cargo'], out / 'src')
            env = dict(os.environ, CARGO_INCREMENTAL='0', CARGO_TARGET_DIR=str(out / 'target'), RUSTFLAGS=cfg.get('rustflags', ''),
                       CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(link))
            subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--target', 'x86_64-unknown-linux-gnu', *cfg.get('cargo_args', [])],
                           cwd=out / 'src', env=env, check=True)
        for c in cfg.get('crates', []):
            cmd = ['rustc', '+1.95.0', '--target', 'x86_64-unknown-linux-gnu', '--edition', c.get('edition', '2021'), '-A', 'warnings',
                   '-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', f'codegen-units={c["units"]}', '--crate-name', c['name'], '--out-dir', str(out)]
            for e in c.get('extern', []): cmd += ['--extern', f'{e}={out}/lib{e}.rlib']
            for e in c.get('cfg', []): cmd += ['--cfg', e]
            if 'rlib' in c:  # no link step: take the objects out of the archive
                subprocess.run(cmd + ['--crate-type', 'rlib', '-C', 'relocation-model=pie', str(HERE / c['file'])], check=True, env=dict(os.environ, CARGO_INCREMENTAL='0'))
                if c['rlib']: unpack(out / f'lib{c["name"]}.rlib', keep)
                continue
            cmd += ['--crate-type', 'rlib', '-C', 'linker-plugin-lto'] if c.get('lib') else ['-C', 'lto=thin', '-C', f'linker={link}']
            subprocess.run(cmd + [str(HERE / c['file'])], check=True, env=dict(os.environ, CARGO_INCREMENTAL='0'))
        self.objs = [Obj(p) for p in sorted(keep.glob('*.o'))]
        self.defs = {}
        for o in self.objs:
            for y in o.functions(): self.defs.setdefault(y[0], (o, y))

    def find(self, part):
        hits = [(o, y) for o in self.objs for y in o.functions() if part in y[0]]
        form = lambda o, y: (o.bytes(y[2], y[3], y[4]), [r[:3] for r in o.rows(y[2], y[3], y[4])])
        assert hits and all(form(*h) == form(*hits[0]) for h in hits), (part, [y[0] for _, y in hits])
        return min(hits, key=lambda h: h[1][0])


def differing(body, target, rels):
    mask = {r['offset'] + k for r in rels for k in range(r['width'])}
    return [i for i in range(len(target)) if i not in mask and body[i] != target[i]]


def destination(node, start, r):
    f, = struct.unpack('<i', node.read(start + r['offset'], 4))
    d = start + r['offset'] + f - r['addend']
    return node.rel.get(d, d) if r['type'] in GOT else d


def location(node, a):
    if a not in node.rel: return None
    n, line, col = struct.unpack('<QII', node.read(a + 8, 16))
    return f'{node.read(node.rel[a], n).decode()}:{line}:{col}' if n < 200 else None


def referent(b, o, node, r, y, dest, cfg, fn, code):
    """What the harness has at the operand and whether the node has the same there."""
    name = y[0] or (o.name[y[2]] if 0 < y[2] < 0xff00 else '')
    for pat, (want, basis) in cfg.get('externs', {}).items():
        if re.fullmatch(pat, name):
            return dict(status='named' if int(want, 0) == dest else 'WRONG', basis=basis)
    fo, fy = (o, y) if y[1] == 2 and 0 < y[2] < 0xff00 else b.defs.get(name, (None, None))
    if y[1] == 3 and o.name[y[2]].startswith('.text'):
        at = r['addend'] + 4
        fo, fy = o, next((z for z in o.functions() if z[2] == y[2] and z[3] == at), None); name = fy[0] if fy else name
    if fo and fy:
        body = fo.bytes(fy[2], fy[3], fy[4]); size = node.fde.get(dest, dest) - dest
        rel = [dict(offset=a, type=t, width=WIDTH[t]) for a, t, _, _ in fo.rows(fy[2], fy[3], fy[4])]
        same = size == len(body) and not differing(body, node.read(dest, size), rel)
        return dict(function=fy[0], status='equal body' if same else 'different body', built=len(body), node=size)
    if 0 < y[2] < 0xff00:
        s = o.sh[y[2]]; at = y[3] + r['addend'] + 4; raw = o.bytes(y[2])[at:]
        rel = o.rows(y[2], at, len(raw)); size = y[4] or len(raw); raw = raw[:size]
        got = node.read(dest, size)
        mask = {a + k for a, t, _, _ in rel for k in range(8)}
        same = len(got) == size and all(raw[i] == got[i] for i in range(size) if i not in mask)
        loc = location(node, dest) if rel and size == 24 else None
        if loc:
            z = rel[0]; q = o.bytes(z[3][2])[z[3][3] + z[2]:]; n, line, col = struct.unpack('<QII', raw[8:24])
            return dict(status='location', node=loc, built=f'{Path(q[:n].decode()).name}:{line}:{col}')
        if not rel: return dict(status='equal data' if same else 'DIFFERENT DATA', bytes=size, text=raw[:60].decode('latin1') if size < 200 else '')
        if rel and all(e[1] == 2 and e[3][2] == code for e in rel):  # jump table: offsets inside the function
            built = [e[2] - e[0] - fn[1] for e in rel]
            have = [struct.unpack('<i', node.read(dest + e[0], 4))[0] + dest - fn[0] for e in rel]
            return dict(status='equal jump table' if built == have else 'DIFFERENT DATA', bytes=size, targets=built)
        return dict(status='table', bytes=size, same_outside_pointers=same, entries=[dict(built=e[3][0], node=hex(node.rel.get(dest + e[0], 0))) for e in rel])
    return dict(status='UNKNOWN')


def records(cfg, node, b):
    out, blob = [], b''
    for c in cfg['cases']:
        start = int(c['address'], 0); end = node.fde[start]; o, y = b.find(c['symbol']); body = o.bytes(y[2], y[3], y[4])
        rows = o.rows(y[2], y[3], y[4]); rels, ops = [], []
        for a, t, ad, z in rows:
            r = dict(offset=a, type=t, addend=ad, width=WIDTH[t], symbol=z[0] or (o.name[z[2]] if z[2] < 0xff00 else ''))
            dest = destination(node, start, r)
            rels.append(r); ops.append(dict(offset=a, symbol=r['symbol'], destination=hex(dest), **referent(b, o, node, r, z, dest, cfg, (start, y[3]), y[2])))
        target = node.read(start, end - start); assert len(body) == len(target), (c['address'], len(body), len(target))
        q = compare(body, target, rels)
        out.append(dict(address=c['address'], start=start, end=end, size=end - start, symbol=y[0], bodies_offset=len(blob), target_body_sha256=sha(target),
                        source_body_sha256=sha(body), raw_equal_bytes=q['raw_equal_bytes'], relocation_qualified=q['relocation_qualified'],
                        differing_outside_relocations=len(differing(body, target, rels)), relocations=rels, operands=ops))
        blob += body
    return dict(target_sha256=SHA, records=out), blob


def verify():
    node = Node(); doc = json.loads((HERE / 'records.json').read_text()); blob = (HERE / 'bodies.bin').read_bytes()
    placed = (HERE / 'placed.bin').read_bytes(); assert len(placed) == len(blob)
    cases = json.loads((HERE / 'build.json').read_text())['cases']
    assert doc['target_sha256'] == SHA, 'records target'
    assert [r['address'] for r in doc['records']] == [c['address'] for c in cases], 'records are not exactly the build.json cases'
    assert [r['bodies_offset'] for r in doc['records']] == [sum(x['size'] for x in doc['records'][:i]) for i in range(len(doc['records']))], 'record offsets'
    assert len(blob) == sum(r['size'] for r in doc['records']), 'bodies.bin length'
    for r in doc['records']:
        assert len(r['relocations']) == len(r['operands']), r['address']
    for r in doc['records']:
        body = blob[r['bodies_offset']:r['bodies_offset'] + r['size']]; target = node.read(r['start'], r['size'])
        assert node.fde[r['start']] == r['end'] and sha(body) == r['source_body_sha256'] and sha(target) == r['target_body_sha256']
        assert not differing(body, target, r['relocations']) and compare(body, target, r['relocations'])['relocation_qualified']
        for f, o in zip(r['relocations'], r['operands']): assert hex(destination(node, r['start'], f)) == o['destination'], o
        mask = {f['offset'] + k for f in r['relocations'] for k in range(f['width'])}; caught = 0
        for i in range(r['size']):
            if i in mask: continue
            bad = bytearray(body); bad[i] ^= 1; caught += differing(bytes(bad), target, r['relocations']) == [i]
        assert caught == r['size'] - len(mask)
        print(f'{r["address"]}: {r["size"]} bytes, {r["raw_equal_bytes"]} raw-equal, {len(mask)} relocation bytes in {len(r["relocations"])} fields, '
              f'0 differing outside; {caught} single-byte changes rejected')
        full = bytearray(body)  # the object body with every checked destination written into its field
        for f, o in zip(r['relocations'], r['operands']):
            struct.pack_into('<i', full, f['offset'], struct.unpack('<i', node.read(r['start'] + f['offset'], 4))[0])
        assert full == placed[r['bodies_offset']:r['bodies_offset'] + r['size']] == target
        n = {}
        for o in r['operands']: n[o['status']] = n.get(o['status'], 0) + 1
        print('  operands:', ', '.join(f'{v} {k}' for k, v in sorted(n.items())))
    return doc


def main():
    p = argparse.ArgumentParser(); p.add_argument('--rebuild', action='store_true'); p.add_argument('--write', action='store_true'); a = p.parse_args()
    if a.rebuild or a.write:
        cfg = json.loads((HERE / 'build.json').read_text())
        with tempfile.TemporaryDirectory() as t:
            doc, blob = records(cfg, Node(), Build(cfg, Path(t)))
        if a.write:
            (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n')
            (HERE / 'bodies.bin').write_bytes(blob)
            full, node = bytearray(blob), Node()
            for r in doc['records']:
                assert not r['differing_outside_relocations'], r['address']
                for f in r['relocations']: full[r['bodies_offset'] + f['offset']:r['bodies_offset'] + f['offset'] + 4] = node.read(r['start'] + f['offset'], 4)
            (HERE / 'placed.bin').write_bytes(full)
        else:
            old = json.loads((HERE / 'records.json').read_text())
            assert blob == (HERE / 'bodies.bin').read_bytes(), 'rebuilt bodies differ'
            strip = lambda d: [{k: v for k, v in r.items() if k not in ('relocations', 'operands', 'symbol')} for r in d['records']]
            assert strip(old) == strip(doc)
            print('rebuilt bodies are identical')
    verify()


if __name__ == '__main__':
    main()
