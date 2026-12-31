#!/usr/bin/env python3
"""Check the #115 spot book reference collector 0x2360700 against its Rust rebuild.

--verify    (default) compare body.bin with the target and resolve every relocated field
--rebuild   also compile book_refs.rs twice and require body.bin and its relocations again,
            then compile the control without the alignment fact
--generate  rewrite body.bin and records.json from a build
Static only: neither the node nor the compiled Rust is run.
"""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2360700, 0x2360833
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
FLAGS = ['--edition=2021', '--target', 'x86_64-unknown-linux-gnu', '-C', 'opt-level=3',
         '-C', 'overflow-checks=yes', '-C', 'embed-bitcode=yes']
CONTROL_BYTES = 315
# Field offset -> (part of the compiled symbol name, #115 slot or address, its final destination).
FIELDS = {
    61: ('handle_error', 0x64df498, 0x141e264),
    95: ('_rjem_malloc', 0x64df480, 0x6355830),
    117: ('_rjem_mallocx', 0x64df590, 0x63577f0),
    243: ('Location', 0x6437528, ('l1/src/books.rs', 14, 16)),
    252: ('panic_bounds_check', 0x64df620, 0x1680cbf),
    269: ('handle_error', 0x64df498, 0x141e264),
    295: ('_rjem_sdallocx', 0x64df4a0, 0x635de30),
    303: ('_Unwind_Resume', 0x63f0a50, '_Unwind_Resume'),
}


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self, data):
        if sha(data) != SHA256:
            raise ValueError('target digest differs')
        self.data, self.secs = data, sections(data)
        self.rela = {}
        for name in ('.rela.dyn', '.rela.plt'):
            for s in self.secs:
                if s['name'] == name:
                    for o in range(s['offset'], s['offset'] + s['size'], 24):
                        slot, info, addend = struct.unpack_from('<QQq', data, o)
                        self.rela[slot] = (info & 0xffffffff, info >> 32, addend)

    def read(self, va, n):
        for s in self.secs:
            if s['address'] and s['type'] != 8 and s['address'] <= va < s['address'] + s['size']:
                o = s['offset'] + va - s['address']
                return self.data[o:o + n]
        raise ValueError(f'unmapped address {va:#x}')

    def relative(self, slot):
        kind, _, addend = self.rela.get(slot, (None, None, None))
        if kind != 8:
            raise ValueError(f'no relative relocation at {slot:#x}')
        return addend

    def location(self, va):
        n, line, col = struct.unpack('<QII', self.read(va + 8, 16))
        return self.read(self.relative(va), n).decode(), line, col

    def plt_name(self, va):
        code = self.read(va, 16)
        i = code.index(b'\xff\x25')
        slot = va + i + 6 + struct.unpack_from('<i', code, i + 2)[0]
        kind, sym, _ = self.rela[slot]
        if kind != 7:
            raise ValueError('not a PLT slot')
        one = {s['name']: s for s in self.secs}
        name = struct.unpack_from('<I', self.data, one['.dynsym']['offset'] + 24 * sym)[0]
        at = one['.dynstr']['offset'] + name
        return self.data[at:self.data.index(b'\0', at)].decode()


def object_function(obj, needle):
    """The section, relocations and symbol names of the one function whose symbol has `needle`."""
    shoff = struct.unpack_from('<Q', obj, 40)[0]
    size, count, names = struct.unpack_from('<HHH', obj, 58)
    sh = [struct.unpack_from('<IIQQQQIIQQ', obj, shoff + i * size) for i in range(count)]

    def text(table, at):
        at += sh[table][4]
        return obj[at:obj.index(b'\0', at)].decode()

    hits = [i for i, s in enumerate(sh) if text(names, s[0]).startswith('.text.') and needle in text(names, s[0])]
    if len(hits) != 1:
        return None
    i = hits[0]
    body, rows = obj[sh[i][4]:sh[i][4] + sh[i][5]], []
    for r in sh:
        if r[1] == 4 and r[7] == i:
            symtab = r[6]
            for o in range(r[4], r[4] + r[5], 24):
                at, info, addend = struct.unpack_from('<QQq', obj, o)
                st_name, _, _, shndx, value, _ = struct.unpack_from(
                    '<IBBHQQ', obj, sh[symtab][4] + 24 * (info >> 32))
                name = text(sh[symtab][6], st_name)
                if not name or name.startswith(('.L', 'anon.', 'alloc_')):
                    name = 'Location'
                rows.append({'offset': at, 'width': 4, 'kind': info & 0xffffffff, 'addend': addend, 'symbol': name})
    return body, sorted(rows, key=lambda x: x['offset'])


def build(control=False):
    out = subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True, check=True).stdout.strip()
    if out != TOOLCHAIN:
        raise SystemExit(f'unexpected toolchain: {out}')
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        cfg = ['--cfg', 'plain'] if control else []
        base = ['rustc', '+1.95.0', *FLAGS]
        subprocess.run([*base, *cfg, '--check-cfg', 'cfg(plain)', '--crate-name', 'book_refs', '--crate-type=rlib',
                        '-C', 'relocation-model=pie', '-C', 'codegen-units=1', str(HERE / 'book_refs.rs'),
                        '--out-dir', str(tmp)], check=True, cwd=tmp)
        (tmp / 'main.rs').write_text('fn main() {\n    std::hint::black_box(book_refs::KEEP);\n}\n')
        # The unresolved allocator is never linked: `true` stands in for the linker.
        subprocess.run([*base, '--crate-type=bin', '--extern', 'book_refs=libbook_refs.rlib', '-L', 'dependency=.',
                        '-C', 'lto=thin', '-C', 'save-temps', '--emit=obj,link', '-C', f'linker={shutil.which("true")}',
                        'main.rs', '--out-dir', '.'], check=True, cwd=tmp, stderr=subprocess.DEVNULL)
        found = [f for p in tmp.glob('*.rcgu.o') if (f := object_function(p.read_bytes(), 'collect_pairs'))]
        if len(found) != 1:
            raise SystemExit(f'{len(found)} compiled functions')
        return found[0]


def inspect(data, body, rels):
    """Compare the body and require each relocated field to reach the expected #115 object."""
    node = Node(data)
    target = node.read(START, END - START)
    if len(body) != len(target):
        raise ValueError('extent differs')
    result = compare(body, target, [{k: r[k] for k in ('offset', 'width', 'kind', 'addend')} for r in rels])
    if not result['relocation_qualified']:
        raise ValueError('bytes outside relocated fields differ')
    if [r['offset'] for r in rels] != sorted(FIELDS):
        raise ValueError('relocated fields differ')
    for r in rels:
        symbol, first, last = FIELDS[r['offset']]
        if symbol not in r['symbol'] or r['addend'] != -4:
            raise ValueError(f'source reference at +{r["offset"]} differs')
        at = START + r['offset']
        reached = at + 4 + struct.unpack('<i', node.read(at, 4))[0]
        if reached != first:
            raise ValueError(f'target reference at +{r["offset"]} differs')
        if isinstance(last, tuple):
            final = node.location(first)
        elif isinstance(last, str):
            final = node.plt_name(first)
        else:
            final = node.relative(first)
        if final != last:
            raise ValueError(f'destination at +{r["offset"]} differs')
    return {'bytes': len(body), 'raw_equal_bytes': result['raw_equal_bytes'],
            'relocation_bytes': result['relocation_bytes'], 'non_relocation_differences': 0}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for flag in ('--verify', '--rebuild', '--generate'):
        ap.add_argument(flag, action='store_true')
    a = ap.parse_args()
    data = (ROOT / TARGET).read_bytes()
    if a.generate:
        body, rels = build()
        doc = {'schema_version': 1, 'target_sha256': SHA256, 'start': hex(START), 'end': hex(END),
               'toolchain': TOOLCHAIN, 'body_sha256': sha(body), 'relocations': rels, 'result': inspect(data, body, rels)}
        (HERE / 'body.bin').write_bytes(body)
        (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n')
    body, doc = (HERE / 'body.bin').read_bytes(), json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
    if doc['body_sha256'] != sha(body) or doc['result'] != inspect(data, body, doc['relocations']):
        raise SystemExit('FAIL: records differ')
    print(f'PASS {START:#x}..{END:#x}: {doc["result"]}; {len(FIELDS)} destinations')
    if a.rebuild:
        for n in (1, 2):
            again, rels = build()
            plain = [{k: v for k, v in r.items() if k != 'symbol'} for r in rels]
            if again != body or plain != [{k: v for k, v in r.items() if k != 'symbol'} for r in doc['relocations']]:
                raise SystemExit('FAIL: rebuild differs')
            print(f'PASS rebuild {n}: {len(again)} bytes, sha256 {sha(again)}')
        control = build(control=True)[0]
        if len(control) != CONTROL_BYTES:
            raise SystemExit('FAIL: control differs')
        print(f'PASS control without the alignment fact: {len(control)} bytes, no match')


if __name__ == '__main__':
    main()
