"""RE-015 / issue 3909: compare harness functions with node 115 FDEs, operand by operand.

Static analysis only: artifacts/node/115/hl-node is read, never executed. functions.json lists the pairs.
  verify.py --build   rebuild the harness (cargo +1.95.0, --emit-relocs), write ours.bin and ours.json
  verify.py           recompute records.json from the node and the committed ours.* files
  verify.py --check   recompute and require equality with the committed records.json (no compiler)
ours.bin holds each harness function exactly as the link produced it. The mask is the .rela.text records the
linker emitted for that function. No node byte is written into any source file.
"""
from __future__ import annotations

import hashlib, io, json, os, struct, subprocess, sys, tempfile
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/fde_extents.py').exists())
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import fde_extents  # noqa: E402

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

SPEC = json.loads((HERE / 'functions.json').read_text(), object_pairs_hook=_strict_object_pairs_269_0204)
NODE = 'artifacts/node/115/hl-node'
NODE_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def sha(b): return hashlib.sha256(b).hexdigest()


def require(ok, msg):
    if not ok:
        raise SystemExit('FAIL: ' + msg)


class Elf:
    def __init__(self, data):
        self.data, self.elf = data, ELFFile(io.BytesIO(data))
        self.secs = [(s.name, s['sh_addr'], s['sh_size'], s['sh_offset'], s['sh_type']) for s in self.elf.iter_sections()]
        self.dyn = dict()
        sec = self.elf.get_section_by_name('.rela.dyn')
        syms = self.elf.get_section(sec['sh_link'])
        for r in sec.iter_relocations():
            name = syms.get_symbol(r['r_info_sym']).name if r['r_info_sym'] else ''
            self.dyn[r['r_offset']] = (r['r_addend'], name)
        self.plt = dict((r['r_offset'], syms.get_symbol(r['r_info_sym']).name)
                        for r in self.elf.get_section_by_name('.rela.plt').iter_relocations())
        _c, fdes = fde_extents.eh_frame_records(data, fde_extents.sections(data))
        self.ends = dict((f['start'], f['end']) for f in fdes)

    def section(self, va):
        return next((n for n, a, z, _o, _t in self.secs if a and a <= va < a + z), '')

    def read(self, va, n):
        for _n, a, z, o, t in self.secs:
            if t != 'SHT_NOBITS' and a and a <= va and va + n <= a + z:
                return self.data[o + va - a:o + va - a + n]
        raise KeyError(hex(va))


def operands(code, va):
    out, prev = [], None
    for x in MD.disasm(code, va):
        if prev and x.mnemonic == 'movsxd' and prev['mnem'] == 'lea':
            prev['table'] = True
        prev = None
        if x.disp_offset and 'rip' in x.op_str:
            prev = dict(field=x.address - va + x.disp_offset, target=x.address + x.size + x.disp, mnem=x.mnemonic, table=False)
        elif x.imm_offset and (x.mnemonic == 'call' or x.mnemonic[0] == 'j') and x.imm_size == 4:
            prev = dict(field=x.address - va + x.imm_offset, target=x.operands[0].imm, mnem=x.mnemonic, table=False)
        if prev:
            out.append(prev)
    return [o for o in out if not va <= o['target'] < va + len(code)]


def masked(code, va):
    body = bytearray(code)
    for o in operands(code, va):
        body[o['field']:o['field'] + 4] = bytes(4)
    return bytes(body)


def describe(e, o, va, spec):
    """What an operand reaches, in terms that do not depend on addresses."""
    t = o['target']
    if o['table']:
        n = spec['table_entries']
        return dict(kind='jump table', entries=[t + c - va for c in struct.unpack('<%di' % n, e.read(t, 4 * n))])
    return reach(e, t, spec.get('lengths', dict()).get(str(o['field'])), 0)


def reach(e, t, length, depth):
    sec = e.section(t)
    if sec == '.got':
        addend, name = e.dyn.get(t, (0, ''))
        if name:
            return dict(kind='GOT import', name=name)
        return dict(kind='GOT', to=reach(e, addend, None, depth + 1))
    if sec == '.text':
        require(t in e.ends, 'code operand %s is not an FDE start' % hex(t))
        code = e.read(t, e.ends[t] - t)
        insns = [x.mnemonic + ' ' + ('' if 'rip' in x.op_str or (x.mnemonic[0] in 'cj' and x.op_str[:2] == '0x') else x.op_str)
                 for x in MD.disasm(code, t)]
        return dict(kind='function', size=len(code), masked_sha256=sha(masked(code, t)), instructions=len(insns),
                    instructions_sha256=sha(chr(10).join(insns).encode()))
    if sec == '.plt':
        jmp = next(MD.disasm(e.read(t, 16), t))
        return dict(kind='PLT import', name=e.plt[jmp.address + jmp.size + jmp.disp])
    if sec == '.rodata':
        require(length is not None, 'no length declared for the .rodata operand %s' % hex(t))
        return dict(kind='bytes', hex=e.read(t, length).hex())
    require(sec == '.data.rel.ro' and depth < 3, 'unexpected operand section %s' % sec)
    n = (length or 32) // 8
    raw, words = struct.unpack('<%dQ' % n, e.read(t, 8 * n)), []
    for k, w in enumerate(raw):
        if t + 8 * k in e.dyn:
            p = e.dyn[t + 8 * k][0]
            words.append(reach(e, p, raw[k + 1] if e.section(p) == '.rodata' and k + 1 < n else None, depth + 1))
        else:
            words.append(w)
    return dict(kind='data', words=words)


def build():
    tdir = Path(os.environ.get('RE015_TARGET_DIR', Path(tempfile.gettempdir()) / 're015-evm-db-table-helpers-target'))
    # The RocksDB C library is never built or linked: rocks-sys only runs bindgen over the vendored c.h,
    # so its symbols stay undefined (the binary is never run) and every call site keeps its relocation.
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir),
               RUSTFLAGS='-C link-arg=-Wl,--emit-relocs -C link-arg=-Wl,--unresolved-symbols=ignore-all')
    env.setdefault('LIBCLANG_PATH', '/usr/lib/llvm-18/lib')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '-q'], cwd=HERE / SPEC['harness'], env=env, check=True)
    e = Elf((tdir / 'release' / SPEC['binary']).read_bytes())
    syms = [(s['st_value'], s['st_size'], s.name) for s in e.elf.get_section_by_name('.symtab').iter_symbols()
            if s['st_size'] and s['st_info']['type'] == 'STT_FUNC']
    sec = e.elf.get_section_by_name('.rela.text')
    names, rels, out, blob = e.elf.get_section(sec['sh_link']), list(sec.iter_relocations()), [], b''
    for f in SPEC['functions']:
        hits = [s for s in syms if all(x in s[2] for x in f['symbol'])]
        require(len(hits) == 1, '%s: %d harness symbols' % (f['symbol'], len(hits)))
        va, n, name = hits[0]
        code = e.read(va, n)
        rel = [dict(offset=r['r_offset'] - va, width=4, kind=r['r_info_type'], addend=r['r_addend'],
                    symbol=names.get_symbol(r['r_info_sym']).name) for r in rels if va <= r['r_offset'] < va + n]
        out.append(dict(symbol=name, offset=len(blob), size=n, sha256=sha(code), relocations=sorted(rel, key=lambda r: r['offset']),
                        operands=dict((str(o['field']), describe(e, o, va, f)) for o in operands(code, va))))
        blob += code
        print('build: %s %d B, %d relocations, sha256 %s' % (name, n, len(rel), sha(code)))
    (HERE / 'ours.bin').write_bytes(blob)
    (HERE / 'ours.json').write_text(json.dumps(out, indent=1) + chr(10))


def analyze():
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == NODE_SHA, 'node sha256 mismatch')
    node, blob, rows, by_size = Elf(data), (HERE / 'ours.bin').read_bytes(), [], dict()
    for a, b in node.ends.items():
        by_size.setdefault(b - a, []).append(a)
    for f, d in zip(SPEC['functions'], json.loads((HERE / 'ours.json').read_text(), object_pairs_hook=_strict_object_pairs_269_0204)):
        a, b = int(f['start'], 16), int(f['end'], 16)
        ours, code, ops = blob[d['offset']:d['offset'] + d['size']], node.read(a, b - a), []
        require(node.ends.get(a) == b, 'not one complete FDE: ' + f['start'])
        require(len(ours) == len(code) and sha(ours) == d['sha256'], 'size or digest of ' + f['start'])
        found = operands(code, a)
        require([r['offset'] for r in d['relocations']] == [o['field'] for o in found], 'relocation fields differ from node operands')
        cmp = byte_progress.compare(ours, code, d['relocations'])
        for o in found:
            n, m = describe(node, o, a, f), d['operands'][str(o['field'])]
            row = dict(field=o['field'], node_target=hex(o['target']), kind=n['kind'], equal=n == m)
            if n != m:
                row.update(node=n, ours=m)
            elif n['kind'] == 'jump table':
                row.update(entries=len(n['entries']), distinct_targets=len(set(n['entries'])))
            elif n['kind'] == 'bytes':
                row.update(hex=n['hex'])
            ops.append(row)
        twins = [hex(x) for x in sorted(by_size[b - a]) if x != a and masked(node.read(x, b - a), x) == masked(code, a)]
        rows.append(dict(start=f['start'], end=f['end'], size=b - a, node_sha256=sha(code), ours_symbol=d['symbol'],
                         ours_offset=d['offset'], ours_sha256=d['sha256'], raw_equal_bytes=cmp['raw_equal_bytes'],
                         relocation_qualified=cmp['relocation_qualified'], relocations=d['relocations'], operands=ops,
                         masked_equal_twins=twins))
    return dict(target=NODE, target_sha256=NODE_SHA, functions=rows)


def main():
    if '--build' in sys.argv:
        build()
    rec = analyze()
    text = json.dumps(rec, indent=1) + chr(10)
    if '--check' in sys.argv:
        require((HERE / 'records.json').read_text() == text, 'records.json drift')
        print('check: records.json reproduces')
    else:
        (HERE / 'records.json').write_text(text)
    for f in rec['functions']:
        print('%s..%s %d B: raw equal %d, relocation fields %d, relocation-qualified %s, twins %s' % (
            f['start'], f['end'], f['size'], f['raw_equal_bytes'], len(f['relocations']), f['relocation_qualified'], f['masked_equal_twins']))
        for o in f['operands']:
            print('  ', json.dumps(o, sort_keys=True))


if __name__ == '__main__':
    main()
