"""RE-001 foundation/alloc: Vec<u64>::from_iter over L1Map<Address, V>::iter() values, node 0x5b89cf0 and 0x23659e0.

Both node copies (974 B each, same code apart from rip-relative and call displacements) collect
m.iter().map(|(_, v)| v).map(|v| g(v, *a, *b)) into a Vec<u64>; g is reached through GOT slot 0x64e5070
(RELATIVE 0x44ab020). probe.rs and callee.rs are built as two rlibs and linked into a small executable
with ThinLTO (rustc 1.95.0, opt-level 3, overflow checks, 16 codegen units, -Cllvm-args=-inline-threshold=100);
the compiled <Vec<T> as SpecFromIterNested<T, I>>::from_iter is compared with each FDE.

Relocation fields are masked and bound to the node:
  GOTPCREL  node slot must be R_X86_64_RELATIVE to an FDE start; _rjem_malloc / _rjem_sdallocx must reach the
            allocator slots 0x64df480 / 0x64df4a0; callee::g must reach slot 0x64e5070 in both copies
  PLT32 _Unwind_Resume  node target must be the PLT stub 0x63f0a50
  PLT32 local callee    node target must be an exact FDE start; btree Iter::next targets must be 543-byte
            functions that read the leaf length at +0x8ce (20-byte key, 184-byte value node layout)

    verify.py          replay rebuilt.hex against the target (relocation fields masked)
    verify.py --build  rebuild and check that the compiled body equals rebuilt.hex
    verify.py --write  rebuild and rewrite rebuilt.hex, records.json and offline.log
"""
import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X

SIZE = 974
COPIES = ((0x5B89CF0, (0x5575680, 0x5575F60)), (0x23659E0, (0x2B80E80, 0x2C32960)))
UNWIND_PLT = 0x63F0A50
ALLOC_SLOTS = {'_rjem_malloc': 0x64DF480, '_rjem_sdallocx': 0x64DF4A0}
G_SLOT = 0x64E5070
COMPONENT = 'action-dispatch'
LABEL = ('alloc (rustc 1.95.0) <Vec<u64> as SpecFromIterNested<u64, I>>::from_iter, I = '
         'Map<Map<L1Map::Iter<K, V>, |(_, v)| v>, |v| g(v, *a, *b)> (20-byte key, 184-byte value, layout stand-ins; '
         'g = GOT slot 0x64e5070 -> 0x44ab020, stand-in body); built with -inline-threshold=100 (0x%x)')
BASE = ['--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes']
FLAGS = BASE + ['-Ccodegen-units=16', '-Cllvm-args=-inline-threshold=100']
MAIN = chr(35) + '![no_main]\nextern crate probe;\n' + chr(35) + '[unsafe(no_mangle)]\npub extern "C" fn main() -> usize {\n    probe::keep()\n}\n'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def compile_all(tmp, flags):
    tmp = Path(tmp)
    src = (HERE / 'probe.rs').read_text().replace('../../../src/node115-base/src/l1_map.rs',
                                                    str(ROOT / 'src/node115-base/src/l1_map.rs'))
    (tmp / 'probe.rs').write_text(src)
    (tmp / 'callee.rs').write_text((HERE / 'callee.rs').read_text())
    (tmp / 'main.rs').write_text(MAIN)
    rc = ['rustc', '+1.95.0', *flags]
    run = dict(cwd=tmp, check=True, stderr=subprocess.DEVNULL)
    subprocess.run(rc + ['--crate-type=rlib', '--crate-name=callee', 'callee.rs', '--out-dir', '.'], **run)
    subprocess.run(rc + ['--crate-type=rlib', '--crate-name=probe', '--extern', 'callee=libcallee.rlib', '-L', '.',
                         'probe.rs', '--out-dir', '.'], **run)
    subprocess.run(rc + ['--crate-type=bin', '--crate-name=m', '-Clto=thin', '-Csave-temps',
                         '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', '--extern', 'probe=libprobe.rlib', '-L', '.',
                         'main.rs', '--out-dir', '.'], **run)


def collected(tmp):
    """The from_iter that values_collect calls, with its section bytes and relocations."""
    from elftools.elf.elffile import ELFFile
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(tmp).glob('m.probe.*.rcgu.o'))]
    target = None
    for elf in objs:
        st = elf.get_section_by_name('.symtab')
        for s in st.iter_symbols():
            if s.name == 'values_collect' and s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int):
                sec = elf.get_section(s['st_shndx'])
                for r in elf.get_section_by_name('.rela' + sec.name).iter_relocations():
                    name = st.get_symbol(r['r_info_sym']).name
                    if 'from_iter' in name:
                        target = name
    if target is None:
        return None
    for elf in objs:
        st = elf.get_section_by_name('.symtab')
        for s in st.iter_symbols():
            if s.name != target or s['st_info']['type'] != 'STT_FUNC' or not isinstance(s['st_shndx'], int):
                continue
            sec = elf.get_section(s['st_shndx'])
            if s['st_value'] != 0 or sec.data_size != s['st_size']:
                raise SystemExit('function does not fill its section')
            rel = []
            for r in elf.get_section_by_name('.rela' + sec.name).iter_relocations():
                sym = st.get_symbol(r['r_info_sym'])
                if sym['st_info']['type'] == 'STT_SECTION':
                    raise SystemExit('section-relative relocation in the function')
                rel.append({'offset': r['r_offset'], 'kind': r['r_info_type'], 'symbol': sym.name,
                            'addend': r['r_addend']})
            return target, sec.data(), rel
    return target, b'', []


def compare(img, start, body, rel):
    t = bytes(img.blob[img.offset(start):img.offset(start) + len(body)])
    assert all(0 <= r['offset'] <= len(body) - 4 for r in rel), 'mask offset'
    mask = set()
    for r in rel:
        mask.update(range(r['offset'], r['offset'] + 4))
    diff = [i for i in range(len(body)) if i not in mask and body[i] != t[i]]
    raw = sum(1 for i in range(len(body)) if body[i] == t[i])
    return t, diff, raw


def node_targets(img, start, rel):
    out = []
    for r in rel:
        o = img.offset(start + r['offset'])
        disp = int.from_bytes(bytes(img.blob[o:o + 4]), 'little', signed=True)
        out.append(start + r['offset'] + 4 + disp)
    return out


def bind(img, start, rel, log):
    relative = {slot: addend for slot, kind, addend, sym in img.relocations() if kind == 8}
    plt = img.named['.plt']
    seen, out = {}, []
    for r, t in zip(rel, node_targets(img, start, rel)):
        r = dict(r, node_target=t)
        sym = r['symbol']
        if seen.setdefault(sym, t) != t:
            raise SystemExit('%s reaches two node targets' % sym)
        if r['kind'] == 9:
            if sym in ALLOC_SLOTS and ALLOC_SLOTS[sym] != t:
                raise SystemExit('%s reaches GOT slot 0x%x' % (sym, t))
            if 'callee' in sym and t != G_SLOT:
                raise SystemExit('g reaches GOT slot 0x%x' % t)
            fn = relative.get(t)
            if fn is None:
                raise SystemExit('GOT slot 0x%x has no RELATIVE entry' % t)
            img.exact_fde(fn)
            r['binding'] = 'GOT RELATIVE 0x%x' % fn
        elif r['kind'] == 4 and sym == '_Unwind_Resume':
            if t != UNWIND_PLT or not plt['address'] <= t < plt['address'] + plt['size']:
                raise SystemExit('_Unwind_Resume reaches 0x%x' % t)
            r['binding'] = 'PLT _Unwind_Resume'
        elif r['kind'] == 4:
            s, e = img.exact_fde(t)
            if 'btree' in sym and 'Iter' in sym:
                code = bytes(img.blob[img.offset(s):img.offset(e)])
                if e - s != 543 or bytes.fromhex('0fb790ce080000') not in code:
                    raise SystemExit('Iter::next 0x%x is not the 20/184-byte layout' % s)
            r['binding'] = 'FDE 0x%x-0x%x' % (s, e)
        else:
            raise SystemExit('unexpected relocation %s' % r)
        out.append(r)
    for sym, t in sorted(seen.items(), key=lambda x: x[1]):
        b = next(r['binding'] for r in out if r['symbol'] == sym)
        log.append('  0x%x %-26s %s' % (t, b, sym[:96]))
    return out


def callers(img, start, fns):
    sites = []
    for f in fns:
        ps, pe = img.exact_fde(f)
        code = bytes(img.blob[img.offset(ps):img.offset(pe)])
        sites += [ps + i for i in range(len(code) - 4) if code[i] == 0xE8
                  and ps + i + 5 + int.from_bytes(code[i + 1:i + 5], 'little', signed=True) == start]
    return sites


def control(img, flags, what, log):
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
        compile_all(tmp, flags)
        got = collected(tmp)
    if got is None:
        log.append('control %s: values_collect calls no from_iter (inlined)' % what)
        return
    name, body, rel = got
    line = 'control %s: %d B' % (what, len(body))
    if len(body) == SIZE:
        line += ', non-relocation diffs %d' % len(compare(img, COPIES[0][0], body, rel)[1])
    log.append(line)


def records_from_build(img, log):
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
        compile_all(tmp, FLAGS)
        got = collected(tmp)
    if got is None or len(got[1]) != SIZE:
        raise SystemExit('compiled from_iter missing or not %d B' % SIZE)
    name, body, rel = got
    log.append('rustc +1.95.0 %s: callee.rs, probe.rs as rlibs; main.rs bin -Clto=thin -Csave-temps' % ' '.join(FLAGS))
    log.append('compiled %s %d B, relocation fields %d' % (name, len(body), len(rel)))
    recs = []
    for start, fns in COPIES:
        s, e = img.exact_fde(start)
        if e - s != SIZE:
            raise SystemExit('FDE size at 0x%x' % start)
        t, diff, raw = compare(img, start, body, rel)
        log.append('0x%x %d B  non-relocation diffs %d  raw-equal %d/%d' % (start, SIZE, len(diff), raw, SIZE))
        if diff:
            raise SystemExit('code differs at 0x%x: %s' % (start, diff[:16]))
        bound = bind(img, start, rel, log)
        sites = callers(img, start, fns)
        if len(sites) != len(fns):
            raise SystemExit('callers of 0x%x: %s' % (start, sites))
        log.append('0x%x called at %s' % (start, ', '.join('0x%x' % x for x in sites)))
        recs.append({'id': 'node115-l1map-values-collect-%x' % start, 'label': LABEL % start, 'component': COMPONENT,
                     'dependency': 'rust-alloc', 'source_kind': 'sysroot-crate rebuild (rustc 1.95.0)', 'start': start,
                     'end': start + SIZE, 'target_body_sha256': sha(t), 'source_body_sha256': sha(body),
                     'source_offset': 0, 'source_length': SIZE, 'raw_equal_bytes': raw, 'non_relocation_diffs': 0,
                     'harness_symbol': name, 'callers': list(fns),
                     'relocations': [dict(r, start=start, end=start + SIZE, source_offset=0,
                                          source_body_sha256=sha(body)) for r in bound]})
    for flags, what in ((BASE + ['-Ccodegen-units=16'], 'default inlining, 16 units'),
                        (BASE + ['-Ccodegen-units=4', '-Cllvm-args=-inline-threshold=100'], 'threshold 100, 4 units'),
                        (BASE + ['-Ccodegen-units=1', '-Cllvm-args=-inline-threshold=100'], 'threshold 100, 1 unit')):
        control(img, flags, what, log)
    return body, recs


def replay(img, blob, recs):
    bad = 0
    for r in recs:
        body = blob[r['source_offset']:r['source_offset'] + r['source_length']]
        t, diff, raw = compare(img, r['start'], body, r['relocations'])
        ok = sha(body) == r['source_body_sha256'] and sha(t) == r['target_body_sha256']
        ok = ok and not diff and raw == r['raw_equal_bytes']
        ok = ok and node_targets(img, r['start'], r['relocations']) == [x['node_target'] for x in r['relocations']]
        bad += not ok
        print('0x%x %s raw-equal %d/%d' % (r['start'], 'ok' if ok else 'FAIL', raw, len(body)))
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    img = X.load_image()
    hexf, recf = HERE / 'rebuilt.hex', HERE / 'records.json'
    blob = bytes.fromhex(hexf.read_text().strip()) if hexf.exists() else b''
    recs = json.loads(recf.read_text())['records'] if recf.exists() else []
    if a.build or a.write:
        log = []
        nb, nr = records_from_build(img, log)
        if a.write:
            hexf.write_text(nb.hex() + '\n')
            recf.write_text(json.dumps({'records': nr}, indent=1) + '\n')
            log.append('functions %d, bytes %d, raw-equal %d, non-relocation diffs 0' % (
                len(nr), sum(r['source_length'] for r in nr), sum(r['raw_equal_bytes'] for r in nr)))
            (HERE / 'offline.log').write_text('\n'.join(log) + '\n')
            print('\n'.join(log))
            return 0
        if nb != blob or [r['source_body_sha256'] for r in nr] != [r['source_body_sha256'] for r in recs]:
            print('rebuild differs from rebuilt.hex')
            return 1
        print('rebuild equals rebuilt.hex (%d functions)' % len(nr))
    return 1 if replay(img, blob, recs) else 0


if __name__ == '__main__':
    sys.exit(main())
