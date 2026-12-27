'''RE-001 foundation/alloc: Vec::from_iter of a BTreeMap<u64, V> IntoIter (L1Map::demote_if_small collect), node 0x23722e0.

node #115 0x23722e0 (875 B) has one caller, 0x2db8650 (registered RE-008 L1Map<u64, SSOV2>::entry). probe.rs builds
that entry and the company users co_a..co_d at 4 codegen units; the compiled
<Vec<T> as SpecFromIter<T, I>>::from_iter for T = (u64, SSOV2), I = btree_map::IntoIter is compared with the FDE.

Relocation fields are masked in the comparison and bound to the node by these rules:
  GOTPCREL  the node GOT slot must be R_X86_64_RELATIVE to an FDE start (jemalloc is linked in); _rjem_malloc and
            _rjem_sdallocx must reach the allocator slots 0x64df480 / 0x64df4a0 that other packets document
            (bridge-eth-event-wire-115); one compiled symbol always reaches one slot
  PLT32 _Unwind_Resume   the node target must be the PLT stub 0x63f0a50 in .plt
  PLT32 local callee     the node target must be an exact FDE start; one compiled symbol always reaches one target

    verify.py            replay: compare rebuilt.hex with the target (relocation fields masked)
    verify.py --build    rebuild with rustc 1.95.0 and check that the compiled body equals rebuilt.hex
    verify.py --write    rebuild and rewrite rebuilt.hex, records.json and offline.log
'''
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

START, SIZE, CALLER = 0x23722E0, 875, 0x2DB8650
UNWIND_PLT = 0x63F0A50
ALLOC_SLOTS = {'_rjem_malloc': 0x64DF480, '_rjem_sdallocx': 0x64DF4A0}
NAME = 'SpecFromIter'
LABEL = ('alloc (rustc 1.95.0) <Vec<T> as SpecFromIter<T, btree_map::IntoIter<K, V>>>::from_iter for 120-byte rows '
         '(u64 key, 112-byte value; built as (u64, SSOV2), layout stand-in), the L1Map::demote_if_small collect '
         'reached from the foundation L1Map<u64, V>::entry 0x2db8650 (0x23722e0)')
FLAGS = ['--edition=2024', '--target=x86_64-unknown-linux-gnu', '-C', 'opt-level=3', '-C', 'overflow-checks=yes',
         '--crate-type=cdylib', '-C', 'lto=thin', '-C', 'codegen-units=4', '-C', 'save-temps', '--crate-name=down',
         '-C', 'link-arg=-Wl,--unresolved-symbols=ignore-all']


def sha(b):
    return hashlib.sha256(b).hexdigest()


def control(img, name, units, drop_company, log):
    """Negative control: rebuild with another unit count or without co_c/co_d; report the instance size and diffs."""
    from elftools.elf.elffile import ELFFile
    src = (HERE / 'probe.rs').read_text()
    src = src.replace('../../../src/node115-base/src/l1_map.rs', str(ROOT / 'src/node115-base/src/l1_map.rs'))
    if drop_company:
        src = src[:src.index('pub fn co_c')].rsplit(chr(35), 1)[0]
    flags = [f.replace('codegen-units=4', 'codegen-units=%d' % units) for f in FLAGS]
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
        (Path(tmp) / 'probe.rs').write_text(src)
        subprocess.run(['rustc', '+1.95.0', *flags, 'probe.rs', '-o', 'down.so'], cwd=tmp, check=True,
                       stderr=subprocess.DEVNULL)
        for p in sorted(Path(tmp).glob('down.down.*.rcgu.o')):
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            st = elf.get_section_by_name('.symtab')
            for s in st.iter_symbols():
                if s.name != name or s['st_info']['type'] != 'STT_FUNC' or not isinstance(s['st_shndx'], int):
                    continue
                sec = elf.get_section(s['st_shndx'])
                body = sec.data()
                rel = [{'offset': r['r_offset']} for r in elf.get_section_by_name('.rela' + sec.name).iter_relocations()]
                what = '%d B' % len(body)
                if len(body) == SIZE:
                    what += ', non-relocation diffs %d' % len(compare(img, START, body, rel)[1])
                log.append('control codegen-units=%d%s: %s' % (units, ' without co_c/co_d' if drop_company else '', what))
                return
        log.append('control codegen-units=%d%s: instance not emitted (inlined)' % (units, ' without co_c/co_d' if drop_company else ''))


def build(log):
    from elftools.elf.elffile import ELFFile
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
        cmd = ['rustc', '+1.95.0', *FLAGS, str(HERE / 'probe.rs'), '-o', str(Path(tmp) / 'down.so')]
        subprocess.run(cmd, cwd=tmp, check=True, stderr=subprocess.DEVNULL)
        log.append('cd TMP; rustc +1.95.0 ' + ' '.join(FLAGS) + ' PACKET/probe.rs -o TMP/down.so')
        found = []
        for p in sorted(Path(tmp).glob('down.down.*.rcgu.o')):
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            st = elf.get_section_by_name('.symtab')
            for s in st.iter_symbols():
                if NAME not in s.name or 'from_iter' not in s.name or s['st_info']['type'] != 'STT_FUNC':
                    continue
                if s['st_size'] != SIZE:
                    log.append('other from_iter instance: %d B ...%s' % (s['st_size'], s.name[-20:]))
                    continue
                sec = elf.get_section(s['st_shndx'])
                if s['st_value'] != 0 or sec.data_size != SIZE:
                    raise SystemExit('function does not fill its section')
                rel = []
                for r in elf.get_section_by_name('.rela' + sec.name).iter_relocations():
                    sym = st.get_symbol(r['r_info_sym'])
                    if sym['st_info']['type'] == 'STT_SECTION':
                        raise SystemExit('section-relative relocation in the function')
                    rel.append({'offset': r['r_offset'], 'kind': r['r_info_type'], 'symbol': sym.name,
                                'addend': r['r_addend']})
                found.append((s.name, sec.data(), rel))
        if len(found) != 1:
            raise SystemExit('expected one compiled from_iter of %d B, found %d' % (SIZE, len(found)))
        return found[0]


def compare(img, start, body, rel):
    t = bytes(img.blob[img.offset(start):img.offset(start) + len(body)])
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


def got_view(img):
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(bytes(img.blob)))
    dyn = elf.get_section_by_name('.dynsym')
    named, rel = {}, {}
    for slot, kind, addend, sym in img.relocations():
        if kind == 6:
            named[slot] = dyn.get_symbol(sym).name
        elif kind == 8:
            rel[slot] = addend
    return named, rel


def bind(img, start, rel, log):
    named, relative = got_view(img)
    plt = img.named['.plt']
    seen = {}
    for r, t in zip(rel, node_targets(img, start, rel)):
        r['node_target'] = t
        sym = r['symbol']
        if seen.setdefault(sym, t) != t:
            raise SystemExit('%s reaches two node targets' % sym)
        if r['kind'] == 9:
            if sym in ALLOC_SLOTS and ALLOC_SLOTS[sym] != t:
                raise SystemExit('%s reaches GOT slot 0x%x' % (sym, t))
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
            r['binding'] = 'FDE 0x%x-0x%x' % (s, e)
        else:
            raise SystemExit('unexpected relocation %s' % r)
    for sym, t in sorted(seen.items(), key=lambda x: x[1]):
        b = next(r['binding'] for r in rel if r['symbol'] == sym)
        log.append('  0x%x %-28s %s' % (t, b, sym[:100]))


def check_caller(img, start):
    ps, pe = img.exact_fde(CALLER)
    code = bytes(img.blob[img.offset(ps):img.offset(pe)])
    return [ps + i for i in range(len(code) - 4) if code[i] == 0xE8
            and ps + i + 5 + int.from_bytes(code[i + 1:i + 5], 'little', signed=True) == start]


def records_from_build(img, log):
    name, body, rel = build(log)
    s, e = img.exact_fde(START)
    if e - s != SIZE:
        raise SystemExit('FDE size at 0x%x' % START)
    t, diff, raw = compare(img, START, body, rel)
    log.append('0x%x %d B  %s  non-relocation diffs %d  raw-equal %d/%d  relocation fields %d' % (
        START, SIZE, name, len(diff), raw, SIZE, len(rel)))
    if diff:
        raise SystemExit('code differs at 0x%x: %s' % (START, diff[:16]))
    bind(img, START, rel, log)
    sites = check_caller(img, START)
    if not sites:
        raise SystemExit('caller 0x%x does not call 0x%x' % (CALLER, START))
    log.append('0x%x called from 0x%x at %s' % (START, CALLER, ', '.join('0x%x' % x for x in sites)))
    for units, drop in ((16, False), (1, False), (4, True)):
        control(img, name, units, drop, log)
    rec = {'id': 'node115-l1map-demote-collect-%x' % START, 'label': LABEL, 'component': 'foundation',
           'dependency': 'rust-alloc', 'source_kind': 'sysroot-crate rebuild (rustc 1.95.0)', 'start': START,
           'end': START + SIZE, 'target_body_sha256': sha(t), 'source_body_sha256': sha(body), 'source_offset': 0,
           'source_length': SIZE, 'raw_equal_bytes': raw, 'non_relocation_diffs': 0, 'harness_symbol': name,
           'caller': CALLER, 'relocations': rel}
    return body, [rec]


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


EXPECTED_README_MD_EXACT = ['RE-001 foundation/alloc: L1Map demotion collect, Vec::from_iter of a BTreeMap<u64, V> IntoIter (node #115 0x23722e0)', '=====================================================================================================================', '', 'Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', '', 'Result: the FDE 0x23722e0 (875 B) matches one rustc 1.95.0 compiled function outside its 16 relocation fields', '(raw-equal 790/875, 0 differing bytes outside relocations). Newly registered here.', '', 'What the function is', '--------------------', 'Observed: 0x23722e0 has one caller, 0x2db8650 (call at 0x2db86f3), the registered L1Map<u64, SSOV2>::entry window of', "RE-008-node115-l1map-entry-global-layouts. That packet's own build names the callee at this call as", '<Vec<T> as SpecFromIter<T, I>>::from_iter for the demotion in L1Map::demote_if_small', '(src/node115-base/src/l1_map.rs: Self::Small(std::mem::take(tree).into_iter().collect())), but its compiled instance', "is 800 B against the node's 875 B.", '', 'Built: probe.rs repeats the RE-008 jem allocator module and the two L1Map<u64, SSOV2>::entry users, defines SSOV2', 'in the crate itself, and adds four company users of the same std generics (co_a, co_b: two more BTreeMap -> VecDeque', 'collects; co_c: Vec<u32>::push; co_d: Vec<[u8; 3]>::reserve). Built as a cdylib with ThinLTO at 4 codegen units,', 'the from_iter instance is 875 B and equals the node FDE outside relocation fields.', '', 'Why the earlier build missed (from the controls in offline.log and the scratch diffs behind them):', '- at 16 codegen units (the RE-008 recipe) the instance is 800 B. The node inlines <btree_map::IntoIter as Drop>::drop', '  in the landing pad that drops the source iterator when allocation fails; that needs the btree map drop code in the', '  same unit as from_iter. At 1 unit the instance is inlined into entry and not emitted.', '- at 4 units without co_c/co_d the instance is 875 B but differs in 121 bytes: RawVecInner::do_reserve_and_handle', "  has only one element layout in the unit, so its layout argument is constant-propagated and the node's", "  'mov r8d, 0x78' is missing. A second and third element layout (co_c, co_d) keep the argument, as in the node,", '  where many Vec instances share that helper.', "Inferred, not proved: the node crate's partition places these std generics together for its own reasons; the unit", "count and company here reproduce the effect, not the node's real partition.", '', 'Inferred: rows are 120 bytes (u64 key, 112-byte value); SSOV2 = (String, String, Option<String>, Vec<String>,', "[u64; 2]) is RE-008's layout stand-in, and the value drop 0x2437680 is the node's drop for that value. The code is", 'std alloc code instantiated for foundation, so the window carries component foundation with dependency rust-alloc.', '', 'Relocations (checked by verify.py)', '----------------------------------', '- six local callees reach exact node FDE starts: drop Vec<(u64, V)> 0x22f9da0, RawVecInner::do_reserve_and_handle', '  0x231e050, drop of the IntoIter DropGuard 0x2432780, drop V 0x2437680, IntoIter::dying_next 0x2450800,', '  <IntoIter as Drop>::drop 0x2483170 (each compiled symbol reaches one node target);', '- four GOT fields reach R_X86_64_RELATIVE slots that point at FDE starts: _rjem_malloc 0x64df480 and the', '  documented allocator slot, raw_vec::handle_error 0x64df498, panicking::panic_in_cleanup 0x64df4c0;', '- _Unwind_Resume reaches its PLT stub 0x63f0a50.', 'The fields are masked in the comparison; the compiled object leaves them for the linker. No values decoded from the', 'target are written into the compiled bytes. The callee names are the compiled symbols; their node bodies are not', 'compared here.', '', 'Reproduce', '---------', 'From the repository root (rustc 1.95.0, Python 3 with pyelftools):', '', '    python3 research/work-items/RE-001-node115-l1map-demote-collect-ssov2/verify.py           (replay)', '    python3 research/work-items/RE-001-node115-l1map-demote-collect-ssov2/verify.py --build   (rebuild and compare)', '    python3 tools/run_tests.py --only tests/test_l1map_demote_collect_115.py', '', 'offline.log is the raw output of verify.py --write (build, comparison, relocation bindings, caller, controls).', 'register.py writes research/byte-windows/dep-rust-alloc-l1map-demote-collect.json and pins the evidence digests in', 'research/byte-windows.json.', '', 'Open', '----', 'The same recipe does not yet reproduce the sibling demotion collects 0x237a1c0 (825 B), 0x2383a90 (792 B) and the', 'promotion collect 0x2373ea0 (521 B): with other value types the unit partition changes. The real value type and', 'unwind records are open.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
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
