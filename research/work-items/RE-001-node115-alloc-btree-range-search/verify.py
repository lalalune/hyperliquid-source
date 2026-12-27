'''RE-001 alloc: NodeRef::find_leaf_edges_spanning_range for BTreeMap<[u8; 20], [u64; 7]> with a RangeToInclusive bound.

node #115 has two FDEs with this body, 0x1d66bc0 and 0x4d39390 (647 B each). Each is reached from one caller,
an L1Map range through an inclusive 20-byte key (0x2dbda10, registered from RE-001-foundation-range-2dbda10, and
its differing-callee copy 0x4dce210). probe.rs is that packet's MIT probe, copied unchanged; the function here is the
std instance its prefix root reaches. The key and value types are layout stand-ins: keys are compared with
memcmp(20) at node offset 0x270 (11 keys), values take 56 B, len is at 0x34e and edges at 0x350.

Relocation fields: four memcmp GOT calls (each must reach the node GOT slot whose dynamic symbol is memcmp) and two
rip-relative leas of one jump table (its entries must give the same in-function targets as the compiled table).

    verify.py            replay: compare rebuilt.hex with the target at every record (relocation fields masked)
    verify.py --build    rebuild with rustc 1.95.0 and check that the compiled body equals rebuilt.hex
    verify.py --write    rebuild and rewrite rebuilt.hex, records.json and offline.log
'''
import argparse
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

LBL = ('alloc (rustc 1.95.0) NodeRef::find_leaf_edges_spanning_range for a BTreeMap with 20-byte memcmp keys and '
       '56-byte values (built as BTreeMap<[u8; 20], [u64; 7]>, layout stand-ins) and a RangeToInclusive bound, '
       'reached from the foundation L1Map inclusive-prefix range%s')
TARGETS = [(0x1d66bc0, LBL % ''), (0x4d39390, LBL % '; same compiled body as 0x1d66bc0')]
SIZE = 647
CALLER = {0x1d66bc0: 0x2dbda10, 0x4d39390: 0x4dce210}
NAME = 'find_leaf_edges_spanning_range'
RUSTC = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu', '-C', 'opt-level=3',
         '-C', 'overflow-checks=yes', '--crate-type=cdylib', '-C', 'lto=thin', '-C', 'codegen-units=16',
         '-C', 'save-temps', '--crate-name=down', 'probe.rs', '-o', 'down.so']


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(log):
    from elftools.elf.elffile import ELFFile
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
        shutil.copy(HERE / 'probe.rs', tmp)
        subprocess.run(RUSTC, cwd=tmp, check=True, stderr=subprocess.DEVNULL)
        log.append('cp probe.rs TMP; cd TMP; ' + ' '.join(RUSTC))
        found = []
        for p in sorted(Path(tmp).glob('down.down.*.rcgu.o')):
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            st = elf.get_section_by_name('.symtab')
            for s in st.iter_symbols():
                if NAME not in s.name or s['st_info']['type'] != 'STT_FUNC' or s['st_size'] != SIZE:
                    continue
                sec = elf.get_section(s['st_shndx'])
                if s['st_value'] != 0 or sec.data_size != SIZE:
                    raise SystemExit('function does not fill its section')
                rel = []
                for r in elf.get_section_by_name('.rela' + sec.name).iter_relocations():
                    sym = st.get_symbol(r['r_info_sym'])
                    row = {'offset': r['r_offset'], 'kind': r['r_info_type'], 'symbol': sym.name or 'section',
                           'addend': r['r_addend']}
                    if sym['st_info']['type'] == 'STT_SECTION':
                        data = elf.get_section(sym['st_shndx'])
                        row['symbol'] = data.name
                        q = r['r_addend'] + 4
                        entries = []
                        for e in elf.get_section_by_name('.rela' + data.name).iter_relocations():
                            to = elf.get_section(st.get_symbol(e['r_info_sym'])['st_shndx']).name
                            if to != sec.name or e['r_info_type'] != 2:
                                raise SystemExit('jump table entry outside the function')
                            entries.append((e['r_offset'], e['r_addend'] - e['r_offset'] + q))
                        row['table_targets'] = [t for _, t in sorted(entries)]
                    rel.append(row)
                found.append((s.name, sec.data(), rel))
        if len(found) != 1:
            raise SystemExit('expected one compiled %s of %d B, found %d' % (NAME, SIZE, len(found)))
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


def got_symbols(img):
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(bytes(img.blob)))
    dyn = elf.get_section_by_name('.dynsym')
    return {slot: dyn.get_symbol(sym).name for slot, kind, _, sym in img.relocations() if kind == 6}


def bind(img, start, rel, got, log):
    tg = node_targets(img, start, rel)
    for r, t in zip(rel, tg):
        r['node_target'] = t
        if r['symbol'] == 'memcmp':
            if r['kind'] != 9 or got.get(t) != 'memcmp':
                raise SystemExit('0x%x +0x%x: memcmp field reaches 0x%x (%s)' % (start, r['offset'], t, got.get(t)))
        elif 'table_targets' in r:
            o = img.offset(t)
            n = len(r['table_targets'])
            node = [t + struct.unpack_from('<i', img.blob, o + 4 * i)[0] - start for i in range(n)]
            if node != r['table_targets']:
                raise SystemExit('0x%x jump table 0x%x differs: %s vs %s' % (start, t, node, r['table_targets']))
        else:
            raise SystemExit('unexpected relocation %s' % r['symbol'])
    slots = sorted({r['node_target'] for r in rel if r['symbol'] == 'memcmp'})
    tables = sorted({r['node_target'] for r in rel if 'table_targets' in r})
    first = next(r['table_targets'] for r in rel if 'table_targets' in r)
    log.append('0x%x relocations: %d fields; memcmp GOT slot(s) %s; jump table(s) %s, in-function targets %s' % (
        start, len(rel), ', '.join('0x%x' % x for x in slots), ', '.join('0x%x' % x for x in tables), first))


def check_caller(img, start, log):
    ps, pe = img.exact_fde(CALLER[start])
    code = bytes(img.blob[img.offset(ps):img.offset(pe)])
    sites = [ps + i for i in range(len(code) - 4) if code[i] == 0xE8
             and ps + i + 5 + int.from_bytes(code[i + 1:i + 5], 'little', signed=True) == start]
    if not sites:
        raise SystemExit('0x%x does not call 0x%x' % (ps, start))
    log.append('0x%x called from 0x%x at %s' % (start, ps, ', '.join('0x%x' % x for x in sites)))
    return sites


def records_from_build(img, log):
    name, body, rel = build(log)
    got = got_symbols(img)
    recs = []
    for start, label in TARGETS:
        s, e = img.exact_fde(start)
        if e - s != SIZE:
            raise SystemExit('FDE size at 0x%x' % start)
        r = [dict(x) for x in rel]
        t, diff, raw = compare(img, start, body, r)
        log.append('0x%x %d B  %s  non-relocation diffs %d  raw-equal %d/%d  relocations %d' % (
            start, SIZE, name[-60:], len(diff), raw, SIZE, len(r)))
        if diff:
            raise SystemExit('code differs at 0x%x: %s' % (start, diff[:16]))
        bind(img, start, r, got, log)
        check_caller(img, start, log)
        recs.append({'id': 'node115-alloc-btree-range-search-%x' % start, 'label': '%s (0x%x)' % (label, start),
                     'component': 'foundation', 'dependency': 'rust-alloc',
                     'source_kind': 'sysroot-crate rebuild (rustc 1.95.0)', 'start': start, 'end': start + SIZE,
                     'target_body_sha256': sha(t), 'source_body_sha256': sha(body), 'source_offset': 0,
                     'source_length': SIZE, 'raw_equal_bytes': raw, 'non_relocation_diffs': 0,
                     'harness_symbol': name, 'caller': CALLER[start], 'relocations': r})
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


EXPECTED_README_MD_EXACT = ['RE-001 alloc: BTreeMap range search for the foundation inclusive-prefix range (node #115)', '=========================================================================================', '', 'Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', '', 'Result: two FDEs, 0x1d66bc0 and 0x4d39390 (647 B each, 1,294 B), match one rustc 1.95.0 compiled function outside', 'its 5 relocation fields (raw-equal 627/647 each, 0 differing bytes outside relocations). Both are newly registered here.', '', 'What the function is', '--------------------', 'Observed: both FDEs have the same bytes apart from rip-relative displacements. Each has exactly one caller:', '0x1d66bc0 is called from 0x2dbda10 (at 0x2dbda4f), the registered foundation L1Map range through an inclusive', '20-byte key (packet RE-001-foundation-range-2dbda10); 0x4d39390 is called from 0x4dce210 (at 0x4dce24f), that', "window's registered differing-callee copy. The body walks B-tree nodes with keys at +0x270 compared by memcmp(20),", 'len at +0x34e and edges at +0x350, and dispatches on the bound state through a 4-entry jump table.', '', 'Built: probe.rs is RE-001-foundation-range-2dbda10/probe.rs (MIT), copied unchanged. Its prefix root', '(L1Map<[u8; 20], [u64; 7]>::range(..=key)) reaches', 'alloc::collections::btree::navigate::NodeRef::find_leaf_edges_spanning_range for that map and a RangeToInclusive', 'bound; the compiled instance is 647 B and equals both node FDEs outside relocations.', '', 'Inferred, not proved: the key is a 20-byte address type and the value a 56-byte type; [u8; 20] and [u64; 7] are', 'layout stand-ins and the real names are not recovered here. The code is std alloc code instantiated for foundation,', 'so the windows carry component foundation with dependency rust-alloc (owners.tsv lists both as lead foundation by', 'callers-first-party).', '', 'Relocations (checked by verify.py for each copy)', '------------------------------------------------', '- four memcmp GOT calls: each reaches the node GOT slot 0x64dfb50, whose R_X86_64_GLOB_DAT dynamic symbol is memcmp;', '- two rip-relative leas of one jump table (0x5cd3a4 for 0x1d66bc0, 0x912ff4 for 0x4d39390): the four entries of each', "  node table give the in-function targets 328, 464, 632, 593, the same as the compiled table's relocations.", 'The fields are masked in the comparison; the compiled object leaves them for the linker. No values decoded from the', 'target are written into the compiled bytes.', '', 'Reproduce', '---------', 'From the repository root (rustc 1.95.0, Python 3 with pyelftools):', '', '    python3 research/work-items/RE-001-node115-alloc-btree-range-search/verify.py           (replay)', '    python3 research/work-items/RE-001-node115-alloc-btree-range-search/verify.py --build   (rebuild and compare)', '    python3 tools/run_tests.py --only tests/test_alloc_btree_range_search_115.py', '', 'offline.log is the raw output of verify.py --write. register.py writes research/byte-windows/dep-rust-alloc-btree-range-search.json', 'and pins the evidence digests in research/byte-windows.json.', '', 'Open', '----', 'The real key and value types; unwind records are left to the bulk unwind run.']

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
