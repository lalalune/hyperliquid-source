"""Rebuild the outcome result release without modifying the reference fixture."""
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-l1-history-asset'))
from visitors import ROOT, tr, own, uw, symbols, record, read, check, dest, compare


def compile_reader(work):
    h = work / 'harness'
    shutil.copytree(HERE.parent / 'RE-001-node115-foundation-seqmap-json-visitors/harness', h)
    manifest = h / 'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('../../../../src/', '../../../src/')
                        .replace('../../RE-', '../../../research/work-items/RE-'), encoding="utf-8")
    src = h / 'b/src/main.rs'
    src.write_text(src.read_text(encoding="utf-8").replace('fn main() {', 'fn main() { std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));'), encoding="utf-8")
    triple = 'x86_64-unknown-linux-gnu'
    name = 'seqmap_json_visitors'
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '-p', name, '--bin', name,
                    '--manifest-path', manifest, '--offline', '--locked', '--release',
                    '--target', triple, '--target-dir', work / 'build', '--', '-Clinker=true'],
                   check=True, cwd=ROOT, env=dict(os.environ, CARGO_INCREMENTAL='0',
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',
                   RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'))
    return work / 'build' / triple / 'release/deps'


def collect(folder):
    tr.im = own.Image(own.TARGET.read_bytes())
    check(tr.sha(tr.im.data) == own.SHA, 'node')
    tr.ends = dict(own.load_fdes(tr.im.data))
    found, parents, controls = [], [], []
    a = 0x1898120
    target = read(a, 248)
    for path in sorted(folder.glob('seqmap_json_visitors-*.rcgu.o')):
        with path.open('rb') as f:
            if f.read(4) != b'\x7fELF':
                continue
        o = tr.ELFFile.load_from_path(str(path))
        for s in symbols(o).iter_symbols():
            if '6SeqMap' not in s.name or '6decode' not in s.name:
                continue
            if s['st_size'] == 2433 and '9any_inner' in s.name and '18SettledOutcomeSpec' in s.name:
                caller = record(0x18e6ae0, o, s)
                parents.append(caller)
            if s['st_size'] != 248 or '13drop_in_place' not in s.name:
                continue
            if '11OutcomeSpec' in s.name:
                body, rel = tr.extract(o, s)
                controls.append(compare(body, target, rel)['non_relocation_difference_offsets'])
            if '18SettledOutcomeSpec' in s.name:
                row = record(a, o, s)
                have = uw.Object(path.read_bytes()).frame(s['st_shndx'], 0)
                want = uw.load_target().frame(a)
                check(not uw.differences(have, want) and have['sites'] == want['sites'], 'unwind')
                table, = [sec for sec in o.iter_sections() if sec.name == '.rela.rodata.' + s.name]
                rows = [(r['r_offset'], r['r_info_type'], r['r_addend'] - r['r_offset'])
                        for r in table.iter_relocations()]
                check(rows == [(i*4, 2, v) for i, v in enumerate([59,59,197,197,197,169,169])], rows)
                row.update(source_offset=0, jump_table=rows)
                found.append(row)
    row, = found
    caller, = parents
    check(controls == [[162,166]], controls)
    fields = [x for x in caller['relocations'] if x['symbol'].removeprefix('.text.') == row['symbol']]
    check([x['offset'] for x in fields] == [1941,2367,2385,2415], fields)
    check(all(dest(bytes.fromhex(caller['target_hex']), caller['start'], x['offset']) == a
              for x in fields), 'caller')
    return dict(sha256=own.SHA, records=[row], negative=controls, parent_fields=fields)


def serialize(doc):
    # LLVM's local symbol suffix can depend on the temporary build directory.
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    text = re.sub(r'\.llvm\.[0-9]+', '', text)
    text = re.sub(r'anon\.[a-f0-9]{32}\.', 'anon.', text)
    text = re.sub(r'\.Lanon\.[a-f0-9]{32}\.', '.Lanon.', text)
    return (text + '\n').encode()


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--emit']), 'expected optional --emit')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        doc = collect(compile_reader(Path(tmp)))
    body = bytes.fromhex(doc['records'][0]['source_hex'])
    for name, buf in [('records.json', serialize(doc)), ('bodies.bin', body)]:
        if sys.argv[1:]:
            (HERE / name).write_bytes(buf)
        else:
            check(buf == (HERE / name).read_bytes(), name)
    print('compiler replay matched outcome result and caller')
