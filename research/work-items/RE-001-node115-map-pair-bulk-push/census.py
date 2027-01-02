"""RE-001 #3906: bulk_push for rows whose value holds two L1Maps. Usage: census.py BUILD_DIRECTORY [--write]"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from objects import ROOT, TARGET, Build, Node, compare, negative_controls, sha, twins  # noqa: E402

PACKET = HERE.relative_to(ROOT)
WINDOW_PREFIX = 'node115-map-pair-bulk-push-'
SHARD = 'dep-rust-alloc-02.json'
# start: (probe, call site, caller, label)
WINDOWS = {
    0x355f380: ('digest', 0x388aeb9, 0x388ade0, '32-byte key, value of two L1Maps with 104- and 96-byte rows'),
    0x3566f30: ('digest', 0x3890299, 0x38901c0, '32-byte key, value of two L1Maps with 104- and 96-byte rows'),
    0x356d9c0: ('address', 0x38872fb, 0x3887210, '20-byte key, value of two L1Maps with 72- and 24-byte rows and 7 words'),
}
CONTROLS = {'digest': ('second', 'units4', 'units16'), 'address': ('limit100', 'units2', 'units5')}
NAME = ('append', 'bulk_push', '5Value')
SORTED = ('15DedupSortedIter', '5Value')
HELPERS = {0x3909890: ('8IntoIterAhj20_', 'dying_next'), 0x3932fd0: ('8BTreeMapAhj14_', '4Drop4drop'),
           0x3d61080: ('9into_iter', '8IntoIterTAhj20_', '5Value', '4Drop4drop'), 0x36d0250: ('5L1MapAhj14_',),
           0x34a5a30: ('5Value',), 0x34ab7a0: SORTED, 0x34ac210: SORTED,
           0x390eca0: ('8IntoIteryA', 'dying_next'), 0x390e190: ('8IntoItermA', 'dying_next'),
           0x3d63b90: ('9into_iter', '8IntoIterTAhj14_', '5Value', '4Drop4drop'), 0x36dcc80: ('5L1Mapm',),
           0x34acbc0: ('5Value',), 0x34a8090: SORTED}


def build_delta(records, bodies_sha, census_sha):
    code, evidence = f'{PACKET}/bodies.bin', f'{PACKET}/census.json'
    rows = []
    for i, r in enumerate(records):
        if not (r['start'] == list(WINDOWS)[i] and r['comparison']['relocation_qualified']):
            raise AssertionError()
        rows.append(dict(
            id=f'{WINDOW_PREFIX}{r["start"]:x}', component='foundation', dependency='rust-alloc', target='node115',
            label=f'alloc NodeRef::bulk_push, {WINDOWS[r["start"]][3]} ({r["start"]:#x})',
            start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=r['source_offset'], length=r['end'] - r['start'],
                        body_sha256=r['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Complete #115 FDE and post-ThinLTO STT_FUNC; unwind record, constants and callees checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=rows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def main():
    root = Path(sys.argv[1])
    print(subprocess.run(['rustc', '+1.95.0', '-V'], capture_output=True, text=True, check=True).stdout.strip())
    node, records, bodies, controls, objects = Node(), [], b'', {}, {}
    for probe, modes in CONTROLS.items():
        build, again = Build(root / f'{probe}-a'), Build(root / f'{probe}-b')
        if not (build.hashes and build.hashes == again.hashes):
            raise AssertionError()
        objects[probe] = build.hashes
        print(probe, 'two clean builds, equal object hashes')
        name = build.find(NAME)
        code, rels = build.code(name)
        starts = [va for va, row in WINDOWS.items() if row[0] == probe]
        if not (twins(node, code, rels) == starts):
            raise AssertionError()
        for va in starts:
            _, site, caller, _ = WINDOWS[va]
            raw = node.read(site, 5)
            if not (raw[0] == 0xe8 and site + 5 + int.from_bytes(raw[1:], 'little', signed=True) == va):
                raise AssertionError()
            if not (node.image.fdes[caller]['end'] > site):
                raise AssertionError()
            body, record = compare(node, build, name, va, HELPERS)
            if not (body == code):
                raise AssertionError()
            records.append(dict(record, source_offset=len(bodies), caller=caller, call_site=site))
            negative_controls(node, code, rels, va)
        bodies += code
        for mode in modes:
            other = Build(root / f'{probe}-{mode}')
            size = controls[f'{probe}-{mode}'] = len(other.code(other.find(NAME))[0])
            if not (size != len(code)):
                raise AssertionError()
            print('control build', probe, mode, size, 'bytes, no match')
    doc = json.dumps(dict(target_sha256=TARGET, objects=objects, records=records, controls=controls), indent=1) + '\n'
    for path, data in ((HERE / 'bodies.bin', bodies), (HERE / 'census.json', doc.encode())):
        if '--write' in sys.argv:
            path.write_bytes(data)
        if not (path.read_bytes() == data):
            raise AssertionError(path.name)
        print(path.name, sha(data))


if __name__ == '__main__':
    main()
