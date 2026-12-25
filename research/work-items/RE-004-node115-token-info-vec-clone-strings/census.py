"""RE-004 #3908: second copy of the spot token list clone. Usage: census.py BUILD_DIRECTORY [--write]"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMPARE = HERE.parent / 'RE-001-node115-map-pair-bulk-push'
sys.path[:0] = [str(HERE), str(COMPARE)]
import objects  # noqa: E402
from objects import ROOT, RUNTIME, TARGET, Build, Node, compare, negative_controls, sha, twins  # noqa: E402

PACKET = HERE.relative_to(ROOT)
WINDOW_PREFIX = 'node115-token-info-vec-clone-strings-'
SHARD = 'dep-rust-alloc-02.json'
CLONE, CALL, CALLER = 0x5b40650, 0x55ea176, 0x55ea030
WINDOWS = (CLONE,)
NAME = ('3VecNt', '9TokenInfo', '5clone5Clone5clone')
RUNTIME[0x64df498] = '7raw_vec12handle_error'
SET = ('8BTreeMapNt', '4User', '4Drop4drop')
HELPERS = {0x521b4d0: ('8BTreeMapppp', '13clone_subtree', '4User'), 0x5242510: SET,
           0x5b48650: ('3VecNtNt', '6String', '5clone5Clone5clone'), 0x5b235d0: ('13drop_in_place', '3VecNt', '9TokenInfo')}


def shared_data(build, inner=objects.check_data):
    """Constant data that ThinLTO defines in one codegen unit and references from another."""
    objs = {id(entry[0]): entry[0] for entry in build.functions.values()}.values()

    def check(node, obj, section, offset, va, seen):
        if section == 0:  # undefined here: the only such name in this function
            names = {obj.symbol(i) for i, sym in enumerate(obj.syms) if sym[2] == 0 and obj.symbol(i).startswith('anon.')}
            homes = [(o, sym[2], sym[3]) for o in objs for i, sym in enumerate(o.syms) if sym[2] and o.symbol(i) in names]
            assert len(names) == 1 and len(homes) == 1, (names, homes)
            obj, section, offset = homes[0]
        return inner(node, obj, section, offset, va, seen)
    return check


def build_delta(records, bodies_sha, census_sha):
    code, evidence = f'{PACKET}/bodies.bin', f'{PACKET}/census.json'
    r, = records
    assert r['start'] == CLONE and r['comparison']['relocation_qualified']
    row = dict(id=f'{WINDOW_PREFIX}{CLONE:x}', component='assets', dependency='rust-alloc', target='node115',
               label=f'alloc Vec::clone for the 344-byte spot token record, Vec<String> clone called ({CLONE:#x})',
               start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'], evidence=evidence,
               source=dict(path=code, encoding='binary', offset=0, length=r['end'] - r['start'],
                           body_sha256=r['source_body_sha256']),
               source_kind='rustc 1.95.0 sysroot-crate rebuild',
               boundary_basis='Complete #115 FDE and post-ThinLTO STT_FUNC; unwind record, constants and callees checked',
               relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[row], evidence_sha256={code: bodies_sha, evidence: census_sha})


def main():
    root = Path(sys.argv[1])
    print(subprocess.run(['rustc', '+1.95.0', '-V'], capture_output=True, text=True, check=True).stdout.strip())
    print('comparison code', sha((COMPARE / 'objects.py').read_bytes()))
    node, build, again = Node(), Build(root / 'a'), Build(root / 'b')
    assert build.hashes and build.hashes == again.hashes
    print('two clean builds, equal object hashes')
    objects.check_data = shared_data(build)
    name = build.find(NAME)
    raw = node.read(CALL, 5)
    assert raw[0] == 0xe8 and CALL + 5 + int.from_bytes(raw[1:], 'little', signed=True) == CLONE
    assert node.image.fdes[CALLER]['end'] > CALL > CALLER
    code, record = compare(node, build, name, CLONE, HELPERS)
    _, rels = build.code(name)
    assert twins(node, code, rels) == [CLONE]
    negative_controls(node, code, rels, CLONE)
    assert Build(root / 'units4').code(name)[0] == code
    print('4 codegen units: the same body')
    controls = {}
    for mode in ('integer', 'alone'):
        other = Build(root / mode)
        controls[mode] = len(other.code(other.find(NAME))[0])
        assert controls[mode] != len(code)
        print('control build', mode, controls[mode], 'bytes, no match')
    record.update(source_offset=0, caller=CALLER, call_site=CALL)
    doc = json.dumps(dict(target_sha256=TARGET, objects=build.hashes, records=[record], controls=controls), indent=1) + '\n'
    for path, data in ((HERE / 'bodies.bin', code), (HERE / 'census.json', doc.encode())):
        if '--write' in sys.argv:
            path.write_bytes(data)
        assert path.read_bytes() == data, path.name
        print(path.name, sha(data))


if __name__ == '__main__':
    main()
