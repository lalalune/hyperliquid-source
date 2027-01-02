"""Static, uncredited comparison of #115 Entry::insert_entry; never run either ELF."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT / 'research/work-items'
spec = importlib.util.spec_from_file_location('sequence_proof', PACKETS / 'RE-001-i3906-a-sequenced-entry/verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
Image, check, digest = shared.Image, shared.check, shared.digest
START, END = 0x2421010, 0x242120b
TREE, DROP, RING = 0x26de9a0, 0x2437680, 0x24bd3b0
MESSAGE, LOCATION, SLOT = 0x5ee15f, 0x642faf0, 0x64df770
RESUME = 0x63f0a50
FIELDS = [(107, 4), (313, 4), (417, 4), (464, 2), (471, 2), (482, 9), (495, 4), (503, 4)]
DEST = [TREE, DROP, RING, MESSAGE, LOCATION, SLOT, DROP, RESUME]
SHARD = 'research/byte-windows/foundation-a-entry-replacement.json'
ID = 'node115-foundation-a-entry-replacement-2421010'
SYMBOL = 'entry_probe::entry_insert::<impl entry_probe::l1_map::Entry<K,V>>::insert_entry'


def refs(code, pc, fields):
    return [shared.destination(code, pc, i) for i, _ in fields]


def frame(image, pc):
    f = image.fdes[pc]
    size = int.from_bytes(image.read(f['fde'], 4, '.eh_frame'), 'little') + 4
    cie_size = int.from_bytes(image.read(f['cie'], 4, '.eh_frame'), 'little') + 4
    header = image.read(f['lsda'], 4, '.gcc_except_table')
    check(header[:3] == b'\xff\xff\x01' and header[3] < 128, 'LSDA header')
    return dict(fde=image.read(f['fde'], size, '.eh_frame').hex(),
                cie=image.read(f['cie'], cie_size, '.eh_frame').hex(),
                lsda=image.read(f['lsda'], 4 + header[3], '.gcc_except_table').hex())


def target_info(node):
    code = node.body(START)
    check(node.fdes[START]['end'] == END and END < 0x4000000, 'target extent')
    check(refs(code, START, FIELDS) == DEST, 'target references')
    shared.check_data(node, MESSAGE, LOCATION, SLOT, shared.PANIC)
    # The hit path copies out all 112 bytes before storing the incoming value.
    # The final store precedes the only hit-path destructor call.
    for offset, expected in [(0xb9, '0f104060'), (0xf6, '410f1007'),
                             (0x121, '410f104750'), (0x12a, 'f3410f6f4760'),
                             (0x130, 'f30f7f4060'), (0x138, 'e8'),
                             (0x1eb, '4c89ff')]:
        data = bytes.fromhex(expected)
        check(code[offset:offset+len(data)] == data, 'replacement ordering')
    # Only plain/optional byte buffers and a vector of 24-byte byte buffers
    # are freed by this particular value drop. Allocation is not invoked.
    drop_fields = [(28, 9), (49, 9), (75, 9), (99, 9), (175, 9)]
    drop = node.body(DROP)
    free_slots = refs(drop, DROP, drop_fields)
    check(free_slots == [0x64df4a0] * 5, 'value drop deallocator')
    check(node.relative[0x64df4a0] == 0x635de30, 'sdallocx slot')
    caller = node.read(0x2c4b7f0, 29, '.text')
    check(caller[24] == 0xe8 and shared.destination(caller, 0x2c4b7f0, 25) == START, 'caller edge')
    check(node.fdes[0x2c47660]['end'] == 0x2c4d2e9, 'caller FDE')
    return dict(caller=dict(start=0x2c47660, end=0x2c4d2e9, call=0x2c4b808, argument_setup_sha256=digest(caller)),
                target_body_sha256=digest(code), target_destinations=DEST,
                target_unwind=frame(node, START),
                callee_sha256={hex(a): digest(node.body(a)) for a in (TREE, DROP, RING, shared.PANIC)},
                target_data={'message': 'Out of bounds access', 'location': [shared.PATH, 64, 17],
                             'expect_failed': shared.PANIC, 'sdallocx': 0x635de30})


def source_image(path):
    image = Image(path)
    rows = [(int(parts[0], 16), parts[3]) for line in
            subprocess.check_output(['nm', '-SC', path], text=True).splitlines()
            if len(parts := line.split(maxsplit=3)) == 4]
    check(len({a for a, _ in rows}) == len(rows), 'duplicate symbol address')
    image.names = dict(rows)
    return image


def verify_node(node, body, record):
    check((record['start'], record['end']) == (START, END), 'extent')
    check(record['comparison_mode'] == 'extent-mismatch', 'must remain uncredited')
    check(record['source_length'] == len(body) and len(body) != END - START, 'source extent')
    check(record['source_sha256'] == digest(body), 'source hash')
    for k, v in target_info(node).items():
        check(record[k] == v, k)
    check(refs(body, record['source_va'], record['source_fields']) == record['source_destinations'], 'source references')
    check('relocations' not in record and 'comparison' not in record, 'no aligned-byte credit')


def build():
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    print(version, flush=True)
    work = ROOT / 'work/foundation-a/entry-replacement'
    work.mkdir(parents=True, exist_ok=True)
    for name in ('Cargo.toml', 'Cargo.lock', 'main.rs'):
        shutil.copy(HERE / name, work / name)
    code = (shared.BASE / 'entry_insert.rs').read_text()
    (work / 'entry_insert.rs').write_text(code.replace('    pub fn insert_entry', '    #[inline(never)]\n    pub fn insert_entry'))
    path = work / shared.PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = (PACKETS / 'RE-001-node115-foundation-l1map-insert-calls/src/l1_map/entry.rs').read_bytes()
    check(digest(entry) == '191503544d42525302d37d2820749a38573755af22a6c5cce854c2417823a0db', 'entry projection')
    path.write_bytes(entry)
    target = ROOT / 'work/foundation-a/foundation-a-sequenced-target'
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16')
    command = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '-j4',
               '--target', 'x86_64-unknown-linux-gnu', '--', '-C', 'link-arg=-Wl,--emit-relocs']
    bodies = []
    for run in (1, 2):
        (work / 'main.rs').touch()
        subprocess.run(command, cwd=work, env=env, check=True)
        image = source_image(target / 'x86_64-unknown-linux-gnu/release/entry-probe')
        pc, = [a for a, name in image.names.items() if name == SYMBOL]
        bodies.append(image.body(pc))
        print(f'build {run}: complete compiler FDE {len(bodies[-1])} B, sha256 {digest(bodies[-1])}', flush=True)
    check(bodies[0] == bodies[1], 'independent rebuilds differ')
    return image, pc, bodies[-1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--static', action='store_true')
    args = ap.parse_args()
    node = Image(ROOT / 'artifacts/node/115/hl-node', True)
    if args.static:
        record, = json.loads((HERE / 'records.json').read_text())['records']
        verify_node(node, (HERE / 'body.bin').read_bytes(), record)
        print('target, source, full extents, operands, data and unwind pins pass; candidate UNMATCHED')
        return
    image, pc, body = build()
    fields = image.fields(pc)
    destinations = refs(body, pc, fields)
    names = [image.names.get(a, '') for a in destinations]
    check(names[0].endswith(shared.BT) and names[2].endswith(shared.DQ), 'collection symbols')
    check(names[1].startswith('core::ptr::drop_in_place<') and names[1] == names[6], 'same drop symbol')
    panic, = [a for a, s in image.names.items() if s == shared.EXPECT]
    shared.check_data(image, *destinations[3:6], panic)
    helper_records = []
    for target, source in [(TREE, destinations[0]), (DROP, destinations[1]), (RING, destinations[2])]:
        a, b = image.body(source), node.body(target)
        masks = shared.masks(image.fields(source))
        helper_records.append(dict(target_va=target, source_va=source, source_symbol=image.names[source],
                                   target_length=len(b), source_length=len(a), source_sha256=digest(a),
                                   fields=image.fields(source),
                                   shape_agrees=(len(a)==len(b) and shared.compare(a,b,masks)['relocation_qualified'])))
    record = dict(start=START, end=END, comparison_mode='extent-mismatch', source_va=pc,
                  source_length=len(body), source_sha256=digest(body), source_fields=fields,
                  source_destinations=destinations, source_symbols=names, source_unwind=frame(image, pc),
                  helper_observations=helper_records, **target_info(node))
    verify_node(node, body, record)
    doc = dict(target_sha256=shared.SHA, component='foundation', total_function_windows=None,
               identity=False, credited_windows=0, records=[record])
    for name, data in [('body.bin', body), ('records.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        else:
            check((HERE / name).read_bytes() == data, name + ' differs')
    print(f'#115 {shared.SHA}: 507 target bytes versus {len(body)} source bytes; zero credit')
    print('No target executable or compiler probe executed; no operands placed.')


if __name__ == '__main__':
    main()
