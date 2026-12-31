"""Compare one complete round-retain predicate and its typed tree iterator."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u

START = 0x57d4af0
TREE = 0x5137c50
# Direct callees or pointer slots, in instruction order. The fifth role
# goes through an additional Rust shim in this build.
CALLS = [
    ('duration_from_seconds', 0x64e0f70),
    ('overflowing_add_signed', 0x64e0f78),
    ('add_days', 0x64e0aa0),
    ('clone_subtree', 0x521b4d0),
    ('read_tree', 0x5137c50),
    ('signed_duration_since', 0x64e0fc0),
    ('memcmp', 0x64dfb50),
    ('binary_search_by', 0x57f8090),
    ('5entry', 0x4dcb0d0),
    ('log_entry', 0x4da6ab0),
    ('3Log5write', 0x4e3b880),
    ('observe', 0x5a72580),
    ('6remove', 0x51d84e0),
    ('observe', 0x5a72580),
    ('dying_next', 0x51dc470),
    ('memcmp', 0x64dfb50),
    ('binary_search_by', 0x57f8090),
    ('dying_next', 0x51dc470),
    ('dying_next', 0x51dc470),
    ('unwrap_failed', 0x64df830),
    ('dying_next', 0x51dc470),
    ('panic_in_cleanup', 0x64df4c0),
    ('4drop', 0x5242510),
    ('_Unwind_Resume', 0x63f0a50),
    ('panic_in_cleanup', 0x64df4c0),
]


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(blob):
    return sha256(blob).hexdigest()


def calls(blob, address):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result = []
    decoded = 0
    for pc, length, mnemonic, _ in md.disasm_lite(blob, address):
        decoded += length
        if mnemonic != 'call':
            continue
        at = pc - address
        need((length == 5 and blob[at] == 0xe8) or
             (length == 6 and blob[at:at+2] == b'\xff\x15'), 'call encoding')
        pos = at + length - 4
        result.append((at, pos, pc + length + struct.unpack_from('<i', blob, pos)[0]))
    need(decoded == len(blob) and len(result) == len(CALLS), 'incomplete call trace')
    return result


def route(sites, pc):
    for start, length, landing, action in sites:
        if start <= pc < start + length:
            return [landing, action]
    return None


def symbol(obj, rel):
    name, _, section, _, _ = obj.syms[rel[1]]
    return (obj.text(name) or obj.section_name(section)).removeprefix('.text.')


def tree_check(obj, bridge, target):
    _, sec, off, size = next(row for row in obj.functions() if bridge in row[0])
    need(size == 5 and obj.body(sec, off, size)[0] == b'\xe9' + bytes(4), 'bridge jump')
    jump = obj.relocations(sec)[off + 1]
    name = symbol(obj, jump)
    need(jump[0] == 4 and jump[2] == -4 and 'btree..map..Iter' in name and
         '4next' in name, 'tree next destination')
    _, sec, off, size = next(row for row in obj.functions() if name in row[0])
    raw, fields = obj.body(sec, off, size)
    need(size == target.frame(TREE)['range'] == 539 and
         fields == ((512, 4), (518, 4), (527, 4), (533, 4)), 'iterator extent')
    placed = bytearray(raw)
    for pos, address in [(512, 0x64a3718), (518, 0x64df830),
                         (527, 0x64a2068), (533, 0x64df830)]:
        kind, idx, addend = rel = obj.relocations(sec)[off + pos]
        need(addend == -4 and raw[pos:pos+4] == bytes(4), 'iterator field')
        if pos in (512, 527):
            _, _, section, value, _ = obj.syms[idx]
            at = target._offset('.data.rel.ro', address)
            need(kind == 2 and obj.section(section)[value:value+24] ==
                 target.data[at:at+24], 'panic location')
            ty, path, extra = obj.relocations(section)[value]
            need(ty == 1 and target.slots[address] == '0x43a956', 'file pointer')
            _, _, strings, start, _ = obj.syms[path]
            at = target._offset('.rodata', 0x43a956)
            need(obj.section(strings)[start+extra:start+extra+95] ==
                 target.data[at:at+95], 'library path')
        else:
            need(kind == 9 and 'unwrap_failed' in symbol(obj, rel)
                 and target.slots[address] == '0x1680c10', 'unwrap slot')
        struct.pack_into('<i', placed, pos, address - TREE - pos - 4)
    need(placed == target.body(TREE, size), 'typed iterator mismatch')
    cause = u.cause(obj.frame(sec, off), target.frame(TREE))
    need(cause in ('padding', 'equal'), 'iterator unwind')
    return cause


def extract(folder, target):
    objects = [u.Object(path.read_bytes()) for path in sorted(folder.glob('round_scan*.rcgu.o.rcgu.o'))
               if b'9read_tree' in path.read_bytes()]
    (obj, sec, off, size), = [
        (o, s, p, n) for o in objects for names, s, p, n in o.functions()
        if any('4base6retain28' in name for name in names) and n > 1200]
    body, _ = obj.body(sec, off, size)
    fields = []
    roles = []
    for at, rel in sorted(obj.relocations(sec).items()):
        if not off <= at < off + size:
            continue
        kind, _, add = rel
        need(kind in (2, 4, 9), 'unexpected relocation')
        fields.append(dict(offset=at-off, kind=kind, addend=add))
        if kind in (4, 9):
            name = symbol(obj, rel)
            need(add == -4 and CALLS[len(roles)][0] in name, 'call role')
            roles.append(at - off)
            if len(roles) == 5:
                bridge = name
    need(roles == [pos for _, pos, _ in calls(body, 0)], 'call fields')
    helper, = [o for o in objects if any(bridge in names for names, *_ in o.functions())]
    cause = tree_check(helper, bridge, target)
    frame = obj.frame(sec, off)
    return body, dict(fields=fields, sites=[list(x) for x in frame['sites']],
                      iterator_unwind=cause, unwind=u.cause(frame, target.frame(START)))


def trace(body, metadata, target):
    from byte_progress import compare

    frame = target.frame(START)
    need(len(body) == frame['range'] == 2700, 'predicate size')
    node = target.body(START, len(body))
    fields = metadata['fields']
    comparison = compare(body, node, fields)
    need(len(fields) == 34 and comparison['non_relocation_bytes'] == 2564
         and comparison['equal_non_relocation_bytes'] == 611
         and not comparison['relocation_qualified'], 'fixed differences')
    left, right = calls(body, 0), calls(node, START)
    need([x['offset'] for x in fields if x['kind'] in (4, 9)] ==
         [p for _, p, _ in left], 'call relocation offsets')
    sites = metadata['sites']
    source_ranges = [entry[:2] for entry in sites]
    node_ranges = [list(entry[:2]) for entry in frame['sites']]
    need(len(sites) == len(node_ranges) == 7 and
         sum(x != y for x, y in zip(source_ranges, node_ranges)) == 4, 'protected ranges')
    result = []
    for (role, expected), (pc, _, _), (at, _, dest) in zip(CALLS, left, right):
        need(dest == expected, 'destination of ' + role)
        landing = route(sites, pc)
        need(landing == route(frame['sites'], at), 'landing for ' + role)
        result.append([role, pc, at, hex(dest), landing])
    return dict(target=digest(node), source=digest(body), calls=result,
                raw_equal_bytes=comparison['raw_equal_bytes'],
                node_sites=[list(row) for row in frame['sites']])


def verify(body, doc, target):
    need(trace(body, doc['compiler'], target) == doc['comparison'], 'comparison')
    window, = json.loads((HERE / 'windows.json').read_text())['windows']
    need(window['target_body_sha256'] == doc['comparison']['target']
         and window['source']['body_sha256'] == digest(body)
         and window['start'] == START and window['end'] == START + len(body), 'window')
    need(window['relocations']['pointer'] == ['compiler', 'fields'], 'relocation pointer')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    target = u.load_target()
    body = (HERE / 'object.bin').read_bytes()
    doc = json.loads((HERE / 'records.json').read_text())
    verify(body, doc, target)
    if args.rebuild:
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(['bash', str(HERE / 'build.sh'), folder], cwd=ROOT, check=True)
            path = Path(folder) / 'target/x86_64-unknown-linux-gnu/release/deps'
            raw, compiler = extract(path, target)
            need(raw == body and compiler == doc['compiler'], 'rebuild drift')
    print('Round predicate 611/2564 fixed, 25 call roles, four different protected ranges')


if __name__ == '__main__':
    main()
