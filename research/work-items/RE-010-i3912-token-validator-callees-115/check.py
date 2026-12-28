"""RE-010 #3912. Follow each token validator's own call edges in both builds."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({
    '../RE-010-i3912-token-flags-115/paths.py',
})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if hashlib.sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-token-flags-115'))
from paths import EXECUTORS, PATHS, SHA, close, paths, require
from verify import sequence
from byte_progress import compare
from unwind_compare_115 import Object, cause

# Role correspondence only. The compiled and target layouts differ.
PARENT = {177: 67, 289: 210, 584: 594, 592: 602, 636: 855, 665: 908,
          711: 807, 776: 932, 927: 945, 935: 953, 941: 959}
GOT = {
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab),
    0x64df830: ('unwrap_failed', 0x1680c10),
}
LOCAL = {
    289: 'try_process', 592: 'binary_search_by', 636: 'binary_search_by',
    665: 'BTreeMap', 711: 'dying_next', 927: 'drop_in_place$LT$probe..L1Map',
}


def definitions(folder):
    functions = {}
    for path in sorted(folder.glob('probe.probe.*.rcgu.o')):
        obj = Object(path.read_bytes())
        for names, section, offset, size in obj.functions():
            for name in names:
                functions.setdefault(name, []).append((obj, section, offset, size))
    return functions


def local_data(obj, symbol, length, extra=0):
    _, _, index, start, _ = obj.syms[symbol]
    start += extra
    require(index and start >= 0, 'local object')
    data = obj.section(index)[start:start+length]
    require(len(data) == length, 'local data extent')
    return data, obj.relocations(index).get(start)


def check_data(node, dest, obj, symbol):
    if dest == 0x459348:
        require(local_data(obj, symbol, 8) == (bytes(8), None) and
                node.body(dest, dest+8) == bytes(8) and dest not in node.dynamic, 'zero key')
        return
    data, pointer = local_data(obj, symbol, 24)
    require(pointer is not None and pointer[0] == 1 and node.dynamic[dest][0] == 8, 'Location pointer')
    filename = node.dynamic[dest][1]
    length, line, column = struct.unpack('<QII', data[8:])
    require(data[8:] == node.body(dest+8, dest+24), 'Location fields')
    path, _ = local_data(obj, pointer[1], length, pointer[2])
    require(path == node.body(filename, filename+length) and path.endswith(b'/btree/navigate.rs'),
            'Location filename')
    print(f'  {dest:#x} {path.decode()} {line}:{column}')


def fields(node, address, func, mapping=None):
    obj, section, start, size = func
    ops = node.operands(address, node.ends[address])
    rels = {at-start: rel for at, rel in obj.relocations(section).items() if start <= at < start+size}
    if mapping is None:
        mapping = {at: at for at in rels}
    require(rels.keys() == mapping.keys() and sorted(mapping.values()) == sorted(ops), 'edge set')
    results = {}
    for at, (kind, symbol, addend) in sorted(rels.items()):
        name = obj.symbol(symbol)
        use, dest = ops[mapping[at]]
        require(addend == -4 and kind in (2, 4, 9), 'four-byte displacement')
        if kind == 9:
            hint, code = GOT[dest]
            require(use in ('read', 'indirect') and hint in name and
                    node.dynamic[dest] == (8, code), 'GOT reference')
        elif kind == 2:
            require(use == 'lea', 'data reference')
            check_data(node, dest, obj, symbol)
        elif name == '_Unwind_Resume':
            require((use, dest) == ('call', 0x63f0a50), 'resume PLT')
        else:
            require(use in ('call', 'jump') and dest in node.ends, 'local callee FDE')
        results[at] = (name, dest, dict(kind=kind, offset=at, addend=addend))
    return results


def body(func):
    obj, section, start, size = func
    return obj.body(section, start, size)[0]


def check_code(compiled, target, rels):
    result = compare(compiled, target, rels)
    require(result['relocation_qualified'], 'non-relocation difference')
    return result


def expected_edges(joined, vector, drop_map):
    free, panic, fail = 0x64df4a0, 0x64df4c0, 0x64df830
    loc, other = (0x642fba8, 0x642fc20) if joined else (0x64a36e8, 0x64a37a8)
    collector = ([0x2cfda80, drop_map, free, 0x277e390] if joined else
                 [vector, 0x4dbfbb0, drop_map, free, 0x50f0280])
    return {
        289: collector + [0x63f0a50, panic],
        592: [],
        665: [free, free, free, free, loc, fail],
        711: [free, free, free, free, loc, fail, other, fail],
        927: [drop_map, free],
    }


def check_edges(node, address, code, expected):
    decoded = node.operands(address, node.ends[address], code)
    require([v for _, v in decoded.values()] == expected, 'changed destination')
    return decoded


def controls(node, address, compiled, target, rels, expected):
    original = check_edges(node, address, target, expected)
    for offset in [0, *original]:
        changed = bytearray(target)
        changed[offset] ^= 1
        try:
            if offset:
                check_edges(node, address, bytes(changed), expected)
            else:
                check_code(compiled, changed, rels)
        except ValueError:
            continue
        raise AssertionError(f'accepted corruption at {address+offset:#x}')
    return 1 + len(original)


def check(node, folder, executor, chain):
    paths(node, executor, chain)
    address, collect, vector, _, search, _ = chain
    joined = address == 0x28faf90
    functions = definitions(folder / ('joined' if joined else 'split'))
    root, = [name for name in functions if '5probe7checked17h' in name]
    parent, = functions[root]
    parent_fields = fields(node, address, parent, PARENT)
    require(len(body(parent)) == 945 and node.ends[address]-address == 963, 'negative parent')
    print(f'{address:#x} validator {len(body(parent))}/963 bytes, extent differs')
    require(parent_fields[592][:2] == parent_fields[636][:2] and
            parent_fields[592][1] == search and parent_fields[289][1] == collect, 'search/collect')
    tree, drop_map = ((0x24441a0, 0x246f370) if joined else (0x51db260, 0x524d1a0))
    cleanup = 0x29339b0 if joined else 0x53dcf80
    require([parent_fields[i][1] for i in (711, 665, 927)] == [tree, drop_map, cleanup], 'drops')
    # Follow the length-rejection loop, reserved-key rejection and landing pad.
    ins = {i.address: i for i in node.md.disasm(node.body(address, node.ends[address]), address)}
    sequence(ins, address+0x320, 'mov rdi, r14', 'mov rsi, r15', f'call {tree:#x}',
             'cmp qword ptr [rsp + 0x140], 0', f'jne {address+0x320:#x}',
             'mov word ptr [rbx], 0x158', 'mov qword ptr [rbx + 0x20], r12')
    sequence(ins, address+0x378, 'mov word ptr [rbx], 0xfa', 'mov rsi, qword ptr [rsp]',
             'cmp rsi, r15', f'jne {address+0x392:#x}', 'lea rdi, [rsp + 8]',
             f'call {drop_map:#x}', f'jmp {address+0x33f:#x}')
    sequence(ins, address+0x3aa, 'mov rbx, rax', 'mov rdi, rsp', f'call {cleanup:#x}',
             'mov rdi, rbx', 'call 0x63f0a50')
    expected = expected_edges(joined, vector, drop_map)
    matched = {}
    rejected = 0
    for at, hint in LOCAL.items():
        name, dest, _ = parent_fields[at]
        require(hint in name, 'validator call role')
        if dest in matched:
            continue
        func, = functions[name]
        obj, section, start, size = func
        edges = fields(node, dest, func)
        rels = [r for _, _, r in edges.values()]
        compiled, target = body(func), node.body(dest, node.ends[dest])
        result = check_code(compiled, target, rels)
        require(cause(obj.frame(section, start), node.unwind.frame(dest)) == 'equal', 'unwind')
        print(f'{dest:#x} {hint} raw {result["raw_equal_bytes"]}/{size}',
              f'fixed {result["non_relocation_bytes"]} unwind equal')
        if dest in (cleanup, collect):
            site = 16 if dest == cleanup else 232 if joined else 241
            require(edges[site][:2] == parent_fields[665][:2], 'shared BTreeMap drop')
        if dest == collect:
            gaps = {102: 0x2cfda80, 297: 0x277e390} if joined else {
                83: vector, 99: 0x4dbfbb0, 306: 0x50f0280}
            for site, va in gaps.items():
                child, actual, _ = edges[site]
                definition, = functions[child]
                require(va == actual and definition[-1] != node.ends[va]-va, 'collector gap')
                print(f'  differs {child} {definition[-1]} vs {va:#x} {node.ends[va]-va}')
        rejected += controls(node, dest, compiled, target, rels, expected[at])
        matched[dest] = dict(result, symbol=name, body=compiled.hex(), unwind='equal',
                             edges=[[off, r['kind'], n, hex(v)] for off, (n, v, r) in edges.items()])
    require(len(matched) == 5, 'distinct helper count')
    print(f'{rejected} helper corruptions rejected')
    return dict(parent=body(parent).hex(), correspondence=[
        [off, PARENT[off], n, hex(v)] for off, (n, v, _) in parent_fields.items()],
        helpers={hex(k): v for k, v in matched.items()})


if __name__ == '__main__':
    check_manifest()
    node = close.Node()
    require(hashlib.sha256(node.data).hexdigest() == SHA, 'node #115')
    print('Linux x86-64 node #115', SHA, 'Capstone', capstone.__version__)
    records = {hex(chain[0]): check(node, Path(sys.argv[1]), executor, chain)
               for executor, chain in zip(EXECUTORS, PATHS, strict=True)}
    result = json.dumps(dict(node=SHA, records=records), indent=2) + '\n'
    if len(sys.argv) == 3:
        Path(sys.argv[2]).write_text(result)
    else:
        require(result == (HERE / 'records.json').read_text(), 'raw evidence drift')
