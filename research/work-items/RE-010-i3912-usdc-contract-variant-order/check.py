#!/usr/bin/env python3
"""Variant order and payloads of SetUsdcEvmContract in node #115, against the corrected harness source and a fresh build.

check.py --check             node, source and saved record agree; corrupted input is refused
check.py --rebuild OBJDIR    compare fresh objects of RE-008-alt-global-votes/harness (release profile), print the record
check.py --write OBJDIR      the same, and save the record as rebuilt.json
check.py --copies            list the other copies of the enum and whether they have the node's order
"""
import argparse, hashlib, importlib.util, json, re, struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
W = ROOT / 'research/work-items'
SOURCE = W / 'RE-008-alt-global-votes/harness/l/src/votes.rs'
READERS = (0x2871710, 0x4686df0, 0x534f7a0)          # visit_enum of VoteGlobalAction, 5,114 bytes each
FIELD = 1258                                         # its operand that points at the variant names
WRITERS = (0x28d9e90, 0x53a52e0)                     # JSON serializers of SetUsdcEvmContract, 1,949 bytes each
# payload of each arm of the serializer, from its first bytes: a bool is loaded from +8, a unit writes the opening quote only
BOOL = bytes.fromhex('410fb66e08')                   # movzx ebp, byte ptr [r14 + 8]
UNIT = bytes.fromhex('488b1b')                       # mov rbx, qword ptr [rbx]
LEA = bytes.fromhex('488d35')                        # lea rsi, [rip + d]


def tool(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


census = tool('alt_state_decoders_census', W / 'RE-008-alt-state-decoders/census.py')


def names_at(read, rel, table, count):
    out = []
    for i in range(count):
        a = table + 16 * i
        n = struct.unpack('<Q', read(a + 8, 8))[0]
        out.append(read(rel[a], n).decode())
    return out


def reader_names(t, start):
    """The &[&str] operand of the enum reader call, with the count the caller passes in r9d."""
    at = start + FIELD
    assert t.read(at - 3, 3) == bytes.fromhex('4c8d05'), 'not lea r8'
    table = at + 4 + struct.unpack('<i', t.read(at, 4))[0]
    k = t.read(at, 24).index(bytes.fromhex('41b9'))
    return names_at(t.read, t.rel, table, struct.unpack('<I', t.read(at + k + 2, 4))[0])


def writer_arms(t, start):
    """Label and payload of each arm, by the tag stored in the value: 0x8000000000000001 + index, the map otherwise."""
    code = t.read(start, 80)
    k = code.index(bytes.fromhex('488d05'))          # lea rax, [rip + table]
    table = start + k + 7 + struct.unpack('<i', code[k + 3:k + 7])[0]
    assert bytes.fromhex('b902000000480f44c8') in code or bytes.fromhex('b902000000') in code, 'no default arm 2'
    out = []
    for i in range(6):
        arm = table + struct.unpack('<i', t.read(table + 4 * i, 4))[0]
        body = t.read(arm, 220)
        strings = []
        for m in re.finditer(re.escape(LEA), body):
            p = arm + m.start()
            n = struct.unpack('<I', body[m.end() + 5:m.end() + 9])[0] if body[m.end() + 4] == 0xba else 1
            strings.append(t.read(p + 7 + struct.unpack('<i', t.read(p + 3, 4))[0], n).decode())
        kind = 'bool' if body.startswith(BOOL) else 'unit' if body.startswith(UNIT) else 'fields' if len(strings) > 1 else 'map'
        out.append([strings[0], kind] + (strings[1:2] if kind == 'fields' else []))
    return out


def source_variants(text):
    """[label, payload] of each variant of the enum, in the order of the source."""
    body = re.search(r'pub enum SetUsdcEvmContract \{(.*?)\n\}', text, re.S)[1]
    out = []
    for label, name, rest in re.findall(r'#\[serde\(rename = "(\w+)"\)\] (\w+)([^#]*)', body):
        rest = rest.strip().rstrip(',').strip()
        kind = 'unit' if not rest else 'bool' if rest == '(bool)' else 'fields' if rest.startswith('{') else 'map' if rest.startswith('(UnvalidatedMap<') else rest
        out.append([label, kind] + ([re.match(r'\{ (\w+):', rest)[1]] if kind == 'fields' else []))
    return out


def compare(node_names, node_arms, source, compiled):
    assert [v[0] for v in source] == node_names, f'source order {[v[0] for v in source]} is not {node_names}'
    assert source == node_arms, f'source payloads {source} are not {node_arms}'
    assert compiled == node_names, f'compiled order {compiled} is not {node_names}'


def compiled_record(t, objdir):
    """The function of the fresh build whose code is the landed body, and the names behind its operand."""
    saved = {w['start']: w for w in json.loads((W / 'RE-008-alt-global-votes/census.json').read_text(encoding="utf-8"))['windows']}
    want = saved[READERS[0]]
    assert all(saved[a]['body_sha256'] == want['body_sha256'] for a in READERS)
    for p in census.objects(objdir, 'alt_state_decode'):
        obj = census.Obj(p)
        for fn in obj.funcs:
            if hashlib.sha256(fn[1]).hexdigest() != want['body_sha256']:
                continue
            for a in READERS:
                assert not census.operand_check(t, obj, fn, a)[1], hex(a)
            sym, addend = next((r[2], r[3]) for r in fn[2] if r[0] == FIELD)
            i, o, _ = obj.referent(sym, addend + 4)
            names = []
            for k in range(6):
                _, s, d = obj.relocs[i][o + 16 * k]
                j, q, _ = obj.referent(s, d)
                n = struct.unpack_from('<Q', obj.bytes(i), o + 16 * k + 8)[0]
                names.append(obj.bytes(j)[q:q + n].decode())
            return {'function': fn[0], 'object': re.sub(r'-[0-9a-f]{16}|\.[0-9a-z]+-cgu', '', p.name), 'length': len(fn[1]),
                    'body_sha256': want['body_sha256'], 'variant_names': names}
    raise AssertionError('the build has no function with the landed body')


def refused(*args):
    try:
        compare(*args)
    except AssertionError:
        return True
    return False


def check(record=None):
    t = census.Target()
    record = record or json.loads((HERE / 'rebuilt.json').read_text(encoding="utf-8"))
    names = [reader_names(t, a) for a in READERS]
    arms = [writer_arms(t, a) for a in WRITERS]
    assert names[1:] == names[:-1] and arms[0] == arms[1]
    source = source_variants(SOURCE.read_text(encoding="utf-8"))
    compare(names[0], arms[0], source, record['variant_names'])
    old = [['d', 'unit'], ['b', 'unit'], ['l', 'fields', 'a'], ['L', 'bool'], ['i', 'map'], ['o', 'bool']]
    draft = [['l', 'unit'], ['L', 'unit'], ['i', 'fields', 'a'], ['d', 'bool'], ['b', 'map'], ['o', 'bool']]
    assert refused(names[0], arms[0], old, record['variant_names']), 'the old order passes'
    assert refused(names[0], arms[0], draft, record['variant_names']), 'the names moved without their payloads pass'
    assert refused(names[0], arms[0], source, [v[0] for v in old]), 'an object with the old order passes'
    saved = {w['start']: w for w in json.loads((W / 'RE-008-alt-global-votes/census.json').read_text(encoding="utf-8"))['windows']}
    bodies = (W / 'RE-008-alt-global-votes/bodies.bin').read_bytes()
    for a in READERS:
        w = saved[a]
        assert w['body_sha256'] == record['body_sha256'] == hashlib.sha256(bodies[w['offset']:w['offset'] + record['length']]).hexdigest()
    for (label, kind, *key) in arms[0]:
        print('variant', label, kind, *key)
    print('checked 3 readers, 2 writers, 6 variants; 3 wrong inputs refused')


def copies():
    good = [v[0] for v in source_variants(SOURCE.read_text(encoding="utf-8"))]
    for p in sorted(W.glob('*/**/src/*.rs')):
        if p == SOURCE or 'enum SetUsdcEvmContract' not in (text := p.read_text(errors='replace', encoding="utf-8")):
            continue
        got = re.findall(r'rename = "(\w+)"', re.search(r'enum SetUsdcEvmContract \{(.*?)\n\}', text, re.S)[1])
        print('same' if [g for g in got if g in good] == good else 'old ', p.relative_to(W))


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--check', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIR')
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--copies', action='store_true')
    a = p.parse_args()
    if a.rebuild or a.write:
        r = compiled_record(census.Target(), a.rebuild or a.write)
        print(json.dumps(r, indent=1))
        if a.write:
            (HERE / 'rebuilt.json').write_text(json.dumps(r, indent=1) + '\n', encoding="utf-8")
        else:
            assert r == json.loads((HERE / 'rebuilt.json').read_text(encoding="utf-8")), 'the build gives another record'
    if a.check:
        check()
    if a.copies:
        copies()
