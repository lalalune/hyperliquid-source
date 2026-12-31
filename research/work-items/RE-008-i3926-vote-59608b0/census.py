"""RE-008 #3926. Compare the complete vote builder and its direct digest call."""
import argparse
import json
from pathlib import Path
import runpy

import capstone as cs

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / 'RE-008-i3926-tc-admit-5b2b460/census.py'))
batch = runpy.run_path(str(HERE.parent / 'RE-008-node115-consensus-identity-batch-23/verify.py'))
g = prior['g']
uw, base, require, compare, digest = (g[k] for k in ('uw', 'base', 'require', 'compare', 'digest'))
BUILD, HASH = 0x59608b0, 0x57e8d40
ENTRY, STAKES = 0x64e86e0, 0x64e64b0
WINDOW_PREFIX = 'node115-re008-vote-'
g['EDGES'][BUILD] = [HASH]
g['ROLES'][HASH] = '4node6digest6digest17h'


def caller(node, im):
    for slot, addr in [(ENTRY, BUILD), (STAKES, 0x595e5c0)]:
        require(node.slots[slot] == hex(addr), slot)
        print('RELATIVE', hex(slot), hex(addr))
    start = 0x2e07a00
    require(im.ends[start] == 0x2e08745, 'caller FDE')
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    code = {i.address: i for i in dis.disasm(im.body(start), start)}
    for va, i in code.items():
        if 0x2e083d5 <= va <= 0x2e08413:
            print(hex(va), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    for va, slot in [(0x2e083ed, ENTRY), (0x2e0840d, STAKES)]:
        require(code[va].bytes[:2] == b'\xff\x15' and im.operand(va, 2) == slot, 'caller edge')
    require(code[0x2e083d5].op_str == 'rdi, [rsp + 0x440]' and
            code[0x2e083dd].op_str == 'rsi, [rsp + 0x80]' and
            code[0x2e083e5].op_str == 'rdx, [rsp + 0x280]' and
            code[0x2e083f3].op_str == 'rdx, qword ptr [rsp + 0x480]', 'lookup round')
    for i in dis.disasm(im.body(BUILD), BUILD):
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())


def helper(path, funcs, linked, node, symbol):
    # Reuse batch 23's operand checks on this build, including domain and jump table.
    objects = [batch['prior'].Object(f.read_bytes()) for f in sorted(path.glob('node.node.*.rcgu.o'))]
    rule = batch['FUNCTIONS'][2]
    require(rule[2] == HASH and batch['SHA'] == base['SHA'], 'digest rule')
    row, body = batch['analyze'](batch['Target'](), objects, *rule)
    obj, sec, size = funcs[symbol]
    require(obj.section(sec) == body and size == len(body) and symbol.startswith(row['symbol']), symbol)
    frame = node.frame(HASH)
    frames = [obj.frame(sec, 0), linked.frame(linked.symbols[symbol])]
    print('digest', row)
    for src in frames:
        reason = uw.cause(src, frame)
        print('digest unwind', reason, src['cfa'].hex(), frame['cfa'].hex(), frame['sites'])
        require(reason in ('equal', 'padding'), reason)
    return row


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    caller(node, im)
    out = path/'probe/out'
    funcs = prior['functions'](out)
    linked = uw.Image((out/'node').read_bytes())
    name, = [k for k in funcs if '4node9make_vote17' in k]
    bindings = {BUILD: name}
    raw, row = g['measure'](node, im, funcs, linked, bindings, BUILD, name)
    field, = row['relocations']
    addr = linked.symbols[name]
    actual = linked.body(addr, len(raw))
    require(compare(actual, im.body(BUILD), [field])['relocation_qualified'], 'inspection link')
    require(base['destination'](actual, addr, field['offset']) == linked.symbols[bindings[HASH]], 'digest')
    supporting = helper(out, funcs, linked, node, bindings[HASH])
    for variant, expected in [('wrap', 210), ('default', 209)]:
        other = prior['functions'](path/variant/'out')
        sym, = [k for k in other if '4node9make_vote17' in k]
        obj, sec, size = other[sym]
        print(variant, size, digest(obj.section(sec)), sorted(obj.relocations(sec)))
        require(size == len(obj.section(sec)) == expected != len(raw), variant)
    return raw, dict(target_sha256=base['SHA'], records=[row], supporting_digest=supporting)


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row = records[0]
    require(row['start'] == BUILD and row['end'] == BUILD+215 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'vote')
    window = dict(id=WINDOW_PREFIX+format(BUILD, 'x'), component='consensus', target='node115',
                  label='Consensus vote constructor (0x59608b0)', start=BUILD, end=BUILD+215,
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                  source=dict(path=body, encoding='binary', offset=0, body_sha256=bodies_sha),
                  boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
