"""RE-010 #3917. Follow linked tracker paths to the eight tree steps."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-010-i3917-bridge-linked-decisions'))
from linked import (DIS, ROOT, Image, build, calls, destination, digest,
                    pc_rela, reject, relocs, require, v, validate)
from replay import checked


def compile_pair(path):
    control = build(path, drains=True)
    policy = (HERE/'policy.rs').read_text()
    main = path/'src/main.rs'
    source = main.read_text()
    require(source.count(policy) == 1, 'policy declaration')
    main.write_text(source.replace(policy, 'pub use hard_quorum_policy::NoVoter;\n'))
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--crate-type=rlib',
                    '--crate-name=hard_quorum_policy', '-Copt-level=3', '-Coverflow-checks=yes',
                    '-Cembed-bitcode=yes', HERE/'policy.rs'], cwd=path, check=True)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                    '--bin', 'node115_error_drop', '--', '--extern', 'base=libbase.rlib',
                    '--extern', 'hard_quorum_policy=libhard_quorum_policy.rlib',
                    '-Clink-arg=-Wl,--emit-relocs', '-Ccodegen-units=2'], cwd=path, check=True)
    return control, (path/'target/release/node115_error_drop').read_bytes()


# Tracker, sum, outer step, inner step, quorum test, uninhabited step.
PATHS = [
    (0x368acd0, 0x43523d0, 0x37c5300, 0x37ccf90, 0x3686d90, 0x37c6450),
    (0x368c5b0, 0x4351f60, 0x37c5300, 0x37c8780, 0x36872c0, 0x37c9b00),
    (0x368d380, 0x4352bd0, 0x37c7af0, 0x37ccf90, 0x3687710, None),
    (0x368b9d0, 0x4352850, 0x37ca060, 0x37c7030, 0x36872c0, 0x37c9b00),
    (0x368e2e0, 0x4353290, 0x37ca060, 0x37c7030, 0x3686d90, 0x37c6450),
]
# Quorum -> set collector -> vector collector -> voter step. In the
# candidate the set collector has been folded into the quorum function.
VOTERS = {
    0x3686d90: [(0x451e6e0, 0x3daacf0, 0x37c5530)],
    0x36872c0: [(0x451d640, 0x3dd9f10, 0x37c9490)],
    0x3687710: [(0x451d640, 0x3dd9f10, 0x37c9490), (0x451f3b0, 0x3db3ff0, 0x37c5980)],
}
LEAVES = {0x37c6450: 0x35c1c20, 0x37c9b00: 0x35c1cf0}
KV, MESSAGE, PANIC = 0x34affe0, 0x797d20, 0x64e1f18
FRONT, ASCEND, UNWRAP = 0x646ebd8, 0x646aa60, 0x64df830
TREE = '_ZN4base9tree_next'
LITERAL = b'attempted to instantiate uninhabited type `hard_quorum_policy::NoVoter`'


def size(image, pc):
    return image.frames[pc]['end'] - pc


def direct(image, pc):
    return [(i.address, int(i.op_str, 16)) for i in DIS.disasm(image.read(pc, size(image, pc)), pc)
            if i.mnemonic == 'call' and i.op_str.startswith('0x')]


def follow(node, probe, text, syms):
    mapping, edges = {}, []

    def link(t, a):
        require(mapping.setdefault(t, a) == a and size(probe, a) == probe.symbols[a][1], 'split link')

    def visit(parent, child, suffix, count, via=None, index=0):
        sites = calls(node, via or parent, child)
        at = mapping[parent]
        candidates = [(q, d) for q, d in direct(probe, at)
                      if probe.symbols.get(d, ('',))[0].endswith(suffix)]
        selected = candidates[index:index+count]
        require(len(selected) == len(sites) == count, 'call multiplicity')
        intermediate = calls(node, parent, via) if via else []
        if via:
            require(len(intermediate) == 1, 'set path')
        for q, d in selected:
            link(child, d)
            pc_rela(text, syms, q+1, d-q-5, 4)
        edges.append(dict(parent=parent, via=via, via_sites=intermediate, sites=sites,
                          target=child, length=size(node, child), probe_parent=at,
                          probe_sites=[q for q, d in selected], probe=mapping[child],
                          probe_length=size(probe, mapping[child])))

    seen = set()
    for t, counter, outer, inner, quorum, empty in PATHS:
        a, = [p for p, (s, _) in probe.symbols.items() if s == f'a{t:x}']
        link(t, a)
        visit(t, counter, 'SatSum7sat_sum', 1)
        visit(counter, outer, TREE, 1)
        # Extra calls may occur on distinct inlined membership branches.
        count = sum(probe.symbols.get(d, ('',))[0] == TREE for _, d in direct(probe, mapping[counter]))
        require(count == (5 if t == 0x368d380 else 3), 'inner calls')
        visit(counter, inner, TREE, 2, index=1)
        edges[-1]['probe_sites'] = calls(probe, mapping[counter], mapping[inner])
        require(len(edges[-1]['probe_sites']) == count - 1, 'inner multiplicity')
        for q, d in direct(probe, mapping[counter]):
            if probe.symbols.get(d, ('',))[0] == TREE and d != mapping[outer]:
                link(inner, d)
                pc_rela(text, syms, q+1, d-q-5, 4)
        visit(t, quorum, '6quorum', 2)
        if quorum in seen:
            continue
        seen.add(quorum)
        if empty:
            visit(quorum, empty, TREE, 1)
            visit(empty, LEAVES[empty], '14next_leaf_edge', 1)
            visit(empty, KV, '7into_kv', 1)
        for i, (via, collect, step) in enumerate(VOTERS[quorum]):
            visit(quorum, collect, '9from_iter', 1, via, i)
            visit(collect, step, TREE, 2)
    return mapping, edges


def check_field(node, probe, text, syms, mapping, place, t, a):
    kind, add, idx = text[place]
    name = syms.get_symbol(idx).name
    require(mapping.setdefault(t, a) == a, 'binding split')
    record = dict(type=kind, symbol=name, addend=add, width=4, target_va=t, probe_va=a)
    if t in (PANIC, UNWRAP):
        fn, role = (0x1680c90, 'panic_nounwind') if t == PANIC else (0x1680c10, 'unwrap_failed')
        require((kind, add) == (9, -4) and node.dynamic[t] == hex(fn) and fn in node.frames
                and name.endswith(role) and v.meaning(probe.data, probe.sections, probe.dynamic,
                                                       probe.symbols, 41, a) == name, 'GOT')
        record.update(function=fn)
    elif t in (FRONT, ASCEND, MESSAGE):
        pc_rela(text, syms, place, a-place-4, 2)
        if t == MESSAGE:
            require(node.read(t, 71) == probe.read(a, 71) == LITERAL, 'NoVoter message')
            record.update(text=LITERAL.decode())
        else:
            path = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
            loc = path + (':534:47' if t == FRONT else ':161:36')
            for im, addr in [(node, t), (probe, a)]:
                require(v.meaning(im.data, im.sections, im.dynamic, None, 2, addr) == loc, 'location')
            record.update(location=loc)
    else:
        pc_rela(text, syms, place, a-place-4, 4)
        require(t == KV or t in LEAVES.values(), 'unexpected call')
    return record


def compare_step(node, probe, t, a, text, syms, mapping):
    name, length = probe.symbols[a]
    if t == KV:
        refs = [MESSAGE, PANIC]
    elif t in LEAVES.values():
        refs = []
    elif t in LEAVES:
        refs = [ASCEND, UNWRAP, LEAVES[t], KV, FRONT, UNWRAP]
    else:
        refs = [FRONT, UNWRAP, ASCEND, UNWRAP]
    require(length == size(node, t) == size(probe, a), 'extent')
    x, y = node.read(t, length), probe.read(a, length)
    fields = []
    layout = bytearray(y)
    for off, target in zip(sorted(k-a for k in text if a <= k < a+length), refs, strict=True):
        require(destination(x, t, off) == target, 'node operand')
        src = destination(y, a, off)
        field = check_field(node, probe, text, syms, mapping, a+off, target, src)
        fields.append(dict(offset=off, **field))
        layout[off:off+4] = bytes(4)
    result = validate(y, x, a, t, fields)
    left, right = node.extract(t, length, fields), probe.extract(a, length, fields)
    for key in ('frame', 'common', 'table'):
        if key not in left:
            continue
        u, w = [checked(r, key, bytes.fromhex(r[key])) for r in (left, right)]
        require(u == w, 'unwind '+key)
    for j in range(length):
        bad = bytearray(y)
        bad[j] ^= 1
        reject(validate, bad, x, a, t, fields)
    for j, field in enumerate(fields):
        reject(validate, y, x, a, t, fields[:j]+fields[j+1:])
        for side in ('target_va', 'probe_va'):
            bad = fields.copy()
            bad[j] = dict(field, **{side: field[side]+1})
            reject(validate, y, x, a, t, bad)
    reject(validate, y[:-1], x, a, t, fields)
    return dict(node=left, probe=right, symbol=name, node_body=x.hex(), probe_body=y.hex(),
                fields=fields, layout=digest(layout), comparison=result)


def examine(node, control, data):
    probe = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    mapping, paths = follow(node, probe, text, syms)
    targets = sorted(t for t, a in mapping.items() if probe.symbols[a][0] == TREE
                     or t in LEAVES.values() or t == KV)
    require(len(targets) == 14, 'step count')
    rows, layouts = [], {}
    for t in targets:
        row = compare_step(node, probe, t, mapping[t], text, syms, mapping)
        row['representative'] = layouts.setdefault(row['layout'], t)
        rows.append(row)
    require(len(layouts) == 12, 'layout count')
    before = Image(control, False)
    q, = [a for a, (s, _) in before.symbols.items() if s.endswith('7into_kv')]
    y = before.read(q, size(before, q))
    message = before.read(destination(y, q, 4), 51)
    require(message == b'attempted to instantiate uninhabited type `NoVoter`'
            and y[8:13] == bytes.fromhex('be33000000')
            and probe.read(mapping[KV]+8, 5) == bytes.fromhex('be47000000'), 'diagnostic control')
    return dict(target_sha256=v.SHA, links=paths, functions=rows,
                control=dict(start=q, body=y.hex(), message=message.decode()))


def main():
    args = argparse.ArgumentParser()
    args.add_argument('--write', action='store_true')
    write = args.parse_args().write
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'node digest')
    node = Image(data, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        record = examine(node, *compile_pair(Path(d)/'first'))
        require(record == examine(node, *compile_pair(Path(d)/'second')), 'build drift')
    path = HERE/'steps.json'
    raw = json.dumps(record, indent=1, sort_keys=True)+'\n'
    if write:
        path.write_text(raw)
    require(path.read_text() == raw, 'record drift')
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    for row in record['functions']:
        va = row['node']['start']
        print(hex(va), row['comparison']['raw_equal_bytes'], '/', row['node']['end']-va,
              'raw equal,', len(row['fields']), 'fields, layout', hex(row['representative']))
    print('Two identical comparisons. Rejected flips, field omissions, redirections and truncations.')


if __name__ == '__main__':
    main()
