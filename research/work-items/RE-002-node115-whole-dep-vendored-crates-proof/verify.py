"""Static RE-002 #3929 vendor to sysroot failure edges, ELF virtual addresses."""
import bisect
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
INV = HERE.parent / 'RE-002-node115-vendor-inventory'
BUILD = HERE.parent / 'RE-002-build-provenance'
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# target start, argument register containing Location
SINKS = {
    'option13unwrap_failed': (0x1680c10, 'rdi'),
    'option13expect_failed': (0x1680bd0, 'rdx'),
    'result13unwrap_failed': (0x1680c30, 'r8'),
    'panicking18panic_bounds_check': (0x1680cbf, 'rdx'),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


class Image:
    def __init__(self, path):
        with path.open('rb') as f:
            elf = ELFFile(f)
            self.sections = {}
            for name in ('.rodata', '.text', '.data.rel.ro', '.got', '.comment', '.rela.dyn'):
                sec = elf.get_section_by_name(name)
                self.sections[name] = (sec['sh_addr'], sec.data())
            self.symbols = {}
            sym = elf.get_section_by_name('.symtab')
            if sym:
                self.symbols = {s.name: (s['st_value'], s['st_size']) for s in sym.iter_symbols()}
        self.rel = {p: a for p, t, a in struct.iter_unpack('<QQq', self.sections['.rela.dyn'][1])
                    if t == 8}

    def read(self, name, addr, n):
        start, data = self.sections[name]
        i = addr - start
        if 0 <= i <= len(data) - n:
            return data[i:i+n]
        return b''


def inventory(node, raw):
    inv = json.loads((INV / 'inventory.json').read_text())
    check(inv['target']['sha256'] == SHA, 'inventory digest')
    facts = json.loads((BUILD / 'provenance-115.json').read_text())['facts']
    paths = {}
    for key, group in [('z_vendor', 'vendored'), ('z_forks', 'forks')]:
        directories = {x['directory']: x.get('version_in_path') for x in inv[group]}
        observed = {}
        for fact in facts:
            if fact['key'] != 'crate.' + key + '_dir':
                continue
            v = fact['value']
            name = v['dir'] if group == 'vendored' else v
            observed[name] = v['version_in_path'] if group == 'vendored' else None
            token = f'{key}/{name}/'.encode()
            off = int(fact['evidence']['file_offset'], 16)
            check(raw.startswith(token, off), name)
        check(observed == directories, group)
        for item in inv[group]:
            for file in item['source_files']:
                path = f"{key}/{item['directory']}/{file}"
                for prefix in ('', inv['build_root'] + '/'):
                    paths[(prefix + path).encode()] = path
        print(key, len(observed), 'version labels', sum(bool(v) for v in observed.values()))
    for fact in facts:
        if fact['key'] == 'comment':
            check(fact['value'].encode() in node.sections['.comment'][1], 'compiler')
    locs = {}
    for p, a in node.rel.items():
        record = node.read('.data.rel.ro', p, 24)
        if not record:
            continue
        n, line, col = struct.unpack_from('<QII', record, 8)
        path = node.read('.rodata', a, n)
        if path in paths and line and col:
            locs[p] = (paths[path], line, col)
    coords = Counter(path.split('/')[1] for path, _, _ in set(locs.values())
                     if path.startswith('z_vendor/'))
    prior = json.loads((INV / 'source-coordinate-results.json').read_text())
    pins = json.loads((INV / 'archive-checksums.json').read_text())
    check(prior['node_sha256'] == SHA, 'coordinate target')
    expected = {x['recorded_directory']: x['coordinates'] for x in prior['comparisons']
                if x['recorded_directory'] == x['public_archive']}
    check(expected.keys() == pins.keys() and all(coords[k] == v for k,v in expected.items()),
          'archive coordinate census')
    print('pinned candidates', len(expected), 'coordinates', sum(expected.values()))
    for group in ('z_vendor', 'z_forks'):
        rows = [r for r in locs.values() if r[0].startswith(group + '/')]
        print(group, 'locations', len(rows), 'distinct', len(set(rows)),
              'directories', len({p.split('/')[1] for p, _, _ in rows}))
    return locs


def frames():
    # Read actual DWARF ranges, independent of the repository start index.
    out = subprocess.check_output(['readelf', '-wf', NODE])
    return {int(a, 16): int(b, 16) for a, b in re.findall(
        rb' FDE cie=\w+ pc=([0-9a-f]+)\.\.([0-9a-f]+)', out)}


def shape(img, start, size):
    raw = img.read('.text', start, size)
    norm = bytearray(raw)
    refs = []
    used = 0
    for ins in MD.disasm(raw, start):
        used += ins.size
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                k = ins.address - start + ins.disp_offset
                check(ins.disp_size == 4, 'disp')
                norm[k:k+4] = bytes(4)
                addr = ins.address + ins.size + ins.disp
                refs.append((k, addr, img.rel.get(addr)))
    check(used == size, 'decode')
    return raw, norm, refs


def helpers(node, probe, ends):
    slots = {}
    calls = set()
    for func in ('indexed', 'optional'):
        start, size = probe.symbols[func]
        for ins in MD.disasm(probe.read('.text', start, size), start):
            if ins.mnemonic == 'call' and ins.bytes[:2] == b'\xff\x15':
                calls.add(probe.rel[ins.address + ins.size + ins.disp])
    for name, (va, reg) in SINKS.items():
        [(start, n)] = [s for k, s in probe.symbols.items() if k.endswith(name)]
        check(start in calls and ends[va] == va+n, name)
        a, x, refs = shape(node, va, n)
        b, y, other = shape(probe, start, n)
        check(x == y and [i for i, *_ in refs] == [i for i, *_ in other], name)
        [slot] = [p for p, t in node.rel.items() if t == va and node.read('.got', p, 8)]
        slots[slot] = name
        print(name, hex(slot), hex(va), reg, 'raw equal', sum(i == j for i,j in zip(a,b)), '/', n)
        for body, deps in ((a, refs), (b, other)):
            print(body.hex(), ' '.join(f'{i}:{p:x}->{t or 0:x}' for i,p,t in deps))
        if name.endswith('bounds_check'):
            msg = b' index out of bounds: the len is \xc0\x12 but the index is \xc0\0'
            for img, r in ((node, refs), (probe, other)):
                check(img.read('.rodata', r[1][1], len(msg)) == msg, 'bounds literal')
    return slots


def candidates(node, slots, locs, ends):
    base, code = node.sections['.text']
    starts = sorted(ends)
    groups = defaultdict(dict)
    for m in re.finditer(rb'\xff\x15', code):
        i = m.start()
        call = base + i
        slot = call + 6 + struct.unpack_from('<i', code, i+2)[0]
        if slot not in slots:
            continue
        name = slots[slot]
        reg = SINKS[name][1]
        op = {'rdi': '488d3d', 'r8': '4c8d05', 'rdx': '488d15'}[reg]
        j = code.rfind(bytes.fromhex(op), max(0, i-48), i-4)
        if j < 0:
            continue
        p = base+j+7+struct.unpack_from('<i', code, j+3)[0]
        f = starts[bisect.bisect_right(starts, call)-1]
        if p in locs and f <= base+j and call+6 <= ends[f]:
            groups[f][call] = (base+j, p, name)
    return groups


def edges(body, f, sites, direct=None):
    ins = list(MD.disasm_lite(body, f))
    pos = {a: i for i, (a, *_) in enumerate(ins)}
    incoming = defaultdict(list)
    # Require an explicit conditional edge into the straight-line setup.
    work = [f]
    seen = set()
    while work:
        a = work.pop()
        if a in seen or a not in pos:
            continue
        seen.add(a)
        _, size, mn, arg = ins[pos[a]]
        if direct is not None and mn == 'call' and arg.startswith('0x'):
            direct.append((f, a, int(arg, 16)))
        if mn.startswith('j') and arg.startswith('0x'):
            dest = int(arg, 16)
            work.append(dest)
            if mn != 'jmp':
                incoming[dest].append(a)
        if a not in sites and mn not in ('jmp', 'ret', 'retf', 'ud2', 'int3', 'hlt'):
            work.append(a + size)
    for call, (lea, p, name) in sites.items():
        if call not in pos or lea not in pos or ins[pos[call]][1:3] != (6, 'call'):
            continue
        reg = SINKS[name][1]
        if ins[pos[lea]][1:3] != (7, 'lea'):
            continue
        for i in range(pos[call]-1, -1, -1):
            a, n, mn, arg = ins[i]
            if mn not in ('mov', 'lea', 'movzx', 'movsxd', 'xor', 'push', 'movabs'):
                break
            if a > lea:
                op = next(MD.disasm(body[a-f:a-f+n], a))
                writes = {op.reg_name(r) for r in op.regs_access()[1]}
                aliases = {'rdi': {'rdi','edi','di','dil'}, 'rdx': {'rdx','edx','dx','dl','dh'},
                           'r8': {'r8','r8d','r8w','r8b'}}
                if writes & aliases[reg]:
                    break
            if a <= lea and a in incoming:
                yield (f, incoming[a][0], a, lea, call, p, name)
                break


def run():
    raw = NODE.read_bytes()
    check(sha256(raw).hexdigest() == SHA, 'node digest')
    print('RE-002 #3929 Linux x86-64 #115', SHA)
    node = Image(NODE)
    locs = inventory(node, raw)
    ends = frames()
    slots = helpers(node, Image(Path(sys.argv[1])), ends)
    groups = candidates(node, slots, locs, ends)
    print('prefilter', sum(map(len, groups.values())), 'FDEs', len(groups))
    direct = []
    rows = [r for f, sites in sorted(groups.items()) for r in edges(node.read('.text', f, ends[f]-f), f, sites, direct)]
    f, branch, setup, lea, call, p, name = rows[0]
    body = bytearray(node.read('.text', f, ends[f]-f))
    i = branch - f
    jump = next(MD.disasm(bytes(body[i:i+15]), branch))
    # Redirect the measured conditional edge into its own fall-through.
    before = jump.bytes.hex()
    body[i+jump.imm_offset:i+jump.size] = bytes(jump.imm_size)
    check(rows[0] not in edges(bytes(body), f, groups[f]), 'corrupt branch accepted')
    print('rejected branch', hex(branch), before, body[i:i+jump.size].hex())
    tags = defaultdict(set)
    counts = defaultdict(Counter)
    witnesses = {}
    for fde, _, _, _, site, location, helper in rows:
        tag = '/'.join(locs[location][0].split('/')[:2])
        tags[fde].add(tag)
        counts[tag][helper] += 1
        witnesses.setdefault(tag, site)
    cross = [(f, a, t) for f, a, t in direct if t in tags and f in tags
             and len(tags[f]) == len(tags[t]) == 1 and tags[f] != tags[t]]
    print('distinct FDEs', len(tags), 'mixed directories', sum(len(g)>1 for g in tags.values()))
    print('direct edges between disjoint single tags', len(cross))
    sources = defaultdict(set)
    for f, a, t in sorted(cross):
        encoded = node.read('.text', a, 5)
        check(encoded[0] == 0xe8 and a+5+struct.unpack('<i', encoded[1:])[0] == t,
              'direct target')
        sources[t].update(tags[f])
        print('direct', hex(f), hex(a), hex(t), *tags[f], *tags[t], encoded.hex())
    shared = sorted(t for t in sources if {'z_vendor/hyper', 'z_forks/hyper-fork'} <= sources[t])
    for t in shared:
        print('shared hyper', hex(t), hex(ends[t]), *tags[t])
    if '--catalogue' in sys.argv:
        windows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
        for t in shared + [0x2a1bda0, 0x2a1c6b0]:
            ids = [w['id'] for w in windows if w['start'] < ends[t] and t < w['end']]
            print('catalogue', hex(t), len(ids), *ids)
    check(len(shared) == 7 and len(cross) == 236 and len(rows) == 3541, 'edge regression')
    print('directory', *SINKS)
    for tag, count in sorted(counts.items()):
        print(tag, *(count[k] for k in SINKS))
    print('fde branch setup lea call location helper source')
    selected = {x for f, _, t in cross for x in (f,t)}
    lines = []
    for *addresses, name in rows:
        path, line, col = locs[addresses[-1]]
        line = ' '.join([*(f'{v:x}' for v in addresses), name, f'{path}:{line}:{col}'])
        lines.append(line)
        if ('--all' in sys.argv or addresses[4] in witnesses.values() or addresses[0] in selected
                or len({g.split('/')[0] for g in tags[addresses[0]]}) > 1):
            print(line)
    print('all rows sha256', sha256(('\n'.join(lines)+'\n').encode()).hexdigest())
    for group in ('z_vendor', 'z_forks'):
        sub = [r for r in rows if locs[r[-2]][0].startswith(group + '/')]
        print(group, len(sub), 'FDEs', len({r[0] for r in sub}),
              'directories', len({locs[r[-2]][0].split('/')[1] for r in sub}),
              'coordinates', len({locs[r[-2]] for r in sub}), Counter(r[-1] for r in sub))


if __name__ == '__main__':
    run()
