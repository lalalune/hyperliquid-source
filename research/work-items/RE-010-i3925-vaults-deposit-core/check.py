"""Compare linked constructor, deposit and cleanup paths against the #115 ELF."""
import difflib
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-010-i3917-bridge-voter-vectors')
from collect import (Image, checked, destination, digest, pc_rela, reject, relocs,
                     require, resume, size, validate, v)

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CORE, NEW, DROP, OUTPUT = 0x44ae810, 0x44ae320, 0x44e0b60, 0x44e1250
A, B, RATIO, SEARCH = 0x421a3c0, 0x421a520, 0x14ca350, 0x45578e0
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
MEM, UNWRAP = 0x64dfb50, 0x64df830
NAMES = {CORE: '5vault7deposit', NEW: '9new_vault', DROP: 'vault..Vault$GT$',
         OUTPUT: 'vault..DepositOutput$GT$', SEARCH: '16binary_search_by',
         A: 'negative_exempt', B: 'share_exempt', RATIO: 'checked_ratio'}
GOT = {FREE: (0x635de30, '_rjem_sdallocx'), PANIC: (0x1680cab, 'panic_in_cleanup'),
       0x64e7bb0: (CORE, '7deposit'), 0x64e6a80: (A, 'negative_exempt'),
       0x64e5ae8: (B, 'share_exempt'), 0x64e0058: (RATIO, 'checked_ratio'),
       0x64e4ea8: (0x4524e40, 'report'), 0x64e5078: (0x446bdd0, 'available'),
       0x64e7170: (0x447db40, 'debit'), UNWRAP: (0x1680c10, 'unwrap_failed'),
       0x64df6a0: (0x1680c30, 'unwrap_failed')}
ROLES = {0x44a9430: 'vault_amount', 0x44e0810: 'diagnostic', 0x4472ea0: 'credit',
         0x44ad9e0: 'add_deposit', 0x3913600: 'dying_next', 0x39094e0: 'dying_next',
         0x3935f50: '4drop', **NAMES}
EXPECTED = {
    NEW: [FREE]*5 + [0x454110, 0x4593e0, 0x64e7bb0, DROP, OUTPUT, 0x64df508, DROP, RESUME, PANIC],
    DROP: [FREE]*3 + [0x3913600, 0x39094e0, 0x3935f50, RESUME, PANIC],
    OUTPUT: [0x7d0004] + [FREE]*8, SEARCH: [MEM]*5,
    RATIO: [0x458fa0, 0x459ba0, 0x459ba0],
}
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def find(im, t):
    a, = [pc for pc, (sym, _) in im.symbols.items() if sym.endswith(NAMES[t])]
    require(size(im, a) == im.symbols[a][1], 'symbol/FDE')
    return a


def body(im, a):
    return im.read(a, size(im, a))


def decode(im, a):
    data = body(im, a)
    code = list(DIS.disasm(data, a))
    require(sum(i.size for i in code) == len(data), 'incomplete decode')
    seq, edges = [], []
    mem = None
    for i in code:
        off = i.address + i.size - 4 - a
        op = i.mnemonic
        if i.op_str.startswith('rbp, qword ptr [rip'):
            mem = off
        if op == 'call':
            if i.op_str == 'rbp':
                require(mem is not None, 'memcmp load')
                off = mem
            else:
                require(bytes(i.bytes[:-4]) in (b'\xe8', b'\xff\x15'), 'call encoding')
            edges.append((i.address, off, destination(data, a, off)))
            op += ' got' if 'rip' in i.op_str else ''
        elif not op.startswith('j'):
            op += ' ' + re.sub(r'\[rip [+-] 0x\w+\]', '[rip]', i.op_str)
        seq.append(op)
    return seq, edges


def jump(im, table, a):
    return [table + k - a for k in struct.unpack('<24i', im.read(table, 96))]


def compare(node, probe, two=False):
    elf = ELFFile(io.BytesIO(probe.data))
    text, syms = relocs(elf, 'text')
    locations = {t: find(probe, t) for t in NAMES}
    bindings = {}

    def bind(t, a, off, target, is_code=False):
        pc = a + off
        kind, addend, idx = text[pc]
        src = destination(body(probe, a), a, off)
        sym = syms.get_symbol(idx).name
        r = dict(offset=off, width=4, type=kind, addend=addend, target_va=target,
                 probe_va=src, symbol=sym)
        if target in GOT or target in (0x64df508, MEM):
            require(kind == 9 and addend == -4, 'GOT field')
            if target in GOT:
                fn, label = GOT[target]
                require(node.dynamic[target] == hex(fn) and fn in node.frames and
                        label in sym, f'slot binding {target:#x} {sym}')
                dest = int(probe.dynamic[src], 16)
                require(dest == syms.get_symbol(idx)['st_value'], 'GOT symbol')
                if fn in locations:
                    require(locations[fn] == dest, 'wrong helper')
                r.update(node_fn=fn, probe_fn=dest)
            else:
                require(node.dynamic[target] == probe.dynamic[src] == sym ==
                        ('memcmp' if target == MEM else 'memcpy'), 'import')
        elif target == RESUME:
            require((kind, addend, sym) == (4, -4, '_Unwind_Resume'), 'resume')
            r.update(node_slot=resume(ELFFile(io.BytesIO(node.data)), node.read, target),
                     probe_slot=resume(elf, probe.read, src))
        elif is_code or target in ROLES:
            pc_rela(text, syms, pc, src-pc-4, 4)
            name, length = probe.symbols[src]
            require(name.endswith(ROLES[target]) and target in node.frames, 'direct callee')
            if target in locations:
                require(src == locations[target], 'call redirected')
            r.update(callee=name, node_length=size(node, target), probe_length=length)
        else:
            pc_rela(text, syms, pc, src-pc-4, 2)
            if target == 0x7d0004:
                values = jump(node, target, t)
                require(jump(probe, src, a) == values and all(0 <= v < size(node, t) for v in values),
                        'jump table')
                r['labels'] = values
            else:
                count = 8 if t == RATIO or target == 0x4593e0 else 16
                literal = node.read(target, count)
                require(probe.read(src, count) == literal, f"constant {target:#x}")
                r['literal'] = literal.hex()
        require(bindings.setdefault(target, src) == src, 'inconsistent references')
        return r

    same = []
    for t, a in locations.items():
        if t == CORE:
            continue
        x, y = body(node, t), body(probe, a)
        require(len(x) == len(y), 'extent')
        offsets = sorted(pc-a for pc in text if a <= pc < a+len(y))
        targets = [destination(x, t, o) for o in offsets]
        if t in EXPECTED:
            require(targets == EXPECTED[t], 'target sequence')
        else:
            require(t in (A, B) and len(targets) == 16, 'set operands')
        fields = [bind(t, a, o, dst) for o, dst in zip(offsets, targets, strict=True)]
        metrics = validate(y, x, a, t, fields)
        left, right = node.extract(t, len(x), fields), probe.extract(a, len(y), fields)
        for key in ['common', 'frame'] + (['table'] if left['lsda'] else []):
            u, w = [checked(r, key, bytes.fromhex(r[key])) for r in (left, right)]
            require(u == w, 'unwind')
        for i in range(len(y)):
            bad = bytearray(y)
            bad[i] ^= 1
            reject(validate, bad, x, a, t, fields)
        reject(validate, y[:-1], x, a, t, fields)
        same.append(dict(node=left, probe=right, target_body=x.hex(), probe_body=y.hex(),
                         relocations=fields, comparison=metrics))

    a = locations[CORE]
    left, nt = decode(node, CORE)
    right, pt = decode(probe, a)
    require((size(node, CORE), len(left), len(nt)) == (2769, 606, 24), 'target')
    shape = (2746, 593, 24) if two else (2724, 588, 23)
    require((size(probe, a), len(right), len(pt)) == shape, 'candidate')
    aligned = sum(m.size for m in difflib.SequenceMatcher(None, left, right, autojunk=False)
                  .get_matching_blocks())
    require(aligned == (462 if two else 397), 'alignment')
    omitted, = [r for r in nt if r[0] == 0x44af2a7]
    require(omitted[2] == UNWRAP and node.dynamic[UNWRAP] == '0x1680c10', 'child unwrap')
    edges = []
    if two:
        omitted = None
    paired = [r for r in nt if r != omitted]
    ratio = paired.pop(20)
    require(ratio[0] == 0x44af279, 'ratio block')
    paired.insert(14, ratio)
    for (u, o, target), (z, k, src) in zip(paired, pt, strict=True):
        row = bind(CORE, a, k, target, True)
        require(row['probe_va'] == src, 'call field')
        edges.append(dict(row, node_site=u, probe_site=z, node_offset=o))
    l = node.extract(CORE, 2769, [dict(r, offset=r['node_offset']) for r in edges])
    r = probe.extract(a, shape[0], edges)
    for im, meta, calls in [(node, l, nt), (probe, r, pt)]:
        edge, = meta['edges']
        require(edge['site'] == calls[-6 if im.node else (-5 if two else -4)][0], 'panic site')
        require(im.read(edge['landing'], 2) == b'\x0f\x0b', 'landing')
    for seq, first, second, reg in [
            (left, 'r15', '0x18', 'rax'), (right, 'r13', '0x10', 'r15')]:
        if two and seq is right:
            require('cmp dword ptr [rsi], 1' in seq, 'narrow entry control')
        else:
            require(f'mov {first}, qword ptr [rsi]' in seq and f'cmp {first}, 1' in seq and
                    f'cmp dword ptr [rsp + {second}], 1' in seq, 'relationship widths')
        require(f'movabs {reg}, 0x8000000000000019' in seq and
                f'add {reg}, -0x15' in seq and f'mov qword ptr [rdi], {reg}' in seq and
                'movsd qword ptr [rdi + 8], xmm0' in seq and
                'mov dword ptr [rdi + 0x20], eax' in seq, 'success result')
    # Pair literal contents, independently of block order or LLVM symbol numbers.
    literals = {0x4599a0: 8, 0x459808: 8, 0x459360: 8, 0x458e50: 8, 0x459920: 8,
                0x459038: 8, 0x451210: 16, 0x450170: 16, 0x7d3212: 43}
    referenced = {destination(body(node, CORE), CORE, i.address+i.size-4-CORE)
                  for i in DIS.disasm(body(node, CORE), CORE) if 'rip' in i.op_str}
    require(set(literals) <= referenced, 'target literals')
    # Preserve every data relocation too, including unresolved diagnostic sites.
    data = []
    for pc in sorted(text):
        if a <= pc < a+shape[0] and pc-a not in {row['offset'] for row in edges}:
            kind, addend, idx = text[pc]
            dest = destination(body(probe, a), a, pc-a)
            pc_rela(text, syms, pc, dest-pc-4, 2)
            data.append(dict(offset=pc-a, type=kind, addend=addend, probe_va=dest,
                             symbol=syms.get_symbol(idx).name))
    for target, count in literals.items():
        value = node.read(target, count)
        hits = [d for d in data if probe.read(d['probe_va'], count) == value]
        require(hits, 'literal absent')
        for hit in hits:
            hit.update(target_va=target, literal=value.hex())
    # Option::unwrap_failed gets a Location in rdi from the preceding lea.
    for e in edges:
        if e['target_va'] != UNWRAP or e['node_site'] == 0x44af2b4:
            continue
        u, z = e['node_site'], e['probe_site']
        require(node.read(u-7, 3) == probe.read(z-7, 3) == bytes.fromhex('488d3d'), 'location lea')
        point = destination(body(node, CORE), CORE, u-4-CORE)
        ref, = [d for d in data if d['offset'] == z-4-a]
        expected = v.meaning(node.data, node.sections, node.dynamic, None, 2, point)
        observed = v.meaning(probe.data, probe.sections, probe.dynamic, None, 2, ref['probe_va'])
        require(expected == observed and 'btree/navigate.rs' in expected, 'child iterator panic')
        ref.update(target_va=point, location=expected)
    require(len(edges) + len(data) == (50 if two else 46), 'core RELA count')
    return dict(target_sha256=SHA, aligned=aligned, core=dict(node=l, probe=r,
                target_body=body(node, CORE).hex(), probe_body=body(probe, a).hex(),
                edges=edges, unpaired_call=omitted, remaining_rela=data), same_build=same)


def main():
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == SHA, 'wrong target')
    node = Image(raw, True)
    def read(path):
        return Image((path / 'release/hl_i3925_b2_bin').read_bytes(), False)
    first, second = map(Path, sys.argv[1:])
    record = compare(node, read(first))
    require(record == compare(node, read(second)), 'build drift')
    other = compare(node, read(first / 'two'), True)
    require(other == compare(node, read(second / 'two'), True), 'two-unit build drift')
    record['two_units'] = other
    split = read(first / 'split')
    record['split'] = {}
    for t in (NEW, DROP, CORE):
        a = find(split, t)
        require(size(split, a) != size(node, t), 'split layout unexpectedly matched')
        record['split'][hex(t)] = dict(symbol=split.symbols[a][0], fde=split.frames[a],
                                        body=body(split, a).hex())
    print(json.dumps(record, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
