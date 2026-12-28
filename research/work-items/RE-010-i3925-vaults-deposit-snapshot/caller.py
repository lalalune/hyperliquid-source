"""Compare the deposit caller and its own linked specializations."""
import argparse
import difflib
import io
import json
from pathlib import Path
import re
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-010-i3917-bridge-voter-vectors')
import collect as c
from collect import Image, destination, digest, pc_rela, reject, relocs, require, size, v, validate

ROOT = 0x44ad9e0
DYING, FREE, UNWRAP = 0x3905690, 0x64df4a0, 0x64df830
ROLES = {
    0x44a9430: 'vault_amount', 0x3bcc440: '9from_iter',
    0x3cd3dd0: '5entry', 0x3f170d0: '10or_default', DYING: '10dying_next',
    0x3cd3550: '5entry', 0x3f19c20: '9or_insert', 0x37c2a90: 'tree_next',
    0x44e42a0: 'drop_in_place', 0x44e46e0: 'drop_in_place',
}
GOT = {
    FREE: (0x635de30, '_rjem_sdallocx'), UNWRAP: (0x1680c10, 'unwrap_failed'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'), 0x64e4ea8: (0x4524e40, 'report'),
}
DEPS = {
    0x3cd3dd0: [0x3dd65d0, DYING, 0x45525a0, 0x388fe80, FREE, DYING, 0x64dfb50, c.RESUME, c.RESUME],
    DYING: [FREE]*4 + [0x646ebc0, UNWRAP, 0x646ec38, UNWRAP],
    0x3cd3550: [0x3dd3680, 0x3913600, 0x45578e0, 0x388af80,
                FREE, 0x3913600, 0x64dfb50, c.RESUME, c.RESUME],
    0x44e42a0: [FREE, DYING], 0x44e46e0: [FREE, DYING],
}
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def body(image, va):
    return image.read(va, size(image, va))


def decode(image, va):
    data = body(image, va)
    ins = list(DIS.disasm(data, va))
    require(ins[-1].address + ins[-1].size == va+len(data), 'extent')
    seq, calls = [], []
    for i in ins:
        if i.mnemonic == 'call':
            loc = i.address + i.size - 4
            calls.append((loc-va, destination(data, va, loc-va)))
            seq.append(i.mnemonic + (' got' if 'rip' in i.op_str else ''))
        elif i.mnemonic.startswith('j'):
            seq.append(i.mnemonic)
        else:
            seq.append(i.mnemonic+' '+re.sub(r'\[rip [+-] 0x\w+\]', '[rip]', i.op_str))
    return seq, calls


def inspect(node, data):
    probe = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    a, = [b for b, (name, n) in probe.symbols.items() if name.endswith('11add_deposit') and n > 1500]
    require(size(node, ROOT) == 2367 and size(probe, a) == probe.symbols[a][1] == 2373, 'caller')
    ns, nt = decode(node, ROOT)
    ps, pt = decode(probe, a)
    blocks = difflib.SequenceMatcher(None, ns, ps, autojunk=False).get_matching_blocks()
    require(len(ns) == len(ps) == 543 and sum(b.size for b in blocks) == 471, 'alignment')
    links, edges = {}, []
    for im, addr in ((node, ROOT), (probe, a)):
        sec = ELFFile(io.BytesIO(im.data)).get_section_by_name('.text')
        for start in [addr] + [t for t in DEPS if im.node]:
            require(sec['sh_addr'] <= start and start+size(im, start) <= sec['sh_addr']+sec['sh_size'],
                    'text range')

    def field(t, b, offset, dst, src):
        k, add, idx = text[b+offset]
        name = syms.get_symbol(idx).name
        require(links.setdefault(dst, src) == src, 'split target')
        row = dict(offset=offset, type=k, addend=add, symbol=name, width=4,
                   target_va=dst, probe_va=src)
        if dst in GOT:
            fn, label = GOT[dst]
            require(k == 9 and add == -4 and label in name and node.dynamic[dst] == hex(fn)
                    and fn in node.frames, 'GOT')
            row['function'] = fn
        elif dst == 0x64dfb50:
            require((k, add, name) == (9, -4, 'memcmp'), 'memcmp')
        elif dst in (0x646ebc0, 0x646ec38):
            pc_rela(text, syms, b+offset, src-b-offset-4, 2)
            loc = v.meaning(node.data, node.sections, node.dynamic, None, 2, dst)
            require(loc == v.meaning(data, probe.sections, probe.dynamic, None, 2, src)
                    and 'btree/navigate.rs' in loc, 'iterator panic site')
            row['location'] = loc
        elif dst == c.RESUME:
            require((k, add, name) == (4, -4, '_Unwind_Resume'), 'resume')
            row['node_slot'] = c.resume(ELFFile(io.BytesIO(node.data)), node.read, dst)
            row['probe_slot'] = c.resume(ELFFile(io.BytesIO(data)), probe.read, src)
        else:
            pc_rela(text, syms, b+offset, src-b-offset-4, 4)
            sym, length = probe.symbols[src]
            require(length == size(probe, src) and dst in node.frames, 'callee FDE')
            if t == ROOT:
                require(ROLES[dst] in sym, 'callee role')
            row.update(callee=sym, target_extent=size(node, dst), probe_extent=length)
        return row

    for (u, dst), (o, src) in zip(nt, pt, strict=True):
        f = field(ROOT, a, o, dst, src)
        require(node.read(ROOT+u-(2 if dst in GOT else 1), 2 if dst in GOT else 1)
                == probe.read(a+o-(2 if dst in GOT else 1), 2 if dst in GOT else 1)
                == (b'\xff\x15' if dst in GOT else b'\xe8'), 'call encoding')
        edges.append(dict(f, node_offset=u))
    require(len(edges) == 19 and sum(f['type'] == 9 for f in edges) == 6, 'call count')
    left = node.extract(ROOT, len(body(node, ROOT)), [dict(f, offset=f['node_offset']) for f in edges])
    right = probe.extract(a, size(probe, a), edges)
    require(len(left['sites']) == len(right['sites']) == 8, 'LSDA ranges')
    require(len(left['edges']) == len(right['edges']) == 8, 'protected calls')
    for l, r in zip(left['edges'], right['edges'], strict=True):
        require(links[l['destination']] == r['destination'] and l['action'] == r['action'],
                'landing edge')
    helpers = []
    sec = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    for t, expected in DEPS.items():
        b = links[t]
        require(sec['sh_addr'] <= b and b+size(probe, b) <= sec['sh_addr']+sec['sh_size'],
                'helper text range')
        x, y = body(node, t), body(probe, b)
        require(len(x) == len(y), 'helper length')
        offsets = sorted(i-b for i in text if b <= i < b+len(y))
        fields = []
        for o, dst in zip(offsets, expected, strict=True):
            require(destination(x, t, o) == dst, 'helper edge')
            fields.append(field(t, b, o, dst, destination(y, b, o)))
        metrics = validate(y, x, b, t, fields)
        for i in range(len(y)):
            bad = bytearray(y)
            bad[i] ^= 1
            reject(validate, bad, x, b, t, fields)
        for j in range(len(fields)):
            reject(validate, y, x, b, t, fields[:j]+fields[j+1:])
        reject(validate, y[:-1], x, b, t, fields)
        helpers.append(dict(node=t, probe=b, target_body=x.hex(), probe_body=y.hex(),
                            metrics=metrics, fields=fields))
    return dict(target_sha256=v.SHA, node=left, probe=right, target_body=body(node, ROOT).hex(),
                probe_body=body(probe, a).hex(), aligned=blocks, calls=edges, helpers=helpers)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    binary = (c.ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(binary) == v.SHA, 'target')
    node = Image(binary, True)
    first, second = [inspect(node, (p/'release/hl_i3925_dep_bin').read_bytes()) for p in args.builds]
    require(first == second, 'two-build drift')
    path = HERE/'caller.json'
    raw = json.dumps(first, indent=1)+'\n'
    if args.write:
        path.write_text(raw, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == raw, 'record drift')
    print(v.SHA, '0x44ad9e0 target 2367, probe 2373, unmatched, 471/543 aligned')
    print('13 direct, 6 GOT, 8 LSDA ranges, protected calls', len(first['node']['edges']))
    for r in first['helpers']:
        m = r['metrics']
        print(hex(r['node']), m['bytes'], 'raw', m['raw_equal_bytes'],
              'RELA fields', len(r['fields']), 'outside', m['equal_non_relocation_bytes'])
