"""RE-010 #3917. Linked deposit electorate and the cleanup on a failed call."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
import sets
from sets import (ROOT, Image, calls, checked, destination, digest, direct,
                  pc_rela, reject, relocs, require, size, v)
from steps import DIS

CALLER, MEMBER, DROP = 0x3687710, 0x41f7c40, 0x3935f50
COLLECT, VECTOR = 0x451f3b0, 0x3db3ff0


def build(path):
    _, control = sets.build(path)
    main = path/'src/main.rs'
    src = main.read_text()
    decl = 'pub struct Share(pub f64);'
    start = src.index('#[inline(never)]\n#[no_mangle]\npub fn share(')
    end = src.index('\n}', start)+2
    require(src.count(decl) == 1, 'share declaration')
    module = 'use base::Address;\nuse std::collections::BTreeSet;\n'+decl+'\n'+src[start:end]+'\n'
    (path/'electorate.rs').write_text(module)
    main.write_text((src[:start]+src[end:]).replace(decl, 'pub use electorate::{Share,share};'))
    subprocess.run(['rustc', '+1.95.0', '--crate-type=rlib', '--edition=2021', '-Copt-level=3',
                    '-Coverflow-checks=yes', '-Ccodegen-units=3', '-Cembed-bitcode=yes',
                    '--extern', 'base=libbase.rlib', 'electorate.rs'], cwd=path, check=True)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j3', '--offline', '--locked', '--release',
                    '--bin', 'node115_error_drop', '--', '--extern', 'base=libbase.rlib',
                    '--extern', 'hard_quorum_policy=libhard_quorum_policy.rlib',
                    '-Clink-arg=-Wl,--emit-relocs', '-Ccodegen-units=16', '-Ldependency=.',
                    '--extern', 'electorate=libelectorate.rlib'], cwd=path, check=True)
    return control, (path/'target/release/node115_error_drop').read_bytes()


def instructions(code):
    decoded = list(DIS.disasm(code, 0))
    require(sum(i.size for i in decoded) == len(code), 'incomplete disassembly')
    return [i for i in decoded if not i.mnemonic.endswith('nop')]


def check_flow(x, y, fields, left, right):
    # Both PCs are offsets within their respective complete FDEs.
    u, w = instructions(x), instructions(y)
    translate = {i.address:j.address for i, j in zip(u, w, strict=True)}
    translate[len(x)] = len(y)
    refs = {r['offset']:r['probe_offset'] for r in fields}
    branches = []
    for i, j in zip(u, w, strict=True):
        if i.mnemonic == 'call':
            require(j.mnemonic == 'call' and refs.pop(i.address+i.size-4) == j.address+j.size-4,
                    'call correspondence')
            if i.address == 0x1de:
                require(i.bytes[:-4] == b'\xe8' and j.bytes[:-4] == b'\xff\x15', 'membership call')
            else:
                require(i.bytes[:-4] == j.bytes[:-4], 'call opcode')
        elif i.mnemonic.startswith('j'):
            dst = int(i.op_str, 16)
            require(i.mnemonic == j.mnemonic and translate[dst] == int(j.op_str, 16), 'branch')
            branches.append([i.address, dst, j.address, translate[dst]])
        else:
            require(i.bytes == j.bytes, f'instruction at +{i.address:#x}')
    require(not refs, 'unconsumed fields')
    for a, b in zip(left, right, strict=True):
        start, length, pad, action = a
        require(b == [translate[start], translate[start+length]-translate[start],
                      translate[pad], action], 'exception range')
    return dict(instructions=len(u), branches=branches)


def compare_caller(n, p, text, syms, links, control):
    a = links[CALLER]
    x = n.read(CALLER, size(n, CALLER))
    y = p.read(a, size(p, a))
    require(len(x) == 654 and len(y) == p.symbols[a][1] == 670, 'unmatched caller')
    offsets = sorted(pc-a for pc in text if a <= pc < a+len(y))
    fields = []
    for off, old in zip(offsets, control['relocations'], strict=True):
        t, k = old['target_va'], old['offset']
        require(destination(x, CALLER, k) == t, 'node operand')
        b = destination(y, a, off)
        if t == MEMBER:
            kind, addend, idx = text[a+off]
            sym = syms.get_symbol(idx)
            dest = int(p.dynamic[b], 16)
            require((kind, addend, sym.name, sym['st_value']) == (9, -4, 'share', dest)
                    and p.symbols[dest] == ('share', 1012), 'electorate slot')
            links[t] = dest
            field = dict(type=kind, addend=addend, symbol=sym.name, target_va=t,
                         probe_va=b, probe_function=dest, width=4)
        else:
            field = sets.bind(n, p, text, syms, links, a+off, t, b)
        fields.append(dict(offset=k, probe_offset=off, **field))
    left = n.extract(CALLER, len(x), fields)
    right = p.extract(a, len(y), [dict(r, offset=r['probe_offset']) for r in fields])
    require([i.address for i in DIS.disasm(x, 0) if i.mnemonic.endswith('nop')] == []
            and [(i.address, i.size) for i in DIS.disasm(y, 0) if i.mnemonic.endswith('nop')]
            == [(0x241, 15)], 'alignment before drain')
    for key in ('common', 'frame'):
        u, w = [checked(r, key, bytes.fromhex(r[key])) for r in (left, right)]
        if key == 'frame':
            # After advancing to +14 in the prologue, DW_CFA_advance_loc2
            # reaches the first pop at +0x259 or +0x269.
            require(u[55:58] == b'\x03\x4b\x02' and w[55:58] == b'\x03\x5b\x02'
                    and x[0x259] == y[0x269] == 0x5b, 'epilogue advance')
            require(u[:12] == w[:12] and u[16:55] == w[16:55] and u[58:] == w[58:], 'CFI')
        else:
            require(u == w, 'CIE')
    flow = check_flow(x, y, fields, left['sites'], right['sites'])
    corrupt = bytearray(y)
    corrupt[0] ^= 1
    reject(check_flow, x, corrupt, fields, left['sites'], right['sites'])
    altered = [row.copy() for row in right['sites']]
    altered[3][2] = altered[1][2]
    reject(check_flow, x, y, fields, left['sites'], altered)
    branch = bytearray(y)
    branch[flow['branches'][0][2]+1] ^= 1
    reject(check_flow, x, branch, fields, left['sites'], right['sites'])
    return dict(node=left, probe=right, fields=fields, source=y.hex(),
                target_sha256=digest(x), flow=flow, status='extent mismatch')


def inspect(n, control, candidate):
    old = sets.examine(n, control)
    prior, = [r for r in old['records'] if r['node']['start'] == CALLER]
    old_member, = [r for r in prior['relocations'] if r['target_va'] == MEMBER]
    require(old_member['probe_size'] == 994, 'direct control extent')
    p = Image(candidate, False)
    text, syms = relocs(ELFFile(io.BytesIO(candidate)), 'text')
    tracker, = [a for a, (s, _) in p.symbols.items() if s == 'a368d380']
    a, = {d for _, d in direct(p, tracker) if p.symbols.get(d, ('',))[0].endswith('6quorum')}
    sites = calls(p, tracker, a)
    require(len(sites) == len(calls(n, 0x368d380, CALLER)) == 2, 'decision count')
    for site in sites:
        pc_rela(text, syms, site+1, a-site-5, 4)
    links = {CALLER:a}
    caller = compare_caller(n, p, text, syms, links, prior)
    specs = {
        MEMBER: ('share', [sets.CMP, 0x451210, 0x450170, 0x646ebd8, sets.UNWRAP,
                           0x646aa60, sets.UNWRAP, 0x64841f0, 0x64df520]),
        DROP: ('4drop', [0x39094e0]),
    }
    rows = [sets.compare(n, p, text, syms, links, t, links[t], specs.get(t))
            for t in (COLLECT, VECTOR, MEMBER, DROP)]
    return dict(target_sha256=v.SHA, tracker=tracker, sites=sites, caller=caller,
                direct_control=old_member, records=rows)


def report(result, write):
    path = HERE/'electorate.json'
    raw = json.dumps(result, indent=1, sort_keys=True)+'\n'
    if write:
        path.write_text(raw)
    require(path.read_text() == raw, 'record drift')
    print('RE-010 #3917 #115', v.SHA)
    print('Direct control: 654-byte caller, 994-byte membership test.')
    print('Separate electorate: 670 vs 654 bytes, unmatched. 1012-byte membership test.')
    flow = result['caller']['flow']
    print(flow['instructions'], 'non-padding instructions,', len(flow['branches']),
          'branches,', len(result['caller']['node']['sites']), 'LSDA ranges')
    for row in result['records']:
        r = row['comparison']
        print(hex(row['node']['start']), hex(row['node']['end']), r['raw_equal_bytes'], '/',
              r['bytes'], 'raw equal,', r['equal_non_relocation_bytes'], 'equal outside',
              len(row['relocations']), 'RELA fields')
    print('Rejected instruction, branch and cleanup changes, flips, truncation, omissions and redirects.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'target')
    n = Image(data, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        result = inspect(n, *build(Path(d)/'first'))
        require(result == inspect(n, *build(Path(d)/'second')), 'rebuild')
    report(result, args.write)
