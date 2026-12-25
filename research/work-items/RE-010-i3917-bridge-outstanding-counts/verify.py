"""Compare whole #115 vote count FDEs, using live ELF .rela.text fields."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile
from build import build, HERE, PARENT, PREVIOUS

ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, require, load_registry
import importlib.util

spec = importlib.util.spec_from_file_location('trackers', PARENT / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Caller, call site, end, ordered direct targets.
COUNTS = {
    0x43523d0: (0x368acd0, 0x368b33c, 0x435284e,
                [0x37c5300, 0x45521d0, 0x37ccf90, 0x35bd940, 0x45521d0, 0x37ccf90, 0x35bd940]),
    0x4352bd0: (0x368d380, 0x368dc27, 0x435310e,
                [0x37c7af0, 0x4555910, 0x37ccf90, 0x35be600, 0x35bd570, 0x4552770,
                 0x4552770, 0x37ccf90, 0x35be600, 0x35bd570, 0x4555910]),
}
PANICS = [0x6487748, 0x64df520, 0x6487a00, 0x64df848]
STEPS = {0x37c5300, 0x37c7af0, 0x37ccf90}
DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('accepted corrupt candidate')


def linked(body, va, fields, side):
    return [va + r['offset'] + 4 + struct.unpack_from('<i', body, r['offset'])[0]
            for r in fields] == [r[side] for r in fields]


def validate(source, target, at, va, fields):
    result = compare(source, target, fields)
    require(result['relocation_qualified'], 'difference outside RELA')
    require(linked(source, at, fields, 'probe_va'), 'redirected compiler operand')
    require(linked(target, va, fields, 'target_va'), 'redirected node operand')
    return result


def calls(blob, start):
    return {i.address: int(i.op_str, 16) for i in DECODER.disasm(blob, start)
            if i.mnemonic == 'call' and i.op_str.startswith('0x')}


def examine(data, node, bounds):
    ns, ps = v.sections(node), v.sections(data)
    nd, pd = v.dynamic(node, ns), v.dynamic(data, ps)
    syms = v.symbols(data, ps)
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name('.rela.text')
    symtab = elf.get_section(rela['sh_link'])
    rels = list(rela.iter_relocations())
    report = {}
    bodies = bytearray()
    helpers = {}
    steps = {}
    for va, (caller, pc, end, targets) in COUNTS.items():
        require(bounds[va] == end, 'count FDE')
        tb = v.read(node, ns, caller, bounds[caller] - caller)
        require(calls(tb, caller)[pc] == va, 'node caller')
        guard = tb[pc-caller+5:pc-caller+17]
        require(guard[:8] == bytes.fromhex('483d970800000f87'), 'unsigned > 2199')
        entry, = [a for a, (name, _) in syms.items() if name == f'a{caller:x}']
        cb = v.read(data, ps, entry, syms[entry][1])
        (call, at), = [(p, a) for p, a in calls(cb, entry).items()
                       if syms.get(a, ('',))[0] == '_ZN4base6SatSum7sat_sum']
        require(syms[at][1] == end-va, 'probe count extent')
        pairs = [va] + list(dict.fromkeys(t for t in targets if t not in STEPS))
        for key in pairs:
            if hex(key) in report:
                continue
            count = key == va
            address = at if count else helpers[key]
            size = bounds[key] - key
            require(syms[address][1] == size, 'helper extent')
            source = v.read(data, ps, address, size)
            target = v.read(node, ns, key, size)
            expected = targets + PANICS if count else [0x64dfb50] * (5 if size > 400 else 1)
            kinds = [4]*len(targets) + [2, 9, 2, 9] if count else [9]*len(expected)
            rows = []
            local = [r for r in rels if address <= r['r_offset'] < address+size]
            require([r['r_info_type'] for r in local] == kinds, 'unexpected RELA set')
            for r, dst, kind in zip(local, expected, kinds):
                offset = r['r_offset'] - address
                addend = r['r_addend']
                sym = symtab.get_symbol(r['r_info_sym'])
                ptr = address + offset + 4 + struct.unpack_from('<i', source, offset)[0]
                row = dict(offset=offset, width=4, type=kind, addend=addend,
                           probe_va=ptr, target_va=dst, symbol=sym.name or '.data.rel.ro')
                if kind == 4:
                    require(addend == -4 and ptr == sym['st_value'] and dst in bounds, 'PLT32')
                    require(source[offset-1] == 0xe8, 'call opcode')
                    name, length = syms[ptr]
                    if dst in STEPS:
                        jump = v.read(data, ps, ptr, length)
                        require(name == '_ZN4base9tree_next' and length == 5 and jump[0] == 0xe9, 'tree adapter')
                        step = ptr + 5 + struct.unpack_from('<i', jump, 1)[0]
                        row['adapter'] = jump.hex()
                        require('btree..map..Iter' in syms[step][0], 'step symbol')
                        evidence = dict(probe=step, probe_size=syms[step][1],
                                        target_size=bounds[dst]-dst)
                        require(steps.setdefault(hex(dst), evidence) == evidence, 'inconsistent iterator')
                    else:
                        require('binary_search_by' in name or 'search_tree' in name, 'search symbol')
                        require(helpers.setdefault(dst, ptr) == ptr, 'inconsistent search')
                elif kind == 2:
                    require(ptr == sym['st_value'] + addend + 4, 'PC32 section addend')
                    location = v.meaning(data, ps, pd, syms, kind, ptr)
                    require(location == v.meaning(node, ns, nd, None, kind, dst), 'panic Location')
                    row['location'] = location
                elif count:
                    require(addend == -4 and int(pd[ptr], 16) == sym['st_value'], 'panic GOT')
                    panic = {0x64df520: (0x1681da0, 'add'), 0x64df848: (0x1681e40, 'sub')}[dst]
                    require(nd[dst] == hex(panic[0]) and panic[0] in bounds and
                            f'panic_const_{panic[1]}_overflow' in sym.name, 'panic target')
                    row['node_got_value'] = nd[dst]
                else:
                    require(addend == -4 and sym.name == pd[ptr] == nd[dst] == 'memcmp', 'memcmp GOT')
                rows.append(row)
            result = validate(source, target, address, key, rows)
            for i in range(len(rows)):
                reject(validate, source, target, address, key, rows[:i]+rows[i+1:])
                changed = bytearray(target)
                changed[rows[i]['offset']] ^= 1
                reject(validate, source, changed, address, key, rows)
            for i in range(size):
                changed = bytearray(source)
                changed[i] ^= 1
                reject(validate, changed, target, address, key, rows)
            reject(validate, source[:-1], target, address, key, rows)
            record = dict(start=key, end=bounds[key], probe_start=address, offset=len(bodies),
                          source_sha256=digest(source), target_sha256=digest(target),
                          symbol=syms[address][0], comparison=result, relocations=rows)
            if count:
                record.update(caller=hex(caller), call_site=hex(pc), guard=guard.hex(),
                              probe_call_offset=call-entry)
            report[hex(key)] = record
            bodies.extend(source)
            print(hex(key), size, 'raw', result['raw_equal_bytes'], 'RELA', len(rows),
                  'unmasked differences', result['non_relocation_difference_offsets'], flush=True)
    return bytes(bodies), dict(target_sha256=v.SHA, functions=report, iterator_gaps=steps)


def stable(content):
    """Records without the addresses inside the linked probe, which move with the C runtime files of the host."""
    if not content.startswith(b'{'):
        return content
    def walk(x):
        if isinstance(x, dict):
            return {k: walk(v) for k, v in x.items() if k not in ('probe', 'probe_start', 'probe_va')}
        return [walk(v) for v in x] if isinstance(x, list) else x
    return walk(json.loads(content))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(node) == v.SHA, 'node digest')
    bounds = {f['start']: f['end'] for f in v.eh_frame_records(node, v.sections(node))[1]}
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        first = examine(build(Path(tmp)/'one'), node, bounds)
        require(first == examine(build(Path(tmp)/'two'), node, bounds), 'two-build drift')
    bodies, report = first
    previous = (PREVIOUS/'outlined.bin').read_bytes()
    require(len(previous) == 1098 and len(previous) != bounds[0x43523d0]-0x43523d0, 'control')
    for name, content in [('bodies.bin', bodies), ('records.json', (json.dumps(report, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        require(stable((HERE/name).read_bytes()) == stable(content), 'drift in '+name)
    if not args.write:
        reg = load_registry(ROOT)
        for name in ['bodies.bin', 'records.json']:
            path = HERE / name
            require(reg['evidence_sha256'][str(path.relative_to(ROOT))] == digest(path.read_bytes()), 'evidence pin')
        for start in COUNTS:
            row, = [w for w in reg['windows'] if w['target'] == 'node115'
                    and w['start'] < bounds[start] and start < w['end']]
            item = report['functions'][hex(start)]
            require((row['start'], row['end'], row['component']) == (start, bounds[start], 'bridge')
                    and row['source']['body_sha256'] == item['source_sha256']
                    and row['target_body_sha256'] == item['target_sha256'], 'registration')
    print('Two identical comparisons. Rejected all source flips, field omissions, target redirects and truncations.')


if __name__ == '__main__':
    main()
