"""RE-001 #3914. Compare the linked CoreWriter decode paths including Rust exception handling."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import importlib.util
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_FS, X86_REG_RIP

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("abi", HERE.parent / "RE-010-node115-l1-shared-abi-decode/verify.py")
abi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(abi)
require, compare, digest = abi.require, abi.compare, abi.digest
sys.path.insert(0, str(HERE.parent / 'RE-001-agent-edges-3900d60'))
from edges import m, trees

DIS = Cs(CS_ARCH_X86, CS_MODE_64)
DIS.detail = True
GOT = {0x64dfe88: 0x5bb19f0, 0x64dfe90: 0x6500090, 0x64e0b20: 0x1560a40,
       0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}


def short(name):
    return re.sub(r'17h[0-9a-f]{16}E$', 'E', name.split('.llvm.')[0])


def decode(code, start):
    boundaries, refs = {0}, {}
    for ins in DIS.disasm(code, start):
        off = ins.address - start
        boundaries.add(off + ins.size)
        for op in ins.operands:
            if op.type == X86_OP_IMM and ins.mnemonic == 'call':
                require(ins.imm_size == 4, 'call width')
                refs[off + ins.imm_offset] = (off, ins.mnemonic, op.imm)
            if op.type == X86_OP_MEM and (op.mem.base == X86_REG_RIP or op.mem.segment == X86_REG_FS):
                require(ins.size - ins.disp_offset - ins.imm_size == 4, f'displacement width {ins.address:x} {ins.op_str}')
                dest = op.mem.disp
                if op.mem.base == X86_REG_RIP:
                    dest += ins.address + ins.size
                refs[off + ins.disp_offset] = (off, ins.mnemonic, dest)
    require(max(boundaries) == len(code), 'short decode')
    return boundaries, refs


def frame(image, x, size, personality, boundaries):
    if not personality:
        return trees.unwind(image, x, size, 0, 0)
    f = image.extent(x, size)
    cie, fde = (bytes.fromhex(f[k + '_hex']) for k in ('cie', 'fde'))
    require(cie[8:19] == bytes.fromhex('017a504c5200017810079b') and
            cie[23:25] == b'\x1b\x1b' and fde[16] == 4, 'zPLR layout')
    slot = m.dest(cie, f['cie'], 19) - 4
    require(image.relative[slot] == personality, 'Rust personality')
    # All lengths and action indexes in these tables fit in one ULEB byte.
    head = image.read(f['lsda'], 5)
    require(head[:2] == b'\xff\x9b' and head[3] == 1 and max(head[2:]) < 128, 'LSDA encodings')
    table = image.read(f['lsda'], 3 + head[2])
    end = 5 + head[4]
    tail = table[end:]
    require(tail[:4] == b'\x7f\0\x01\0' and 9 <= len(tail) <= 12 and
            not any(tail[4:]) and (f['lsda'] + len(table)) % 4 == 0, 'actions, type, filter')
    sites, pos, last = [], 5, 0
    while pos < end:
        row = []
        for _ in range(4):
            value, shift = 0, 0
            while True:
                require(pos < end and shift < 21, 'site ULEB')
                byte = table[pos]
                pos += 1
                value |= (byte & 127) << shift
                if byte < 128:
                    break
                shift += 7
            row.append(value)
        begin, length, pad, action = row
        require(begin >= last and length and {begin, begin+length, pad} <= boundaries and
                pad < size and action in (0, 1, 3) and (pad or not action), 'site boundary')
        last = begin + length
        sites.append(row)
    require({a for _, _, _, a in sites} == {0, 1, 3}, 'action set')
    f.update(slot=slot, personality=personality, table_hex=table.hex(), sites=sites)
    # Only address-bearing fields are removed. Preserve the range and augmentation size.
    return f, (cie[:19]+cie[23:], fde[12:17]+fde[21:], table)


def same(left, right):
    return (left[0] == right[0] and left[2:] == right[2:] and
            abs(len(left[1])-len(right[1])) in (0, 4) and left[1].rstrip(b'\0') == right[1].rstrip(b'\0'))


def tls(image):
    segment, = [p for p in image.elf.iter_segments() if p['p_type'] == 'PT_TLS']
    require(segment['p_memsz'] % segment['p_align'] == 0, 'TLS alignment')
    return segment['p_memsz']


def bind(n, l, field, u, v, sym, add, op, functions, prior):
    kind, name = field['kind'], field['symbol'].split('@')[0]
    base = sym['st_value']
    key = field['symbol']
    if name == '_ZN9node_base16argument_summaryE':
        name = '_ZN9node_base16cached_argumentsE'
    if kind == 23:
        key = 'tls ' + key
        u -= add
        v -= add
        require(sym['st_info']['type'] == 'STT_TLS' and add == field['addend'] and
                (op, add) in [('dec', 0), ('mov', 8)] and v == base - tls(l) and
                -tls(n) <= u <= -9 and u == -0x460, 'TLS offset')
    require(u == int(prior[key], 16), 'node operand')
    if kind in (2, 4) and u != m.PLT:
        require(v == base + add + 4, 'relative symbol')
    if kind == 2:
        data = bytes.fromhex(name.split('.')[1])
        require(len(data) == 16 and n.read(u, 16) == l.read(v, 16) == data, 'SIMD mask')
    elif kind == 4:
        require(op == 'call', 'direct opcode')
        if u == m.PLT:
            require(add == -4 and sym.name == '_Unwind_Resume', 'resume')
            m.primary.resume(n, u)
            m.primary.resume(l, v)
        else:
            require(short(functions[v].name) == name and u in n.index, 'direct callee')
    elif kind == 9:
        require(add == -4 and short(sym.name) == name, 'GOT symbol')
        if name == 'memcpy':
            for img, slot in ((n, u), (l, v)):
                trees.filt.imported(img, slot, name)
        else:
            require(n.relative[u] == GOT[u] and l.relative[v] == base, 'relative GOT')
            require(op == ('mov' if u == 0x64dfe90 else 'call'), 'GOT operation')
    else:
        require(kind == 23 and short(sym.name) == name, 'TLS symbol')
    return key, (u, v)


def mutated(b, i):
    return b[:i] + bytes([b[i] ^ 1]) + b[i+1:]


def dispatch(n, records):
    x = 0x38bf120
    end = n.index[x]['end']
    require(end == 0x38c044c, 'dispatcher FDE')
    addresses = {row['start'] for row in records[1:]}
    calls = [(i.address, i.operands[0].imm) for i in DIS.disasm(n.read(x, end-x), x)
             if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM
             and i.operands[0].imm in addresses]
    require(Counter(t for _, t in calls) == Counter([*addresses, 0x38d3880]), 'dispatcher edges')
    return calls


def pads(sites, refs):
    found = {}
    for start, length, pad, action in sites:
        if not pad:
            continue
        target = next((dest for off, op, dest in refs.values() if op == 'call' and off >= pad), None)
        require(target == {3: 0x64dfe88, 0: 0x38fec20, 1: 0x64df4c0}[action], 'landing call')
        require(found.setdefault(action, pad) == pad, 'pad split')
        if action != 3:
            call, = [dest for off, op, dest in refs.values()
                     if op == 'call' and start <= off < start+length]
            require(call == (0x64e0b20 if action == 0 else 0x38fec20), 'cleanup region')
    require(len(found) == 3, 'pads')


def cache_refs(image, start):
    _, refs = decode(image.read(start, 107), start)
    state, first, second, base, force, vtable, location, call, again, last = [v for _, _, v in refs.values()]
    require(first == again and second == last and state == force, 'cache references')
    return [first-base, second-base, state-base], base, vtable, location, call


def cache(image, start):
    offsets, base, table, loc, got = cache_refs(image, start)
    require(offsets == [8, 16, 24], 'cache layout')
    cell = image.read(base, 32)
    require(cell == bytes(24)+bytes([3])+bytes(7), 'initial cache')
    header = image.read(table, 40)
    require(header == bytes(8)+(bytes([8])+bytes(7))*2+bytes(16), 'Once vtable')
    require([i for i in range(40) if table+i in image.relative] == [24, 32], 'vtable slots')
    calls = [image.relative[slot] for slot in (table+24, table+32, got)]
    path = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs'
    require(image.read(image.relative[loc], len(path)) == path and image.read(loc+8, 16) ==
            bytes.fromhex('4c00000000000000db00000014000000'), 'Once location')
    return dict(cell=base, offsets=offsets, initial=cell.hex(), vtable=table,
                header=header.hex(), location=loc, file=image.relative[loc], once_slot=got, calls=calls)


def control(path):
    img = m.Image(path / 'release/core_writer_decoders')
    old, = [s for s in img.elf.get_section_by_name('.symtab').iter_symbols()
            if short(s.name) == '_ZN9node_base16argument_summaryE']
    x = old['st_value']
    require(old['st_size'] == 107 and cache_refs(img, x)[0] == [0, 8, 16], 'stand-in layout')
    try:
        cache(img, x)
    except ValueError as err:
        require(str(err) == 'cache layout', 'control reason')
    else:
        raise ValueError('stand-in accepted')
    return dict(start=x, body=img.read(x, 107).hex(), offsets=cache_refs(img, x)[0])


def helper_rows(n, l, funcs, rels, helpers):
    out = {}
    for x, y in helpers.items():
        size, span = n.index[x]['end'] - x, funcs[y]['st_size']
        require(any(f['start'] == y and f['end'] == y+span for f in l.fdes), 'helper extent')
        a, b = n.read(x, size), l.read(y, span)
        r = dict(linked=y, symbol=funcs[y].name, target_length=size, source_length=span,
                 target_hash=digest(a), source_hash=digest(b))
        if size == span:
            fields = [dict(offset=z['r_offset']-y, width=4, kind=z['r_info_type'], addend=z['r_addend'])
                      for z in rels if y <= z['r_offset'] < y+span]
            result = compare(b, a, fields)
            r.update(fields=fields, body=b.hex(), raw=result['raw_equal_bytes'],
                     differences=result['non_relocation_difference_offsets'])
        out[x] = r
    return out


def run(n, path, records):
    l = m.Image(path / 'release/core_writer_decoders')
    syms = l.elf.get_section_by_name('.symtab')
    funcs = {s['st_value']: s for s in syms.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'}
    pers, = [y for y, s in funcs.items() if s.name == 'rust_eh_personality']
    rels = sorted(l.elf.get_section_by_name('.rela.text').iter_relocations(), key=lambda r:r['r_offset'])
    rows, bindings, helpers, controls = [], {}, {}, Counter()
    for r in records['records']:
        x, size = r['start'], r['end'] - r['start']
        y, = [addr for addr, s in funcs.items() if short(s.name) == r['symbol'].split('@')[0]]
        require(funcs[y]['st_size'] == size, 'symbol extent')
        a, b = n.read(x, size), l.read(y, size)
        mask = r['relocations']
        result = compare(b, a, mask)
        require(result['relocation_qualified'], f'code {x:x}')
        bounds, left = decode(a, x)
        other, right = decode(b, y)
        require(bounds == other and list(left) == list(right) == [f['offset'] for f in mask], 'fields')
        tf, t = frame(n, x, size, 0x5cad7b0 if x != abi.LIBRARY else 0, bounds)
        sf, s = frame(l, y, size, pers if x != abi.LIBRARY else 0, other)
        require(same(t, s), 'frame')
        if x != abi.LIBRARY:
            pads(tf['sites'], left)
        inventory = [z for z in rels if y <= z['r_offset'] < y+size]
        operands = []
        for j, (f, z) in enumerate(zip(mask, inventory, strict=True)):
            i = f['offset']
            require(i == z['r_offset'] - y and f['kind'] == z['r_info_type'], 'linked relocation')
            off, op, u = left[i]
            require(right[i][:2] == (off, op), 'instruction')
            v = right[i][2]
            sym = syms.get_symbol(z['r_info_sym'])
            add = z['r_addend']
            key, pair = bind(n, l, f, u, v, sym, add, op, funcs, records['operand_targets'])
            require(bindings.setdefault(key, pair) == pair, 'split binding')
            operands.append([i, f['kind'], u, v, sym['st_value'], add])
            if op == 'call' and u != m.PLT and 'memcpy' not in key:
                addr, dest = GOT.get(u, u), l.relative[v] if f['kind'] == 9 else v
                require(helpers.setdefault(addr, dest) == dest, 'split helper')
            for side in (0, 1):
                bad = [u, v]
                bad[side] ^= 1
                try:
                    bind(n, l, f, *bad, sym, add, op, funcs, records['operand_targets'])
                except (ValueError, KeyError):
                    controls['destination'] += 1
                else:
                    raise ValueError('redirect accepted')
            require(not compare(b, a, mask[:j]+mask[j+1:])['relocation_qualified'], 'field omission')
            controls['omission'] += 1
        for j, block in enumerate(s):
            for i in range(len(block)):
                bad = list(s)
                bad[j] = mutated(block, i)
                require(not same(t, tuple(bad)), 'unwind mutation')
                controls[['cie', 'cfa', 'lsda'][j]] += 1
        for length in (size-1, size+1):
            try:
                frame(l, y, length, pers if x != abi.LIBRARY else 0, other)
            except ValueError:
                controls['extent'] += 1
            else:
                raise ValueError('extent accepted')
        for i in (0, size//2, size-1):
            if not any(f['offset'] <= i < f['offset']+4 for f in mask):
                require(not compare(mutated(b, i), a, mask)['relocation_qualified'], 'code mutation')
                controls['code'] += 1
        rows.append(dict(start=x, linked=y, symbol=funcs[y].name, target_frame=tf, source_frame=sf,
                         body=b.hex(), operands=operands, raw=result['raw_equal_bytes']))
    require(len(bindings) == len(set(bindings.values())) == len(records['operand_targets']), 'bindings')
    x = 0x1560a40
    target, linked = cache(n, x), cache(l, helpers[x])
    require(target['cell'] == 0x64f01c0 and target['calls'] == [0x1568980, 0x155fd80, 0x5c87d50], 'cell targets')
    for a, b, role in zip(target['calls'], linked['calls'], ('vtable.shim', 'call_once_force', '4Once4call'), strict=True):
        require(role in funcs[b].name, 'Once callee')
        helpers[a] = b
    checks = helper_rows(n, l, funcs, rels, helpers)
    require(checks[x]['differences'] == [], 'accessor text')
    return dict(target_sha256=abi.TARGET_SHA, text_sha256=digest(l.elf.get_section_by_name('.text').data()),
                records=rows, bindings=bindings, controls=controls, helpers=checks, cache=[target, linked],
                dispatch=dispatch(n, records['records']))


EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 two links dae5cb6b0d00a56b0c7d9ecf618c2927263d4d6b42aac9a07e93c1e06609d70c', 'stand-in [0, 8, 16] node and rebuild [8, 16, 24]', "helper screens Counter({'extent': 16, 'outside equal': 10})", "Counter({'cfa': 836, 'lsda': 748, 'destination': 510, 'cie': 416, 'omission': 255, 'code': 31, 'extent': 30})", '0x3916b00 0x4e0f0 450 432 6 0', '0x38d3880 0x498e0 263 224 12 6', '0x38d3990 0x499f0 1302 1218 25 7', '0x38d3eb0 0x49f10 2289 2178 33 9', '0x38d47b0 0x4a810 1880 1821 17 7', '0x38d4f10 0x4af70 1407 1364 13 7', '0x38d5490 0x4b4f0 963 907 17 7', '0x38d5860 0x4b8c0 1781 1701 25 7', '0x38d5f60 0x4bfc0 1505 1462 13 7', '0x38d6550 0x4c5b0 1499 1456 13 7', '0x38d6b30 0x4cb90 928 872 17 7', '0x38d6ed0 0x4cf30 929 873 17 7', '0x38d7280 0x4d2e0 1451 1408 13 7', '0x38d7830 0x4d890 875 819 17 7', '0x38d7ba0 0x4dc00 881 825 17 7']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    records = json.loads((abi.PACKET / 'records.json').read_text())
    n = m.Image(abi.TARGET)
    n.index = {f['start']: f for f in n.fdes}
    require(abi.build_records(abi.Image(n.data), abi.load(records)) == records, 'prior comparison')
    doc = run(n, args.build/'a', records)
    require(doc == run(n, args.build/'b', records), 'repeat')
    doc['control'] = control(args.build/'control')
    payload = json.dumps(doc, indent=1) + '\n'
    out = HERE / 'records.json'
    if args.write:
        out.write_text(payload)
    require(out.read_text() == payload, 'replay')
    print('node115', abi.TARGET_SHA, 'two links', doc['text_sha256'])
    print('stand-in', doc['control']['offsets'], 'node and rebuild', doc['cache'][0]['offsets'])
    print('helper screens', Counter('extent' if 'differences' not in h else
                                     'different' if h['differences'] else 'outside equal'
                                     for h in doc['helpers'].values()))
    print(doc['controls'])
    for r in doc['records']:
        print(hex(r['start']), hex(r['linked']), len(r['body'])//2, r['raw'], len(r['operands']),
              len(r['target_frame'].get('sites', [])))


if __name__ == '__main__':
    main()
