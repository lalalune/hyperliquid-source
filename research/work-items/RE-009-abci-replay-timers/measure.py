"""Static RE-009 probe. Rebuild objects only. The cdylib is never loaded. MIT."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-state-writer-copies'))
from record import Target, compare, functions, operands, require, sha
from dispatch import imports
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PROBE = HERE.parent / 'RE-001-i3917-bridge-retain-predicates/probe'
PATHS = [(0x4de0540, 0x57f1690, 0x57d44d0, 0x51520f0, 0x5377df0, 0x64e5110),
         (0x4de1d80, 0x57f14a0, 0x57d3eb0, 0x51515f0, 0x53779c0, 0x64e5120)]
RELATIVE = {0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0,
            0x64f01c0: 0x1568de0, 0x63fe270: 0x155fd80, 0x63fe278: 0x44e31f,
            0x64df9f0: 0x5c87d50, 0x64df4c0: 0x1680cab,
            0x64df4a0: 0x635de30, 0x64df830: 0x1680c10,
            0x64a36e8: 0x43a956, 0x64a37a8: 0x43a956,
            0x64e5110: 0x43bc210, 0x64e5120: 0x43bc210}


def run(cmd, tmp):
    cmd = list(map(str, cmd))
    print('+', ' '.join(cmd).replace(str(tmp), 'work/<temp>'))
    subprocess.run(cmd, check=True)


def build(tmp, tag, change=None, payload=False, units=16):
    dest = tmp / tag
    dest.mkdir()
    deps = tmp / 'release/deps'
    src = dest / 'timers.rs'
    text = (HERE / src.name).read_text()
    if change:
        require(text.count(change[0]) == 1, change)
        text = text.replace(*change)
        print('control', change)
    src.write_text(text)
    cmd = ['rustc', '+1.95.0', '--edition=2024', '--target', 'x86_64-unknown-linux-gnu',
           '-O', '-Coverflow-checks=yes', f'-Ccodegen-units={units}', '-Clto=thin',
           '-Cllvm-args=-import-instr-limit=100', '-Cllvm-args=-inline-threshold=280',
           '-Cllvm-args=-threads=3', '--emit=link', '--crate-type=cdylib', '-Csave-temps',
           '-Adead_code', '-Ldependency='+str(deps)]
    if payload:
        cmd += ['--cfg', 'payload_drop']
    for name in ['chrono', 'support']:
        lib, = deps.glob('lib'+name+'-*.rlib')
        cmd.extend(['--extern', name+'='+str(lib)])
    run(cmd + ['--out-dir', dest, src], tmp)
    if units == 2:
        return
    paths = sorted(dest.glob('timers.timers*.rcgu.o'))
    result = {}
    for token in ('ExtractIf', 'ring'):
        (name, code, fields), = functions(paths, token)
        for path in paths:
            obj = unwind.Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                if name not in names:
                    continue
                require(token not in result and size == len(code), 'STT_FUNC extent')
                pool = {}
                # Read the actual data attached to each object symbol, including local constants.
                for data_path in [path, *dest.glob("timers.support-*.o")]:
                    with data_path.open('rb') as fp:
                        elf = ELFFile(fp)
                        for sym in elf.get_section_by_name('.symtab').iter_symbols():
                            if not isinstance(sym['st_shndx'], int):
                                continue
                            if sym.name.startswith('anon.') or (data_path == path and sym.name.startswith('.LCPI')):
                                data = elf.get_section(sym['st_shndx']).data()
                                pool[sym.name] = data[sym['st_value']:][:sym['st_size'] or 8]
                result[token] = (name, code, fields, obj.frame(sec, off), pool)
    require(len(result) == 2, 'both functions')
    return result


def refs(t, a, data=None):
    data = t.body(a) if data is None else data
    return {k: v[1] for k, v in operands(t.disassemble(a, data), a, a+len(data)).items()}


def destinations(tree, quorum, growth):
    date = [4, 8, 0] if tree else [0, 8, 4]
    add = [(9, 'duration_from_seconds', 0x64e0f70), (9, 'overflowing_add_signed', 0x64e0f78),
           (9, 'add_days', 0x64e0aa0)] + [(2, 'anon.', 0x4679d0+i) for i in date]
    second = [(2, '.LCPI', 0x459718)] + add
    first = [(4, 'get_quorum', quorum), (2, '4ARGS', 0x64f01d8)]
    ordered = add + (second + first if tree else first + second)
    ordered += [(4, '5remap', 0x5b7a830), (4, '7collect', 0x4dc0330), (9, 'grow_one', growth)]
    if tree:
        ordered.append((4, 'btree6remove', 0x4d31c60))
    return ordered + [
        (2, '4ARGS', 0x64f01c0), (2, '4ARGS', 0x64f01d8),
        (2, 'anon.', 0x63fe250), (2, 'anon.', 0x63fe278), (9, 'Once4call', 0x64df9f0),
        (4, 'timers..Row', 0x51b0710 if tree else 0x57d8f70),
        (9, 'panic_in_cleanup', 0x64df4c0),
        (4, '20$20$', 0x51b2160 if tree else 0x57d86d0),
        (4, '20$32$', 0x51b1a10 if tree else 0x57d8190),
        (4, '_Unwind_Resume', 0x63f0a50), (9, 'panic_in_cleanup', 0x64df4c0)]


def bind(t, a, compiled, dest):
    _, code, fields, _, pool = compiled
    got = refs(t, a)
    require(sorted(got) == [r['offset'] for r, _ in fields], 'operand offsets')
    bindings = []
    for (r, symbol), (kind, role, target) in zip(fields, dest, strict=True):
        off = r['offset']
        require(r['kind'] == kind and role in symbol and got[off] == target and
                code[off:off+4] == bytes(4) and r['width'] == 4, (r, symbol, role))
        base = (0x4679d0 if 0x4679d0 <= target <= 0x4679d8 else
                0x64f01c0 if target == 0x64f01d8 else target)
        require(base + r['addend'] + 4 == target, 'addend')
        if base in (0x4679d0, 0x459718):
            size = 12 if base == 0x4679d0 else 8
            require(pool[symbol][:size] == t.read(base, size), ('literal', symbol))
        if target in (0x64a36e8, 0x64a37a8):
            data, path = pool[symbol]
            require(data == t.read(target, 24) and path == t.read(t.relative[target], len(path)),
                    'navigate.rs Location')
        changed = bytearray(t.body(a))
        changed[off] ^= 1
        require(refs(t, a, changed)[off] != target, 'perturbed displacement')
        bindings.append(dict(**r, symbol=symbol, effective_va=hex(target)))
    return bindings


def iterator_block(t, body, start):
    # Exhaust both outcomes of TEST. Both final paths overwrite RSI with RDI.
    seq = [i.mnemonic+' '+i.op_str for i in t.disassemble(start, body[start:start+22])]
    require(seq[:2] == ['xor edi, edi', 'test rcx, rcx'] and seq[-1] == 'mov rsi, rdi', seq)
    for empty in (False, True):
        regs = {'rsi': 'length', 'rcx': 0 if empty else 'root', 'rdi': 0}
        zero = empty
        for op in seq[2:]:
            if op == 'setne dil':
                regs['rdi'] = int(not zero)
            elif op == 'xor r8d, r8d':
                regs['r8'] = 0
                zero = True
            elif op in ('cmove rsi, rcx', 'cmove r9, rcx'):
                if zero:
                    regs[op.split()[1][:-1]] = regs['rcx']
            elif op in ('mov r9, rsi', 'mov rsi, rdi'):
                regs[op.split()[1][:-1]] = regs[op.split()[2]]
            else:
                raise ValueError(op)
        present = int(not empty)
        require([regs[k] for k in ('rdi', 'rsi', 'r8', 'r9')] ==
                [present, present, 0, 0 if empty else 'length'] and zero, seq)
    return seq


def row_block(t, body, tree):
    # Track 16-byte chunks by their stack origin across each SIMD move.
    from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_REG_RAX, X86_REG_RSP
    start, end, base, first, out = ((0x63c, 0x693, 0x180, 0x1a8, 0x20) if tree else
                                    (0x4c0, 0x512, 0x170, 0xb0, 0x18))
    previous = start-17 if tree else start-12
    lea = t.disassemble(previous, body[previous:start])[0]
    require(lea.mnemonic == 'lea' and lea.op_str == f'rax, [rsp + {base:#x}]', 'row base')
    live, stack, lines, scalar = {}, {}, [], []
    for ins in t.disassemble(start, body[start:end]):
        lines.append(ins.mnemonic+' '+ins.op_str)
        if ins.mnemonic == 'mov':
            scalar.append(ins.op_str)
            continue
        require(ins.mnemonic in ('movups', 'movaps'), lines)
        dst, src = ins.operands
        load = src.type == X86_OP_MEM
        reg, mem = (dst, src) if load else (src, dst)
        require(reg.type == X86_OP_REG and mem.type == X86_OP_MEM and mem.size == 16
                and mem.mem.index == 0 and mem.mem.base in (X86_REG_RAX, X86_REG_RSP), lines)
        slot = mem.mem.disp + (base if mem.mem.base == X86_REG_RAX else 0)
        if load:
            require(not scalar and slot not in stack, lines)
            live[reg.reg] = slot
        else:
            require(mem.mem.base == X86_REG_RSP and slot not in stack, lines)
            stack[slot] = live[reg.reg]
    require(scalar == (['rax, qword ptr [rsp + 0x10]', 'qword ptr [rsp + 0x18], rax']
                       if tree else ['qword ptr [rsp + 0x10], r15']), scalar)
    origins = [stack.pop(out+16*i) for i in range(6)]
    require(origins == [first, first+16, base-32, base-16, base, base+16], 'row origin')
    scratch = 0x100 if tree else 0xf0
    require(stack in [{scratch+i: base-32+i for i in (0, 16)},
                      {scratch+32+i: base+i for i in (0, 16)}], 'scratch stores')
    return dict(lines=lines, row_sources=origins, scratch=stack)


def compare_body(t, image, a, tree, compiled, spec):
    name, code, fields, frame, _ = compiled
    native = t.body(a)
    bindings = bind(t, a, compiled, spec)
    cmp = compare(code, native, [r for r, _ in fields])
    diff = cmp['non_relocation_difference_offsets']
    it, lo, hi = (0x595, 0x63c, 0x693) if tree else (0x291, 0x4c0, 0x512)
    require(len(diff) == (41 if tree else 40) and
            all(it <= i < it+22 or lo <= i < hi for i in diff), 'residuals')
    results = {}
    for side, data in [('object', code), ('native', native)]:
        results[side] = dict(iterator=iterator_block(t, data, it), row=row_block(t, data, tree))
    # Perturb the first source register of the last four row stores.
    stores = [i for i in t.disassemble(lo, native[lo:hi]) if
              i.mnemonic == 'movups' and i.op_str.startswith('xmmword ptr [rsp')]
    bad = bytearray(native)
    bad[stores[-4].address+stores[-4].modrm_offset] ^= 8
    try:
        row_block(t, bad, tree)
    except ValueError as exc:
        require('row origin' in str(exc), exc)
    else:
        raise ValueError('row corruption accepted')
    target = image.frame(a)
    require(frame['personality'] == 'rust_eh_personality' and target['personality'] == '0x5cad7b0',
            'unwind personality')
    status = unwind.cause(dict(frame, personality=target['personality']), target)
    require(status in ('padding', 'equal') and frame['sites'] == target['sites'], status)
    require('lsda' in unwind.differences(dict(frame, lsda=frame['lsda'][:-1]), target), 'LSDA')
    print(hex(a), 'raw', cmp['raw_equal_bytes'], '/', len(code), 'outside', len(fields), 'fields',
          cmp['equal_non_relocation_bytes'], '/', cmp['non_relocation_bytes'], 'unwind', status,
          'both iterator cases and all row sources checked, displacement, row and LSDA controls passed')
    return dict(fde=t.fdes[a], symbol=name, source_sha256=sha(code), native_sha256=sha(native),
                bindings=bindings, comparison=cmp, residuals=results, source_frame=frame,
                native_frame=target, unwind=status)


def location(elf, section):
    idx = elf.get_section_index(section)
    data = elf.get_section(idx).data()
    table, = [s for s in elf.iter_sections() if s['sh_type'] == 'SHT_RELA' and s['sh_info'] == idx]
    rel, = table.iter_relocations()
    require((rel['r_offset'], rel['r_info_type']) == (0, 1), 'Location file pointer')
    sym = elf.get_section(table['sh_link']).get_symbol(rel['r_info_sym'])
    off = sym['st_value'] + rel['r_addend']
    null, size, line, col = struct.unpack('<QQII', data)
    path = elf.get_section(sym['st_shndx']).data()[off:off+size]
    require(null == 0 and len(path) == size and path.endswith(b'/btree/navigate.rs'), 'Location')
    return data, path


def glue(dest, token):
    copies = []
    for path in sorted(dest.glob('timers.timers*.rcgu.o')):
        for name, body, fields in functions([path], token):
            obj = unwind.Object(path.read_bytes())
            sec, off, size = [(s, o, n) for names, s, o, n in obj.functions() if name in names][0]
            require(size == len(body), name)
            with path.open('rb') as fp:
                elf = ELFFile(fp)
                pool = {sym: location(elf, sym) for r, sym in fields if r['kind'] == 2}
            copies.append((name, body, fields, obj.frame(sec, off), pool))
    first = copies[0]
    require(all(c == first for c in copies), ('different copies', token))
    return first


def symbol_name(name):
    return name.removeprefix('.text.').split('.llvm.')[0]


def drop_paths(t, image, tmp):
    alloc = (9, '_rjem_sdallocx', 0x64df4a0)
    failure = (9, 'unwrap_failed', 0x64df830)
    spec = [alloc]*4 + [(2, 'anon.', 0x64a36e8), failure, (2, 'anon.', 0x64a37a8), failure]
    data, records = bytearray(), []
    offsets = {}

    def check(a, item, roles):
        name, body, fields, frame, pool = item
        bindings = bind(t, a, item, roles)
        cmp = compare(body, t.body(a), [r for r, _ in fields])
        require(not cmp['non_relocation_difference_offsets'], hex(a))
        target = image.frame(a)
        linked = dict(frame)
        if frame['personality']:
            require(frame['personality'] == 'rust_eh_personality' and
                    target['personality'] == '0x5cad7b0', 'drop personality')
            linked['personality'] = target['personality']
        status = unwind.cause(linked, target)
        require(status in ('equal', 'padding') and frame['sites'] == target['sites'], (a, status))
        if body not in offsets:
            offsets[body] = len(data)
            data.extend(body)
        records.append(dict(fde=t.fdes[a], symbol=name, offset=offsets[body], length=len(body),
                            source_sha256=sha(body), native_sha256=sha(t.body(a)), bindings=bindings,
                            comparison=cmp, source_frame=frame, native_frame=target, unwind=status,
                            locations=pool))
        print(hex(a), 'raw', cmp['raw_equal_bytes'], '/', len(body), 'outside', len(fields),
              'fields', cmp['equal_non_relocation_bytes'], '/', cmp['non_relocation_bytes'],
              'unwind', status)

    maps = {}
    for width, va, targets in [(20, 0x51dda90, [0x51b2160, 0x57d86d0]),
                               (32, 0x51dfbc0, [0x51b1a10, 0x57d8190])]:
        token = 'timers..Map$LT$$u5b$u8$u3b$$u20$'+str(width)+'$'
        item = glue(tmp/'a', token)
        require(item == glue(tmp/'b', token), 'unstable map drop')
        maps[width] = item
        next_name = symbol_name(item[2][1][1])
        require('10dying_next' in next_name, next_name)
        for a in targets:
            check(a, item, [alloc, (4, next_name, va)])
        step = glue(tmp/'e', next_name)
        require(step == glue(tmp/'f', next_name), 'unstable dying_next')
        check(va, step, spec)
        other = 0x51dfbc0 if width == 20 else 0x51dda90
        wrong = compare(step[1], t.body(other), [r for r, _ in step[2]])
        require(len(wrong['non_relocation_difference_offsets']) == 230, 'swapped iterator')
        print(hex(va), 'crossed iterator rejected at 230 unmasked bytes')
    for token, x, y, a, cleanup in [('timers..Row', 'a', 'b', 0x51b0710, 0x51b2160),
                                     ('timers..Row', 'a', 'b', 0x57d8f70, 0x57d86d0),
                                     ('timers..Payload', 'c', 'd', 0x57e5b20, 0x57d86d0)]:
        row = glue(tmp/x, 'drop_in_place$LT$'+token+'$GT$')
        require(row == glue(tmp/y, 'drop_in_place$LT$'+token+'$GT$'), 'unstable row drop')
        check(a, row, [alloc, (4, symbol_name(maps[20][2][1][1]), 0x51dda90)]*2 +
              [(4, maps[20][0], cleanup), (4, '_Unwind_Resume', 0x63f0a50),
               (9, 'panic_in_cleanup', 0x64df4c0)])
    require(len(offsets) == 6, 'canonical bodies')
    return records, bytes(data)


def measure(t, tmp):
    manifest = (PROBE / 'Cargo.toml').relative_to(Path.cwd())
    run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-j4',
         '--manifest-path', manifest, '-p', 'support', '--target-dir', tmp], tmp)
    compiled = build(tmp, 'a')
    require(compiled == build(tmp, 'b'), 'unstable output')
    alt = build(tmp, 'c', payload=True)
    require(alt == build(tmp, 'd', payload=True), 'unstable payload variant')
    image = unwind.Image(t.data)
    require(imports(t)[0x63f0a50] == '_Unwind_Resume', 'resume')
    require(all(t.relative[k] == v for k, v in RELATIVE.items()), 'relative bindings')
    require(t.read(0x459718, 8) == struct.pack('<d', 60.0), '60 seconds')
    require(t.read(0x44e31f, 76).endswith(b'once.rs') and
            struct.unpack('<QII', t.read(0x63fe280, 16)) == (76, 219, 20), 'Once location')
    doc = dict(target_sha256=SHA, paths=PATHS, relative=RELATIVE, records=[],
               max_time=t.read(0x4679d0, 12).hex())
    for scan, ring, pred, tree, quorum, growth in PATHS:
        require(refs(t, scan)[0xbb] == ring and refs(t, scan)[0x247] == tree, 'scan')
        require(refs(t, ring)[0x68] == refs(t, ring)[0xfd] == pred, 'ring')
        for is_tree, a in [(True, tree), (False, pred)]:
            src = compiled['ExtractIf' if is_tree else 'ring']
            spec = destinations(is_tree, quorum, growth)
            if a == 0x57d3eb0:
                require(len(src[1]) == 1562 and len(t.body(a)) == 1565, 'baseline extent')
                print(hex(a), 'baseline 1562 vs 1565, switching to separately exported payload drop')
                src = alt['ring']
                spec[spec.index((4, 'timers..Row', 0x57d8f70))] = (4, 'timers..Payload', 0x57e5b20)
            doc['records'].append(compare_body(t, image, a, is_tree, src, spec))
    build(tmp, 'e', units=2)
    build(tmp, 'f', units=2)
    doc['cleanup'], cleanup = drop_paths(t, image, tmp)
    changed_time = build(tmp, 'literal', ('advance(t, 60.)', 'advance(t, 61.)'))
    for token, a in [('ExtractIf', 0x51520f0), ('ring', 0x57d44d0)]:
        require(changed_time[token][1] == compiled[token][1], 'expected identical text')
        try:
            bind(t, a, changed_time[token], destinations(token == 'ExtractIf', 0x5377df0, 0x64e5110))
        except ValueError as exc:
            require('literal' in str(exc), exc)
        else:
            raise ValueError('61-second constant accepted')
        print(token, '61 seconds rejected from pool despite identical object text')
    for tag, change in [('budget', ('*s.count < *s.budget', '*s.count <= *s.budget')),
                        ('time', ('*s.now >= advance(t, *s.delay)', '*s.now > advance(t, *s.delay)'))]:
        control = build(tmp, tag, change)
        for key, (_, code, fields, _, _) in compiled.items():
            wrong = control[key][1]
            skip = {r['offset']+j for r, _ in fields for j in range(4)}
            changed = [i for i, (x, y) in enumerate(zip(code, wrong)) if i not in skip and x != y]
            require(changed, change)
            print(key, 'rejected', tag, len(wrong), 'bytes, first differences', changed[:8])
    return {'cleanup.bin': cleanup, 'comparison.json': (json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True)+'\n').encode(),
            'tree.bin': compiled['ExtractIf'][1], 'ring.bin': compiled['ring'][1], 'payload-ring.bin': alt['ring'][1]}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, SHA)
    print('RE-009 #3923 node #115', SHA, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for name, data in measure(t, Path(tmp)).items():
            p = HERE / name
            if args.write:
                p.write_bytes(data)
            require(p.read_bytes() == data, name)
            print(name, sha(data))
