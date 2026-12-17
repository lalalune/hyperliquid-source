"""Offline source replay and incoming transfer audit for RE-002 #3929."""
import bisect
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COMMIT = '59807616e1fa2540724bfbac14d7976d7e4a3860'
LO, HI = 0x63efd60, 0x63f0957
RUST = ['rustc', '+1.95.0']


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prior(name):
    return json.loads((HERE.parent / ('RE-002-' + name)).read_bytes())


def run(*cmd):
    return subprocess.check_output(cmd)


def origin(name):
    return re.sub(r'[.]llvm[.][0-9]+$', '', name)


def source_replay(tmp, code, base):
    old = prior('node115-compiler-builtins-arithmetic-link/comparison.json')
    require(old['target_sha256'] == SHA, 'comparison target')
    source = Path(run(*RUST, '--print', 'sysroot').decode().strip()) / 'lib/rustlib/src/rust/library/compiler-builtins'
    crate = source / 'compiler-builtins'
    require('version = "0.1.160"' in (crate / 'Cargo.toml').read_text(), 'version')
    tree = hashlib.sha256()
    for path in sorted(source.rglob('*.rs')):
        tree.update(str(path.relative_to(source)).encode() + b'\0' + hashlib.sha256(path.read_bytes()).digest())
    require(tree.hexdigest() == '60c258c59b6da1d93b8e648857029b70a722f02575c72ada8236b2b7d1ac42d2',
            'rust-src tree')
    print('compiler-builtins 0.1.160 rs-tree', tree.hexdigest())
    lib = tmp / 'libbuiltins.rlib'
    flags = ['--edition=2024', '--target=x86_64-unknown-linux-gnu', '--crate-name=compiler_builtins',
             '--crate-type=rlib']
    for cfg in ['feature="compiler-builtins"', 'arch_enabled', 'intrinsics_enabled', 'f16_enabled',
                'f128_enabled', 'feature="mem"', 'optimizations_enabled', 'feature="unstable-intrinsics"',
                'feature="mem-unaligned"']:
        flags.extend(['--cfg', cfg])
    flags.extend(['-Copt-level=3', '-Cdebuginfo=2', '-Ccodegen-units=256', '-Zunstable-options',
                  '-Cforce-frame-pointers=non-leaf', '--cap-lints', 'allow', '--emit=link'])
    subprocess.run([*RUST, crate / 'src/lib.rs', *flags, '-o', lib], check=True,
                   env=dict(os.environ, RUSTC_BOOTSTRAP='1'))
    table = subprocess.check_output(['nm', '-A', '--defined-only', lib], text=True,
                                    stderr=subprocess.DEVNULL).splitlines()
    rows = [dict(symbol='sqrt', start=hex(LO), bytes=5, relocations=[])] + old['rows']
    functions = {}
    raw_equal = fields = total = 0
    for row in rows:
        name = row['symbol']
        member, = [line.split(':')[1] for line in table if origin(line).endswith(' ' + origin(name))]
        obj = ELFFile(io.BytesIO(run('ar', 'p', lib, member)))
        symbols = obj.get_section_by_name('.symtab')
        sym, = [s for s in symbols.iter_symbols() if origin(s.name) == origin(name) and s['st_info']['type'] == 'STT_FUNC']
        idx = sym['st_shndx']
        body = bytearray(obj.get_section(idx).data())
        require(sym['st_value'] == 0 and len(body) == sym['st_size'] == row['bytes'], name)
        addr = int(row['start'], 16)
        functions[addr] = addr + len(body)
        target = code[addr-base:addr-base+len(body)]
        if addr != LO:
            require(digest(body) == row['source_body_sha256'], name)
        total += len(body)
        raw_equal += sum(a == b for a, b in zip(body, target))
        refs = {r['offset']: r for r in row['relocations']}
        for section in obj.iter_sections():
            if section['sh_type'] != 'SHT_RELA' or section['sh_info'] != idx:
                continue
            for rel in section.iter_relocations():
                off = rel['r_offset']
                ref = refs.pop(off)
                symbol = symbols.get_symbol(rel['r_info_sym'])
                label = symbol.name or obj.get_section(symbol['st_shndx']).name
                require(origin(label) == origin(ref['symbol']) and rel['r_info_type'] == ref['kind'] in (2, 4)
                        and rel['r_addend'] == ref['addend'] == -4, label)
                struct.pack_into('<i', body, off, int(ref['placement'], 16) - addr - off - 4)
                fields += 1
        require(not refs and body == target, name)
    print('functions', len(functions), 'raw_equal', raw_equal, 'fields', fields, 'placed_equal', total)
    return functions


def fdes(elf):
    hdr = elf.get_section_by_name('.eh_frame_hdr')
    frame = elf.get_section_by_name('.eh_frame')
    h, f = hdr.data(), frame.data()
    require(h[:4] == bytes.fromhex('011b033b') and len(h) == 12 + 8 * struct.unpack_from('<I', h, 8)[0],
            'header format')
    result = {}
    for entry, pointer in struct.iter_unpack('<ii', h[12:]):
        addr = hdr['sh_addr'] + entry
        va = hdr['sh_addr'] + pointer
        pos = va - frame['sh_addr']
        size, delta, rel, length = struct.unpack_from('<IIiI', f, pos)
        cie = pos + 4 - delta
        require(size >= 12 and pos + size + 4 <= len(f) and va + 8 + rel == addr
                and f[cie+4:cie+8] == bytes(4) and length, hex(va))
        result[addr] = addr + length
    return result


def candidates(code, base, slots, funcs):
    # Find even overlapping opcodes. Instruction boundaries are tested by CFG traversal.
    for match in re.finditer(rb'(?=([\xe8\xe9]|\xff[\x15\x25]|\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]))', code):
        pos = match.start()
        op = match[1]
        end = pos + len(op) + 4
        if end > len(code):
            continue
        dest = base + end + struct.unpack_from('<i', code, end-4)[0]
        if len(op) == 1 and dest in funcs:
            yield base + end, 'direct', dest, dest
        elif len(op) == 2 and dest in slots:
            yield base + end, 'load' if op[0] == 139 else 'got', dest, slots[dest]


def reachable(code, base, start, stop, wanted):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        while start <= pc < stop and pc not in seen:
            block = code[pc-base:min(pc+512, stop)-base]
            old = pc
            for addr, size, mnemonic, args in md.disasm_lite(block, pc):
                if addr in seen:
                    return_to_queue = True
                    break
                seen.add(addr)
                pc = addr + size
                if pc in wanted:
                    yield pc, addr, mnemonic, args
                op = mnemonic.split()[-1]
                if op.startswith(('j', 'loop')) and args.startswith('0x'):
                    todo.append(int(args, 16))
                if op.startswith(('ret', 'iret')) or op in ('jmp', 'ud2', 'int3', 'hlt'):
                    return_to_queue = True
                    break
            else:
                return_to_queue = pc == old
            if return_to_queue:
                break


def check_decimal(rela, bindings, body, target):
    start = 0x5c44b40
    # Source field offset -> expected function entry (not the GOT address).
    expected = {89: 0x63f0160, 428: 0x63efec0, 472: 0x63f0160,
                499: 0x63f00d0, 603: 0x63f0080, 629: 0x63efe40}
    inverse = {dst: va for va, kind, dst in struct.iter_unpack('<QQq', rela)
               if kind == 8 and dst in expected.values()}
    placed = bytearray(body)
    for off, entry in expected.items():
        require(bindings[off] == 9 and placed[off:off+4] == bytes(4), 'GOTPCREL source')
        struct.pack_into('<i', placed, off, inverse[entry] - start - off - 4)
    for off in bindings.keys() - expected.keys():
        placed[off:off+4] = bytes(4)
        target[off:off+4] = bytes(4)
    require(placed == target, 'decimal binding mismatch')


def caller_proof(code, base, ranges, rows, rela, offsets):
    decimal_checked = False
    direct = collections.Counter(r[2] for r in rows if r[1] == 'direct' and r[2] < LO)
    require(direct == {0x6066f20: 1, 0x63c6bf0: 4, 0x63ce240: 4,
                       0x63ce510: 2, 0x63cf9d0: 4}, 'native edges')
    for shard in ['native-libraries-01', 'native-libraries-02', 'vendored-crates-01']:
        records = json.loads((ROOT / f'research/byte-windows/dep-{shard}.json').read_bytes())['windows']
        for rec in records:
            start = rec['start']
            if start not in direct and start != 0x5c44b40:
                continue
            end = ranges[start]
            captured = code[start-base:end-base]
            require(end == rec['end'] and digest(captured) == rec['target_body_sha256'], 'caller extent')
            src = rec['source']
            with (ROOT / src['path']).open('rb') as stream:
                stream.seek(src['offset'])
                body = stream.read(end-start)
            require(digest(body) == src['body_sha256'], 'caller source')
            print('caller', hex(start), rec['id'], rec['label'].split()[0], len(body))
            if start in direct:
                require(body == captured, 'native caller bytes')
                del direct[start]
                continue
            info = rec['relocations']
            refs = json.loads((ROOT / info['path']).read_bytes())
            for key in info['pointer']:
                refs = refs[key]
            require(len(refs) == 10 and all(r['width'] == 4 and r['addend'] == -4 for r in refs), 'fields')
            bindings = {r['offset']: r['kind'] for r in refs}
            check_decimal(rela, bindings, body, bytearray(captured))
            bad = bytearray(rela)
            a, b = offsets[0x64e1888]+16, offsets[0x64e61e8]+16
            bad[a:a+8], bad[b:b+8] = bad[b:b+8], bad[a:a+8]
            try:
                check_decimal(bad, bindings, body, bytearray(captured))
            except ValueError as exc:
                require(str(exc) == 'decimal binding mismatch', 'wrong control failure')
                print('decimal 6/10 fields placed, masked 593 650 659 665, signed/unsigned swap rejected')
            else:
                raise ValueError('accepted swapped RELA addends')
            decimal_checked = True
    require(not direct and decimal_checked, 'source callers')


def audit(elf, code, base, funcs):
    ranges = fdes(elf)
    starts = sorted(ranges)
    require({a: b for a, b in ranges.items() if a < HI and b > LO} == funcs, 'target FDEs')
    got = elf.get_section_by_name('.got')
    rela = elf.get_section_by_name('.rela.dyn').data()
    slots = {}
    offsets = {}
    for index, (va, kind, addend) in enumerate(struct.iter_unpack('<QQq', rela)):
        if LO <= addend < HI:
            require(kind == 8 and addend in funcs, 'relative binding')
            slots[va] = addend
            offsets[va] = 24 * index
    require({a for a in slots if got['sh_addr'] <= a < got['sh_addr'] + got['sh_size']}
            == set(slots) - {0x64ffe00} and slots[0x64ffe00] == 0x63f06a0, 'GOT vs dispatch')
    print('relative', ' '.join(f'{a:x}->{b:x}' for a, b in sorted(slots.items())))
    pending = collections.defaultdict(dict)
    for end, mode, ref, target in candidates(code, base, slots, funcs):
        start = starts[bisect.bisect_left(starts, end)-1]
        pending[start][end] = mode, ref, target
    rows = []
    missing = []
    for start, wanted in sorted(pending.items()):
        for end, addr, mnemonic, args in reachable(code, base, start, ranges[start], wanted):
            mode, ref, target = wanted[end]
            op = mnemonic.split()[-1]
            if mode == 'direct':
                if op not in ('call', 'jmp') or args != hex(target):
                    continue
            else:
                if op not in (('mov',) if mode == 'load' else ('call', 'jmp')) or '[rip ' not in args:
                    continue
                disp = struct.unpack_from('<i', code, end-base-4)[0]
                require(end + disp == ref, 'rip target')
            rows.append((target, mode, start, addr, code[addr-base:end-base].hex(), ref))
            del wanted[end]
        missing.extend(wanted)
    print('unconfirmed ends', len(missing), ' '.join(map(hex, sorted(missing))))
    for target in sorted(funcs):
        hits = [r for r in rows if r[0] == target]
        counts = collections.Counter(r[1] for r in hits)
        calls = {r[2] for r in hits if r[1] != 'load'}
        print(f'{target:x} direct={counts["direct"]} indirect={counts["got"]} loads={counts["load"]} callers={len(calls)}')
    print('confirmed', len(rows), 'caller FDEs excluding loads', len({r[2] for r in rows if r[1] != 'load'}))
    require(all(r[1] == 'load' or r[4].startswith(('e8', 'ff15')) for r in rows), 'calls only')
    caller_proof(code, base, ranges, rows, rela, offsets)
    for target, mode, start, addr, raw, ref in sorted(rows):
        print(f'{target:x} {mode} {start:x} {addr:x} {raw} {ref:x}')


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == SHA, 'target')
    print('RE-002 #3929 Linux x86-64 #115', SHA)
    elf = ELFFile(io.BytesIO(data))
    v = prior('node115-vendor-inventory/inventory.json')
    p = prior('build-provenance/provenance-115.json')
    comment = elf.get_section_by_name('.comment').data()
    require(p['sha256'] == v['target']['sha256'] == SHA and
            ('rustc version ' + v['rustc']).encode() in comment and ('LLD ' + v['lld']).encode() in comment
            and COMMIT.encode() in data and COMMIT.encode() in run(*RUST, '-Vv')
            and any(x['key'] == 'rustc.commit_path' and x['value'] == COMMIT for x in p['facts']), 'pins')
    require(not re.search(r'compiler[-_]builtins', json.dumps([v['vendored'], v['forks']]), re.I),
            'inventory changed')
    print(v['rustc'], COMMIT, 'LLD', v['lld'], 'capstone', capstone.__version__, 'elftools', elftools.__version__)
    text = elf.get_section_by_name('.text')
    code, base = text.data(), text['sh_addr']
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        funcs = source_replay(Path(tmp), code, base)
    audit(elf, code, base, funcs)


if __name__ == '__main__':
    main()
