"""Node #115 finalized-voter insert. Compare both complete, unequal bodies."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / 'RE-001-node115-foundation-l1map-insert-inlined'
sys.path.insert(0, str(SOURCE))
from rebuild import rules

VA = 0x3cdf6b0
BINDINGS = {
    196: (0x3dc54a0, 'SpecFromIter'), 263: (0x3911120, 'dying_next'),
    327: (0x4552770, 'binary_search_by'), 413: (0x388cc70, 'FromIterator'),
    470: (0x64dfb50, 'memcmp'), 832: (0x370a420, 'insert_entry'),
    889: (0x454ab30, 'insert_mut'), 943: (0x7c624d, 'constant'),
    950: (0x647dc88, 'constant'), 961: (0x64df770, 'expect_failed'),
    992: (0x63f0a50, '_Unwind_Resume'),
}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(b):
    return sha256(b).hexdigest()


def build(path):
    shutil.copytree(SOURCE/'src', path/'src')
    for f in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy(SOURCE/f, path/f)
    main = path/'src/main.rs'
    main.write_text(main.read_text().replace('layouts! {', 'layouts! {\n    a32_unit: [u8;32] => ();'))
    env = dict(os.environ, RUSTFLAGS='-Csymbol-mangling-version=v0', CARGO_BUILD_JOBS='4')
    flags = ['--release', '--locked', '--offline', '--target', rules.TRIPLE]
    for action, opts in [('rustc', ['--', '-Csave-temps']), ('test', ['digest_tests'])]:
        if action == 'test':
            with main.open('a') as out:
                out.write((HERE/'limits.rs').read_text())
        subprocess.run(['cargo', '+1.95.0', action, *flags, *opts], cwd=path, env=env, check=True)


def decode(body):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    items = {i.address: i for i in md.disasm(body, 0)}
    require(sum(i.size for i in items.values()) == len(body), 'partial decode')
    return items


def transfer(items, start, stop):
    """Evaluate the straight-line materialization only. Initial registers are independent."""
    regs, writes, reads, visited = {}, {}, [], []
    pc = start
    while pc != stop:
        require(start <= pc < stop and pc not in visited, 'path bounds')
        visited.append(pc)
        ins = items[pc]
        pc += ins.size
        if ins.mnemonic == 'jmp':
            pc = ins.operands[0].imm
            continue
        dst, src = ins.operands
        def reg(op):
            require(op.type == x86.X86_OP_REG, 'register')
            return ins.reg_name(op.reg)
        def value(name):
            return regs.get(name, name)
        def address(op):
            require(op.type == x86.X86_OP_MEM and op.size == 8 and not op.mem.index
                    and not op.mem.segment, 'address')
            base = value(ins.reg_name(op.mem.base))
            return base + (f'+{op.mem.disp}' if op.mem.disp else '')

        if ins.mnemonic == 'xor':
            require(reg(dst) == reg(src), 'zero register')
            regs[{'esi': 'rsi', 'ecx': 'rcx', 'eax': 'rax', 'r15d': 'r15'}[reg(dst)]] = '0'
        elif ins.mnemonic == 'add':
            require(dst.size == 8 and src.type == x86.X86_OP_IMM, 'add')
            regs[reg(dst)] = value(reg(dst)) + f'+{src.imm}'
        elif ins.mnemonic == 'lea':
            require(dst.size == 8, 'lea')
            regs[reg(dst)] = address(src)
        elif ins.mnemonic == 'mov':
            require(dst.size == src.size == 8, 'move width')
            if dst.type == x86.X86_OP_MEM:
                slot = address(dst)
                require(slot.startswith('rsp+') and slot not in writes, 'stack write')
                writes[slot] = value(reg(src))
            elif src.type == x86.X86_OP_MEM:
                require(not writes, 'read after write')
                reads.append(address(src))
                regs[reg(dst)] = '[' + reads[-1] + ']'
            else:
                regs[reg(dst)] = value(reg(src))
        else:
            raise ValueError(ins.mnemonic)
    ins = items[stop]
    require(ins.mnemonic == 'test' and ins.operands[0].size == 8 and
            ins.operands[0].reg == ins.operands[1].reg, 'tag test')
    tag = value(ins.reg_name(ins.operands[0].reg))
    words = [writes[f'rsp+{offset}'] for offset in range(16, 80, 8)]
    require(len(writes) == 8 and words[0] == tag, 'entry words')
    return dict(words=words, reads=reads, tag=tag,
                preserved=[value(r) for r in ('rbp', 'rbx', 'r12', 'r13', 'r14', 'r15', 'rsp')])


def shifted(off):
    # Between +0x277 and +0x28d there is no constant translation.
    require(not 0x277 <= off < 0x28d, 'interior target')
    return off + (6 if off >= 0x28d else 0)


def check_code(node, probe, rows):
    require((len(node), len(probe)) == (996, 1002), 'extent')
    left, right = decode(node), decode(probe)
    require([r['offset'] for r in rows] == list(map(shifted, BINDINGS)), 'RELA offsets')
    branches = []
    for pc, i in left.items():
        if 0x277 <= pc < 0x28d or 0x297 <= pc < 0x2d6:
            continue
        j = right[shifted(pc)]
        require(i.size == j.size, 'instruction size')
        if i.mnemonic.startswith('j'):
            dest = i.operands[0].imm
            require(i.bytes[:i.imm_offset] == j.bytes[:j.imm_offset] and dest in left
                    and j.operands[0].imm == shifted(dest) and shifted(dest) in right, 'branch')
            branches.append([pc, i.mnemonic, dest])
        elif pc + i.size - 4 in BINDINGS:
            require(i.bytes[:-4] == j.bytes[:-4] and j.bytes[-4:] == bytes(4), 'link field')
        else:
            require(i.bytes == j.bytes, f'instruction {pc:#x}')
    require(len(branches) == 23, 'branch count')
    paths = {}
    for start in (0x270, 0x273, 0x297):
        a = transfer(left, start, 0x2d3)
        b = transfer(right, shifted(start), 0x2d9)
        require(a == b, 'entry construction')
        paths[hex(start)] = a
    def excerpt(items, end):
        return [[hex(pc), i.bytes.hex(), i.mnemonic, i.op_str]
                for pc, i in items.items() if 0x270 <= pc < end]
    return dict(paths=paths, other_branches=branches, target_block=excerpt(left, 0x2dc),
                probe_block=excerpt(right, 0x2e2))


def bind(t, body, rows):
    result = []
    for row, (off, (expected, family)) in zip(rows, BINDINGS.items(), strict=True):
        addr = VA + off + 4 + struct.unpack_from('<i', body, off)[0]
        require(addr == expected and family in row['symbol'] and row['addend'] == -4, 'binding')
        if 'constant' in row:
            found = rules.check_constant(t, VA, row, addr)
        else:
            found = rules.resolve(t, VA, body, (off, row['kind'], -4, row['symbol']))
        result.append(dict(target_offset=off, **row, **found))
    return result


def helpers(t, directory, rows):
    wanted = {row['symbol']: addr for row, (addr, _) in zip(rows, BINDINGS.values(), strict=True)
              if addr in t.fdes and row['kind'] == 4}
    original = rules.family
    try:
        rules.family = wanted.get
        objects = rules.functions(directory)
    finally:
        rules.family = original
    out = {}
    for symbol, va in wanted.items():
        code, links, table = objects[symbol]
        body = t.body(va)
        record = dict(target_length=len(body), probe_length=len(code), probe_sha256=digest(code),
                      target_sha256=digest(body))
        if len(body) == len(code):
            _, resolved = rules.compare(t, va, code, links, table)
            record.update(fields=links, resolved=resolved, exception=table.hex())
        out[hex(va)] = record
    require({a for a, h in out.items() if 'resolved' in h} ==
            {'0x3dc54a0', '0x4552770', '0x370a420'}, 'helper comparisons')
    return out


def lsda(raw, size):
    require(len(raw) == 24 and raw[:4] == bytes.fromhex('ffff0111') and raw[21:] == bytes(3), 'header')
    it = iter(raw[4:21])
    def uleb():
        v = 0
        for shift in range(0, 21, 7):
            b = next(it)
            v |= (b & 127) << shift
            if b < 128:
                return v
        raise ValueError('uleb')
    calls = [[uleb() for _ in range(4)] for _ in range(3)]
    require(not list(it) and calls == [[0, 256, 0, 0], [256, 11, size-31, 0],
                                      [267, size-267, 0, 0]], 'exception ranges')
    return dict(raw=raw.hex(), calls=calls)


def rejected(fn, *args):
    try:
        fn(*args)
    except (ValueError, KeyError, IndexError):
        return
    raise ValueError('negative control accepted')


def analyze(t, directory):
    (name, (code, rows, table)), = [(name, fn) for name, fn in rules.functions(directory).items()
                                   if '5L1MapAhj20_uE6insert' in name]
    node = t.body(VA)
    flow = check_code(node, code, rows)
    refs = bind(t, node, rows)
    target_table = t.read(t.fdes[VA]['lsda'], 24)
    calls = [0x368ce2a, 0x368ced5]
    for pc in calls:
        call = t.read(pc, 5)
        require(0x368c5b0 <= pc < t.fdes[0x368c5b0]['end'] and call[0] == 0xe8 and
                pc+5+struct.unpack_from('<i', call, 1)[0] == VA, 'tracker xref')
    rejected(check_code, node, code[:-1], rows)
    rejected(check_code, node, code, rows[:-1])
    for i in BINDINGS:
        bad = bytearray(node)
        bad[i] ^= 1
        rejected(bind, t, bad, rows)
    for i in [0x160, 0x291+6, 0x2dc, 0x3ad]:
        bad = bytearray(code)
        bad[i+decode(code)[i].imm_offset] ^= 1
        rejected(check_code, node, bytes(bad), rows)
    for i in range(0x2b1, 0x2d9, 5):
        bad = bytearray(code)
        bad[i+4] ^= 8
        rejected(check_code, node, bytes(bad), rows)
    for table_raw, size in [(target_table, len(node)), (table, len(code))]:
        bad = bytearray(table_raw)
        bad[13] ^= 1
        rejected(lsda, bad, size)
    siblings = {}
    for va in (0x2dc4330, 0x4dd0ad0):
        other = t.body(va)
        require(len(other) == len(node), 'sibling extent')
        dest = va + 200 + struct.unpack_from('<i', other, 196)[0]
        require(dest != BINDINGS[196][0] and dest in t.fdes, 'different conversion')
        siblings[hex(va)] = hex(dest)
    report = dict(target_sha256=digest(t.data), target_fde=t.fdes[VA], target_sha256_text=digest(node),
                  probe_sha256_text=digest(code), symbol=name, callers=list(map(hex, calls)),
                  target_lsda=lsda(target_table, len(node)), probe_lsda=lsda(table, len(code)),
                  flow=flow, references=refs, helpers=helpers(t, directory, rows), sibling_calls=siblings)
    return json.dumps(report, indent=2, sort_keys=True)+'\n', code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = rules.Target()
    print('RE-010 #3917 node #115', digest(t.data))
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        results = []
        for tag in ('a', 'b'):
            path = Path(d)/tag
            build(path)
            results.append(analyze(t, path/'target'))
    require(results[0] == results[1], 'build drift')
    report, code = results[0]
    for name, data in [('records.json', report.encode()), ('body.bin', code)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print('0x3cdf6b0 node 996 B vs Rust 1002 B. Unequal. Two clean builds agree.')
    print('3 paths, 8 words each. 11 references. 3 of 6 direct Rust helpers match outside RELA.')
    print('Rejected truncation, missing field, 11 redirects, 4 jumps, 8 stack displacements and 2 landing changes.')


if __name__ == '__main__':
    main()
