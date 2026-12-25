"""Read a Linux debug file-publication test link. No image is executed here."""
import argparse
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import struct
import subprocess

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MODULE = 'node115_db::db_home::publish::'
MAKE = MODULE + 'current_name'
READ = MODULE + 'read_name'
DISPLAY = MODULE + 'generated_name'
GET = 'rand::rngs::thread::thread_rng'
DROP = 'core::ptr::drop_in_place<rand::rngs::thread::ThreadRng>'
WORD = '<rand_core::block::BlockRng<R> as rand_core::RngCore>::next_u32'
ONCE = 'core::ops::function::FnOnce::call_once'
NOW = '<std::time::SystemTime>::now'
ELAPSED = '<std::time::SystemTime>::duration_since'


def check(condition, message):
    if not condition:
        raise ValueError(message)


def trace(path):
    with path.open('rb') as f:
        elf = ELFFile(f)
        check(elf.header.e_machine == 'EM_X86_64' and elf.little_endian, 'architecture')
        text = elf.get_section_by_name('.text')
        base, data = text.header.sh_addr, text.data()
        section = elf.get_section_by_name('.rela.dyn').data()
    slots = {a: dest for a, kind, dest in struct.iter_unpack('<QQq', section) if kind == 8}
    names, sizes = defaultdict(set), {}
    for line in subprocess.check_output(['nm', '-SC', '--defined-only', path], text=True).splitlines():
        row = line.split(maxsplit=3)
        if len(row) == 4 and row[2] in ('t', 'T'):
            start, size, _, name = row
            a = int(start, 16)
            names[a].add(name)
            sizes[a, name] = int(size, 16)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def target_at(ins, registers):
        op = ins.operands[-1]
        if op.type == X86_OP_IMM:
            return op.imm
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and not op.mem.index:
            return slots.get(ins.address + ins.size + op.mem.disp)
        if op.type == X86_OP_REG:
            return registers.get(op.reg)
        return None

    no_return = {'core::panicking::panic_null_pointer_dereference',
                 'core::panicking::panic_misaligned_pointer_dereference'}

    def returning(start, name):
        # Enumerate normal instruction paths. A call may return to its
        # fallthrough. We neither enter landing pads nor assume exceptions.
        n = sizes[start, name]
        b = data[start-base:start-base+n]
        code = {i.address: i for i in md.disasm(b, start)}
        check(sum(i.size for i in code.values()) == n, 'decode ' + name)
        print(hex(start), n, sha256(b).hexdigest(), name)
        queue = [(start, {}, (), set())]
        completed = set()
        while queue:
            pc, regs, calls, seen = queue.pop()
            check(pc in code and pc not in seen, 'unknown edge or loop in ' + name)
            ins = code[pc]
            fall = pc + ins.size
            seen = seen | {pc}
            if ins.mnemonic == 'ret':
                completed.add(calls)
                continue
            if ins.mnemonic in ('ud2', 'int3'):
                continue
            if ins.group(cs.CS_GRP_JUMP):
                check(ins.operands[0].type == X86_OP_IMM, 'indirect jump')
                queue.append((ins.operands[0].imm, dict(regs), calls, seen))
                if ins.mnemonic == 'jmp':
                    continue
            if ins.mnemonic == 'call':
                dest = target_at(ins, regs)
                if names.get(dest, set()) & no_return:
                    # These two Rust language items diverge. Treating them as
                    # returning would concatenate adjacent failure blocks.
                    continue
                calls += ((pc, dest),)
                regs.clear()
            else:
                # Keep only a direct read of a relative loader cell. A
                # partial write also invalidates any earlier full register.
                # This emitted profile uses rax for register calls.
                # Never resolve an unknown register or carry a partial alias.
                if any(ins.reg_name(r) in ('rax', 'eax', 'ax', 'al', 'ah')
                       for r in ins.regs_access()[1]):
                    regs.clear()
                if (ins.mnemonic == 'mov' and ins.operands[0].type == X86_OP_REG
                        and ins.reg_name(ins.operands[0].reg) == 'rax'
                        and ins.operands[1].type == X86_OP_MEM):
                    regs[ins.operands[0].reg] = target_at(ins, regs)
            queue.append((fall, regs, calls, seen))
        check(len(completed) == 1, 'ambiguous returning trace ' + name)
        result, = completed
        for pc, dest in result:
            check(dest in names, 'unresolved call at ' + hex(pc))
            print(' ', hex(pc), '->', hex(dest), sorted(names[dest])[0])
        return result

    start, = [a for a, row in names.items() if MAKE in row]
    make = returning(start, MAKE)
    check(len(make) == 3, 'generator call count')
    read = returning(make[1][1], READ)
    check(len(read) == 8, 'read call count')
    word = returning(read[0][1], ONCE)
    clock = returning(read[1][1], ONCE)
    check(len(word) == len(clock) == 1, 'clock and word adapters')
    draw = returning(word[0][1], MAKE + '::{{closure}}')
    expected = [(make[0], GET), (make[1], READ), (make[2], DROP),
                (read[0], ONCE), (read[1], ONCE), (read[2], ELAPSED),
                (read[3], 'core::result::Result<T,E>::expect'),
                (read[4], 'core::time::Duration::as_secs'), (read[5], 'core::time::Duration::as_secs'),
                (read[6], 'core::time::Duration::subsec_nanos'), (read[7], DISPLAY),
                (word[0], MAKE + '::{{closure}}'), (clock[0], NOW), (draw[0], WORD)]
    check(len(draw) == 1 and read[0][1] != read[1][1], 'different readers')
    for (pc, dest), wanted in expected:
        check(wanted in names[dest], 'wrong destination ' + hex(pc))
    print('PASS thread handle, word, UTC, elapsed, formatter, handle drop')


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('link', type=Path)
    parsed = args.parse_args()
    check(sha256(Path('artifacts/node/115/hl-node').read_bytes()).hexdigest() == TARGET, 'wrong target')
    print('target', TARGET)
    print('test link', sha256(parsed.link.read_bytes()).hexdigest())
    trace(parsed.link)
