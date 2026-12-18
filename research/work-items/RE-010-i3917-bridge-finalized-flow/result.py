"""Isolate the last differing stores of the #115 finalized-vote tracker."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

import capstone
from capstone import x86 as x

from compare import (CALLER, END, HERE, ROOT, SITE, TRACKER, Image, analyze,
                     build, compare, controls, digest, reject, require, v)
from replay import checked
from verify import linked
from byte_progress import compare as byte_compare

BEGIN, STOP = 0x368cffb-TRACKER, 0x368d06e-TRACKER
LENGTH = END-TRACKER
SCRATCH = {'rcx', 'rdx', 'xmm0', 'xmm1'}


def schedule(code):
    """Interpret the straight-line stack copies with one symbol per input byte."""
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    insns = {i.address: i for i in dis.disasm(code, 0)}
    require(BEGIN in insns and STOP in insns, 'copy boundaries')
    regs = {'rsp': 0}
    writes, listing = {}, []
    for pc, i in insns.items():
        if i.mnemonic.startswith('j'):
            require(not BEGIN < i.operands[0].imm < STOP, 'jump into copy')
        if not BEGIN <= pc < STOP:
            continue
        listing.append([pc, i.bytes.hex(), i.mnemonic, i.op_str])
        require(i.mnemonic in ('lea', 'mov', 'movaps', 'movups', 'movdqa', 'movdqu')
                and len(i.operands) == 2, 'unexpected instruction')
        a, b = i.operands
        require(a.size == b.size and a.size in (8, 16), 'width')
        load = a.type == x.X86_OP_REG
        reg, mem = (a, b) if load else (b, a)
        require(reg.type == x.X86_OP_REG and mem.type == x.X86_OP_MEM
                and not mem.mem.index and not mem.mem.segment, 'addressing')
        name = i.reg_name(reg.reg)
        base = regs.get(i.reg_name(mem.mem.base))
        require(name in SCRATCH and type(base) is int, 'base or register')
        addr = base + mem.mem.disp
        if i.mnemonic in ('movaps', 'movdqa'):
            require(addr % 16 == 0, 'unaligned')
        if i.mnemonic == 'lea':
            require(load and a.size == 8, 'lea')
            regs[name] = addr
        elif load:
            regs[name] = [writes.get(k, k) for k in range(addr, addr+a.size)]
        else:
            data = regs.get(name)
            require(isinstance(data, list) and len(data) == a.size, 'uninitialized store')
            for offset, value in enumerate(data, addr):
                require(offset not in writes, 'overlap')
                writes[offset] = value
    spans = [(0xa0, 0x270, 32), (0x138, 0x230, 24), (0x110, 0x1d0, 24)]
    require(writes == {d+j: s+j for s, d, n in spans for j in range(n)}, 'copy mapping')
    return dict(instructions=listing, transfers=spans,
                frontier=check_uses(insns), exit_values=regs)


def check_uses(insns):
    """Follow both successors to a full overwrite or a call boundary."""
    aliases = {'ecx': 'rcx', 'cx': 'rcx', 'cl': 'rcx', 'ch': 'rcx',
               'edx': 'rdx', 'dx': 'rdx', 'dl': 'rdx', 'dh': 'rdx'}
    queue = [(STOP, SCRATCH)]
    kills = []
    seen = set()
    while queue:
        pc, live = queue.pop()
        if (pc, frozenset(live)) in seen:
            continue
        seen.add((pc, frozenset(live)))
        require(pc in insns, 'unresolved successor')
        i = insns[pc]
        if i.mnemonic == 'call':
            kills.append([pc, sorted(live), 'call boundary'])
            continue
        require(i.mnemonic not in ('call', 'ret', 'ud2'), f'live at boundary {pc} {live} {i.op_str}')
        reads, writes = i.regs_access()
        names = [i.reg_name(r) for r in reads]
        require(live.isdisjoint(aliases.get(n, n) for n in names), 'scratch read')
        for reg in writes:
            name = i.reg_name(reg)
            if name in ('edx', 'ecx'):
                name = aliases[name]
            if name in live:
                require(i.mnemonic in ('mov', 'movaps', 'movdqa', 'movups', 'movdqu', 'movzx', 'lea')
                        and i.operands[0].size in (4, 8, 16), f'partial overwrite {pc} {i.mnemonic} {i.op_str}')
                kills.append([pc, name, i.mnemonic, i.op_str])
                live = live - {name}
        if live:
            if i.mnemonic.startswith('j'):
                queue.append((i.operands[0].imm, live))
            if i.mnemonic != 'jmp':
                queue.append((pc+i.size, live))
    return kills


def measure(source, target, pc, rows):
    require(len(source) == len(target) == LENGTH and len(rows) == 36, 'extent or count')
    require(linked(source, pc, rows, 'probe_va') and linked(target, TRACKER, rows, 'target_va'),
            'redirected operand')
    result = byte_compare(source, target, rows)
    diff = result['non_relocation_difference_offsets']
    require(len(diff) == 65 and BEGIN <= min(diff) <= max(diff) < STOP, 'unexpected byte delta')
    return result


def examine(node, data):
    image = Image(data, False)
    (pc, length), = [(a, size) for a, (name, size) in image.symbols.items() if name == 'a368c5b0']
    require(length == LENGTH, 'probe size')
    left, right = analyze(node, TRACKER, LENGTH), analyze(image, pc, length)
    compare(left, right)
    rows = []
    for a, b in zip(left['fields'], right['fields'], strict=True):
        require(a['offset'] == b['offset'], 'field alignment')
        rows.append(dict(offset=a['offset'], width=4, kind=b['kind'], addend=b['addend'],
                         symbol=b['symbol'], target_va=a['destination'], probe_va=b['destination']))
    for key in ('common', 'frame', 'table'):
        a, b = left['unwind'], right['unwind']
        ref = checked(a, key, bytes.fromhex(a[key]))
        require(ref == checked(b, key, bytes.fromhex(b[key])), 'unwind '+key)
    source, target = image.read(pc, length), node.read(TRACKER, LENGTH)
    result = measure(source, target, pc, rows)
    for k in range(len(rows)):
        reject(measure, source, target, pc, rows[:k]+rows[k+1:])
    reject(measure, source[:-1], target, pc, rows)
    for k in range(length):
        if BEGIN <= k < STOP:
            continue
        bad = bytearray(source)
        bad[k] ^= 1
        reject(measure, bad, target, pc, rows)
    for side, code in ((left, target), (right, source)):
        side['schedule'] = schedule(code)
        dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        dis.detail = True
        for off, _, _, _ in side['schedule']['instructions']:
            ins = next(dis.disasm(code[off:], off))
            if ins.disp_size:
                bad = bytearray(code)
                bad[off+ins.disp_offset] ^= 8
                reject(schedule, bad)
    require(left['schedule']['frontier'] == right['schedule']['frontier'], 'live-out paths')
    return source, dict(target_sha256=v.SHA, caller=CALLER, call=SITE, target=left, probe=right,
                        relocations=rows, comparison=result, controls=controls(left, right))


def trial(node, directory):
    baseline = next(build(directory))
    ref = Image(baseline, False)
    (addr, size), = [(p, n) for p, (name, n) in ref.symbols.items() if name == 'a368c5b0']
    require(ref.read(addr, size) == (HERE/'body.bin').read_bytes(), 'default control')
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-j1',
                    '--manifest-path', str(directory/'probe/Cargo.toml'),
                    '--target-dir', str(directory/'target'), '--', '-C', 'link-arg=-Wl,--emit-relocs',
                    '-C', 'llvm-args=-memssa-check-limit=40'], check=True)
    return examine(node, (directory/'target/release/signature_pair_probe').read_bytes())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'capture')
    node = Image(data, True)
    caller = node.read(CALLER, node.frames[CALLER]['end']-CALLER)
    ins, = [i for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(caller, CALLER)
            if i.address == SITE]
    require(ins.mnemonic == 'call' and int(ins.op_str, 16) == TRACKER, 'caller')
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        first = trial(node, Path(tmp)/'a')
        require(first == trial(node, Path(tmp)/'b'), 'build drift')
    body, record = first
    for name, out in [('result.bin', body), ('result.json', (json.dumps(record, indent=1)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(out)
        require((HERE/name).read_bytes() == out, name)
    print('Two identical builds. Same FDE extent and unwind instructions, equal LSDA')
    print({k: v for k, v in record['comparison'].items() if not isinstance(v, list)})
    for side in ('target', 'probe'):
        print(side, len(record[side]['schedule']['instructions']), 'copy instructions')
    print('Rejected truncation, 36 omissions, 3414 byte changes outside the copy and changed stack offsets')
    print(record['controls'])


if __name__ == '__main__':
    main()
