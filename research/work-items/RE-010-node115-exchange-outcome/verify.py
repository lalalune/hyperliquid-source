"""RE-010. Interpret both outcome status handlers and their address set operations."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/exchange115'
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x
import bole_rate115 as elf

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENTRIES = [(0x555d0a0, 0xb78, 0x567d0a7), (0x555d150, 0x16e8, 0x567da97)]
OWNER = x.HEAP_BASE
ARG, OUT, LEAF = OWNER + 0x2000, OWNER + 0x2100, OWNER + 0x2400
LOG = 0x64aa4e8
MEMCMP = 0x64dfb50
MEMMOVE = 0x64df568
MEMCPY = 0x64df508


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def bindings(img):
    def raw(at, n):
        off = img.offset(at)
        return img.blob[off:off+n]

    dynamic = {s: (k, v, i) for s, k, v, i in img.relocations() if s in (MEMCMP, MEMMOVE, MEMCPY)}
    for slot, name in [(MEMCMP, b'memcmp'), (MEMMOVE, b'memmove'), (MEMCPY, b'memcpy')]:
        kind, addend, symbol = dynamic[slot]
        check(kind == 6 and addend == 0, "GLOB_DAT")
        at = img.named['.dynsym']['offset'] + symbol * 24
        start = img.named['.dynstr']['offset'] + struct.unpack_from('<I', img.blob, at)[0]
        check(img.blob[start:start+len(name)+1] == name + b'\0', "wrong import")
    loc = img.relative()[LOG]
    n, line, col = struct.unpack('<QII', raw(LOG + 8, 16))
    path = raw(loc, n).decode()
    check(path.endswith('/exchange/impl_outcome.rs') and (line, col) == (355, 50), "location")
    for slot, target in [(0x64df480, 0x6355830), (0x64e4ea8, 0x4524e40)]:
        check(img.relative()[slot] == target, "helper slot")
    for start, off, call in ENTRIES:
        check(img.exact_fde(start) == (start, start+173), "handler FDE")
        for pc, dest in [(call, start), (start+150, 0x51d3200)]:
            check(raw(pc, 1) == b'\xe8' and pc+5+struct.unpack('<i', raw(pc+1, 4))[0] == dest, "call")
        check(raw(start+122, 4) == off.to_bytes(4, 'little'), "owner offset")
    return dict(target=TARGET, imports=dynamic, location=[hex(LOG), hex(loc), path, line, col],
                callers=[dict(fde=list(img.fde(pc)), call=hex(pc), raw=raw(pc-52, 66).hex())
                         for _, _, pc in ENTRIES],
                bodies=[dict(start=hex(a), end=hex(b), file_offset=img.offset(a), sha256=digest(raw(a,b-a)),
                             raw=raw(a,b-a).hex() if b-a == 173 else None)
                        for a,b in (img.exact_fde(entry) for entry in (0x555d0a0, 0x555d150, 0x51d3200, 0x4c39500))])


def keys(mem, table):
    root, height, length = (mem.read(table + i*8, 8) for i in range(3))
    if root == 0:
        check(length == 0, "null nonempty table")
        return []
    def walk(node, level):
        check(level <= 1, "unexpected height")
        n = mem.read(node+0xe6, 2)
        check(n <= 11, "node overflow")
        for j in range(n+1):
            if level:
                yield from walk(mem.read(node+0xe8+8*j, 8), level-1)
            if j < n:
                yield mem.bytes_at(node+8+20*j, 20).hex()
    result = list(walk(root, height))
    check(len(result) == length and sorted(set(result)) == result, "invalid B-tree")
    return result


def cases():
    for status in range(256):
        for who in (None, bytes(20), bytes([1]*20)):
            yield status, who, status % 2, []
    for i in range(20):
        address = bytes(i) + b'\x80' + bytes(19-i)
        for before in ([], [address], [bytes(19)+b'\x01', bytes([255])*20]):
            for status in (0x24, 0x25, 0x26):
                yield status, address, i%2, before
    for n in range(1,12):
        before = [bytes(19) + bytes([2*i]) for i in range(1,n+1)]
        for last in range(1, 2*n+2):
            yield 0, bytes(19) + bytes([last]), int(last%2 == 0), before


def interpret(img, patches=None):
    cpu = x.Machine(img, patches)
    mem = cpu.memory
    cpu.real = {0x51d3200, 0x4c39500}
    for slot in (0x64df480, 0x64e4ea8):
        mem.statics[slot] = img.relative()[slot]
    for slot in (MEMCMP, MEMMOVE, MEMCPY):
        mem.statics[slot] = slot

    def alloc(c):
        n = c.regs[x.RDI]
        check(n in (0xe8, 0x148), "node size")
        c.regs[x.RAX] = LEAF + 0x200 * (1 + len(allocations))
        allocations.append(n)

    def compare(c):
        check(c.regs[x.RDX] == 20, "key width")
        a, b = (mem.bytes_at(c.regs[reg],20) for reg in (x.RDI, x.RSI))
        c.regs[x.RAX] = ((a > b) - (a < b)) & x.MASK[8]

    def move(c):
        dst, src, size = (c.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        check(size <= 0x148, "copy size")
        mem.put_bytes(dst, mem.bytes_at(src, size))
        c.regs[x.RAX] = dst

    def log(c):
        check(c.regs[x.RSI] == LOG, "diagnostic location")
        log_calls.extend([c.regs[x.RDI], mem.read(OWNER+0x2a8, 1), len(keys(mem,table))])

    cpu.slots = {0x6355830:alloc, MEMCMP:compare, MEMMOVE:move, MEMCPY:move, 0x4524e40:log}
    for entry, disp, _ in ENTRIES:
        for status, who, flag, before in cases():
            mem.reset(0x4000)
            mem.put_bytes(OWNER, bytes(0x2000))
            table = OWNER + disp
            mem.write(OWNER+0x2a8,1,flag)
            if before:
                mem.write(table, 8, LEAF)
                mem.write(table+16, 8, len(before))
                mem.write(LEAF, 8, 0)
                mem.write(LEAF+0xe6, 2, len(before))
                mem.put_bytes(LEAF+8, b''.join(before))
            mem.write(ARG,1,int(who is not None))
            mem.put_bytes(ARG+1, who if who is not None else bytes([0xaa])*20)
            allocations, log_calls = [], []
            ret = cpu.run(entry, {x.RDI:OUT, x.RSI:OWNER, x.RDX:ARG, x.RCX:status})
            check(ret == OUT, "return buffer")
            after = keys(mem, table)
            args = [hex(entry), status, flag, who.hex() if who is not None else '-', *(a.hex() for a in before)]
            result = [mem.read(OUT,2), mem.read(OWNER+0x2a8,1), len(log_calls)//3,
                      *log_calls, len(after), *after]
            yield ' '.join(map(str,args)), ' '.join(map(str,result)), allocations


def controls(img, baseline):
    failures = {}
    for entry, _, _ in ENTRIES:
        for off, before, after in [(14, 0x25, 0x24), (39, 1, 0), (110, 0xff, 0xfe), (158, 0x55, 0x54)]:
            at = entry + off
            check(img.blob[img.offset(at)] == before, f"control byte {at:#x}")
            trial = interpret(img, {at: after})
            for i, (good, bad) in enumerate(zip(baseline, trial), 1):
                if good[1] != bad[1]:
                    failures[hex(at)] = dict(line=i, old=before, new=after, want=good[1], mutated=bad[1])
                    break
            else:
                raise ValueError(f"missed control {at:#x}")
    return failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    image = elf.load_image(expected=TARGET)
    record = bindings(image)
    cases = list(interpret(image))
    check(len(cases) == 2182, "case count")
    record['changes'] = controls(image, cases)
    record['nodes_allocated_per_case'] = collections.Counter(len(a) for _,_,a in cases)
    src, target, output = [WORK / f'outcome.{suffix}' for suffix in ('input','target','rust')]
    src.write_text(''.join(a+'\n' for a,_,_ in cases))
    target.write_text(''.join(b+'\n' for _,b,_ in cases))
    build = WORK / 'build'
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release',
                    '--manifest-path', 'src/exchange/Cargo.toml', '--target-dir', build, '-j', '3'],
                   cwd=ROOT, check=True)
    lib = build / 'release'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes',
                    HERE / 'compare.rs', '--extern', f'exchange={lib}/libexchange.rlib',
                    '-L', f'dependency={lib}/deps', '-o', WORK / 'outcome-compare'], cwd=ROOT, check=True)
    with src.open() as inputs, output.open('w') as actual:
        subprocess.run([WORK / 'outcome-compare'], stdin=inputs, stdout=actual, check=True)
    rows = output.read_text().splitlines()
    samples = ['line\tinput\ttarget\trust']
    for i, ((line, want, _), got) in enumerate(zip(cases, rows, strict=True), 1):
        check(want == got, f"line {i}: {line} expected {want} got {got}")
        if i in {1,2,3,114,772,773,1091,1092,1094,2181,2182}:
            samples.append('\t'.join((str(i),line,want,got)))
    record.update(cases=len(rows), mismatches=0,
                  streams={path.name:digest(path.read_bytes()) for path in (src,target,output)})
    for name, data in [('records.json',json.dumps(record,indent=2)), ('samples.tsv','\n'.join(samples))]:
        if args.save:
            (HERE / name).write_text(data + '\n')
        check((HERE / name).read_text() == data + '\n', f"{name} changed")
    print(TARGET)
    print(len(rows), "cases, zero mismatches, eight byte mutations detected")
    print("Allocation counts per case:", dict(record['nodes_allocated_per_case']))


if __name__ == '__main__':
    main()
