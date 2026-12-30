"""RE-010. Exchange outcome conversion for two book records and a user status."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/"work/exchange115"
OUTDIR = WORK/"carriers"
spec = importlib.util.spec_from_file_location(
    "outcome", HERE.parent/"RE-010-node115-exchange-outcome/verify.py")
o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(o)
x, check, digest = o.x, o.check, o.digest
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
check(o.TARGET == TARGET, "packet digest")
PREP, OP, USER = 0x2c267b0, 0x2c26590, 0x2c269b0
ENTRIES = {
    PREP: (0x2c269a6, 0x22e9a72, 0x2c267da, 0x2c2697b),
    OP: (0x2c267a9, 0x22e9eb3, 0x2c265bc, 0x2c2676e),
    USER: (0x2c26b7a, 0x283be27, 0x2c269e0, 0x2c26b4f),
}
LOG, INSERT, SPLIT = 0x644d798, 0x26dc590, 0x1c64f90
OWNER, ARG, OUT, LEAF = o.OWNER, o.ARG, o.OUT, o.LEAF
INPUT, TABLE = OWNER+0x2200, OWNER+0xb78

def build():
    lib = WORK/"build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent],
                   cwd=ROOT, check=True)
    binary = OUTDIR/"compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O",
                    "--extern", f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                    HERE/"compare.rs", "-o", binary], check=True)
    return binary


def bindings(img):
    shared = o.bindings(img)
    def raw(pc, n):
        at = img.offset(pc)
        return img.blob[at:at+n]

    def direct(pc, dest):
        delta, = struct.unpack("<i", raw(pc+1, 4))
        check(raw(pc,1) == b"\xe8" and pc+5+delta == dest, f"call at {pc:#x}")

    path = img.relative()[LOG]
    size, line, col = struct.unpack("<QII", raw(LOG+8,16))
    loc = [hex(LOG), hex(path), raw(path,size).decode(), line, col]
    check(loc[2:] == shared["location"][2:], "impl_outcome location")
    for start, (end, call, site, insert) in ENTRIES.items():
        check(img.exact_fde(start) == (start,end), "handler FDE")
        check(img.fde(call)[0] == (0x283b5b0 if start == USER else 0x22e8390), "caller")
        direct(call, start)
        direct(insert, INSERT)
        check(raw(site,3) == bytes.fromhex("488d35") and
              site+7+struct.unpack("<i",raw(site+3,4))[0] == LOG, "location lea")
    direct(0x26dc5e3, SPLIT)
    direct(0x22e9e93, 0x2c22790)
    direct(0x283bde4, 0x2c25160)
    bounds = [img.exact_fde(a) for a in [*ENTRIES, INSERT, SPLIT, 0x22e8390, 0x283b5b0, 0x2c22790]]
    slices = [(0x22e83b6,0x22e8462), (0x22e9a39,0x22e9af7), (0x22e9dba,0x22e9f6a),
              (0x283bde4,0x283be42)]
    return dict(target=TARGET, imports=shared["imports"], location=loc,
                fdes=[dict(start=hex(a),end=hex(b),offset=img.offset(a),sha256=digest(raw(a,b-a)),
                           raw=raw(a,b-a).hex() if a in ENTRIES else None) for a,b in bounds],
                callers={hex(a):raw(a,b-a).hex() for a,b in slices})


def cases(entry):
    for i, (status, who, flag, before) in enumerate(o.cases()):
        if entry == USER:
            yield bytes([status]), who, flag, before
            continue
        # Every leaf shape sees a failure and a non-failing, patterned payload.
        if entry == PREP:
            tags = [0, 1, 2, 4, 0x103, 0x10003, 0xffffffff, 0x100000002]
            failures = [3, 0xffffffff00000003]
            width = 80
        else:
            tags = [0, 1, 0xa3, 0x155, 0x1a2, 0x1a4, 0x2a3, 0xffff]
            failures = [0x1a3, 0xffffffffffff01a3]
            width = 112
        tail = bytes((i+37*j) % 256 for j in range(width-8))
        for tag in (tags[i % len(tags)], failures[i % 2]):
            yield tag.to_bytes(8,"little")+tail, who, flag, before


def interpret(img, entry, case, patch=None):
    cpu = x.Machine(img, patch)
    mem = cpu.memory
    cpu.real = {INSERT, SPLIT}
    for slot in (0x64df480, 0x64e4ea8):
        mem.statics[slot] = img.relative()[slot]
    for slot in (o.MEMCMP, o.MEMMOVE, o.MEMCPY):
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
        log_calls.extend([c.regs[x.RDI], mem.read(OWNER+0x2a8, 1), len(o.keys(mem,TABLE))])

    cpu.slots = {0x6355830:alloc, o.MEMCMP:compare, o.MEMMOVE:move, o.MEMCPY:move, 0x4524e40:log}
    for record, who, flag, before in case:
        mem.reset(0x4000)
        mem.put_bytes(OWNER, bytes(0x2000))
        mem.write(OWNER+0x2a8,1,flag)
        if before:
            mem.write(TABLE, 8, LEAF)
            mem.write(TABLE+16, 8, len(before))
            mem.write(LEAF, 8, 0)
            mem.write(LEAF+0xe6, 2, len(before))
            mem.put_bytes(LEAF+8, b''.join(before))
        mem.write(ARG,1,int(who is not None))
        mem.put_bytes(ARG+1, who if who is not None else bytes([0xaa])*20)
        mem.put_bytes(INPUT,record)
        allocations, log_calls = [], []
        rcx = record[0] if entry == USER else INPUT
        ret = cpu.run(entry, {x.RDI:OUT, x.RSI:OWNER, x.RDX:ARG, x.RCX:rcx})
        check(ret == OUT and mem.bytes_at(INPUT,len(record)) == record, "return or input")
        after = o.keys(mem, TABLE)
        args = [hex(entry), record.hex(), flag, who.hex() if who is not None else '-',
                *(a.hex() for a in before)]
        tag = mem.read(OUT, 16 if entry == OP else 2)
        result = [tag]
        if entry == PREP and tag == 0x1a2:
            result.append(mem.bytes_at(OUT+8,80).hex())
        elif entry == OP:
            result.append(mem.read(OUT+16,2) if tag else mem.bytes_at(OUT+16,112).hex())
        result.extend([mem.read(OWNER+0x2a8,1), len(log_calls)//3, *log_calls, len(after), *after])
        yield ' '.join(map(str,args)), ' '.join(map(str,result)), len(allocations), len(log_calls)//3


def controls(img, entry, rows):
    edits = {
        PREP: [(0x2c267c6,3,2), (0x2c267d9,1,0), (0x2c26827,255,254),
               (0x2c26907,64,48), (0x2c26934,162,161), (0x2c26983,85,84)],
        OP: [(0x2c265a7,163,162), (0x2c265bb,1,0), (0x2c26609,255,254),
             (0x2c266e7,96,80), (0x2c26777,85,84), (0x2c26784,1,2)],
        USER: [(0x2c269c6,37,36), (0x2c269cc,162,161), (0x2c269df,1,0),
               (0x2c26a2d,255,254), (0x2c26b57,85,84)]
    }
    for at, old, new in edits[entry]:
        check(img.blob[img.offset(at)] == old, f"control {at:#x}")
        trial = interpret(img, entry, cases(entry), {at:new})
        for index, (good, bad) in enumerate(zip(rows,trial), 1):
            if good[1] != bad[1]:
                yield dict(at=hex(at), old=old, new=new, index=index,
                           original=good[1], changed=bad[1])
                break
        else:
            raise ValueError(f"undetected mutation at {at:#x}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    img = o.elf.load_image(expected=TARGET)
    result = bindings(img)
    OUTDIR.mkdir(exist_ok=True,parents=True)
    binary = build()
    paths = [OUTDIR/(s+".txt") for s in ("inputs","target","rust")]
    data = []
    result["handlers"] = {}
    for entry in ENTRIES:
        rows = list(interpret(img,entry,cases(entry)))
        check(len(rows) == (1091 if entry == USER else 2182), "case count")
        changes = list(controls(img, entry, rows))
        stats = dict(cases=len(rows), diagnostics=sum(r[3] for r in rows),
                     allocations=dict(Counter(r[2] for r in rows)), mutations=changes)
        result["handlers"][hex(entry)] = stats
        print(hex(entry), len(rows), "cases,", stats["diagnostics"], "reports,",
              stats["allocations"], "allocations,", len(changes), "mutations detected", flush=True)
        data.extend(rows)
    for index, path in enumerate(paths[:2]):
        path.write_text("".join(row[index]+"\n" for row in data), encoding="utf-8")
    with paths[0].open() as inputs, paths[2].open("w") as rust:
        subprocess.run([binary],stdin=inputs,stdout=rust,check=True)
    got = paths[2].read_text(encoding="utf-8").splitlines()
    for index,(row,line) in enumerate(zip(data,got,strict=True),1):
        check(row[1] == line, f"case {index}: {row[0]} want {row[1]} got {line}")
    result.update(streams={p.name:digest(p.read_bytes()) for p in paths}, cases=len(got), mismatches=0)
    record = HERE/"records.json"
    text = json.dumps(result,indent=2)+"\n"
    if args.save:
        record.write_text(text, encoding="utf-8")
    check(record.read_text(encoding="utf-8") == text, "evidence mismatch")
    print(TARGET)
    print(len(got), "comparisons, zero mismatches")


if __name__ == "__main__":
    main()
