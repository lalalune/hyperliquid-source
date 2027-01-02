"""RE-009. Resolve the shared archive worker error, including both cleanup arms."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-archive-joins"))
from verify_join import (FORMAT, FREE, Image, JOIN, Object, PANIC, SHA256, UNWIND,
                         at, compare, destination, import_name, load_image, relative,
                         require, sha, signed)

REF, DISPLAY, DROP = 0x24a7c50, 0x5ce1860, 0x29e25b0
CALLERS = {0x2a0b07b: (0x2a0acc0, 0x2a0b327), 0x2a19436: (0x2a191e0, 0x2a195a7),
           0x2a22ba5: (0x2a225c0, 0x2a2334f), 0x2a2a73e: (0x2a2a0e0, 0x2a2b882)}
DATA = {
    0x4304a5: b"\xc0\x02: \xc0\0",
    0x454c30: bytes.fromhex("2e6aeecefc4513bb1dec1078a58555b5"),
    0x4503e0: bytes.fromhex("6d5dcbd62c50eb637841a657711b8bb9"),
    0x43d487: b"\x05task \xc0\x0e was cancelled\0",
    0x43e4ec: b"\x05task \xc0\x09 panicked\0",
    0x44ceac: b"\x05task \xc0\x17 panicked with message \xc0\0",
}
ID = (0x64ecbd0, 0x5cfe0f0, "id..Id")
EDGES = {
    JOIN: {19: (REF, "fn", "fmt..Display"), 36: (0x64e1880, DISPLAY, "JoinError"),
           48: (0x4304a5, "data", ".Lanon."), 56: (FORMAT, None, "10diagnostic"),
           127: FREE, 185: FREE, 193: UNWIND, 209: (DROP, None, "JoinError"),
           217: UNWIND, 223: PANIC},
    REF: {15: (0x64df720, 0x167fa70, "Formatter3pad")},
    DISPLAY: {52: (0x454c30, "data", ".LCPI"), 85: ID, 104: (0x43d487, "data", ".Lanon."),
              131: (0x4503e0, "data", ".LCPI"), 179: ID, 201: (0x5cdf5d0, "fn", "fmt..Debug"),
              220: (0x44ceac, "data", ".Lanon."), 233: ID, 252: (0x43e4ec, "data", ".Lanon."),
              261: (0x64df6f0, 0x1680500, "3fmt5write")},
    FORMAT: {26: (0x64df6e8, 0x141e3a0, "format_inner"),
             34: (0x2a02000, None, "3msg"), 54: (0x2a02070, None, "3msg")},
    DROP: {72: FREE, 123: FREE, 131: UNWIND},
}


def live_sources(binary):
    linked = Image(binary.read_bytes())
    names = {}
    for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
        if len(line.split()) == 4:
            va, size, _, name = line.split()
            names.setdefault(int(va, 16), {})[name] = int(size, 16)
    root, = [va for va, group in names.items() if any("10join_error17h" in n for n in group)]
    deps = binary.parent / "deps"
    stem, = [p.name for p in sorted(deps.glob("task_failure-*")) if p.samefile(binary)]
    objects = {}
    for f in sorted(deps.glob(stem+".*.o")):
        if ".tokio-" not in f.name and ".task_failure." not in f.name:
            continue
        blob = f.read_bytes()
        if blob.startswith(b"\x7fELF"):
            obj = Object(blob)
            for sec, (name, code, _) in obj.functions.items():
                if len(code) in (19, 58, 135, 227, 277):
                    objects.setdefault(name, []).append((obj, sec))
    return linked, names, root, objects


def check_body(start, raw, code, masks):
    value = compare(code, raw, masks)
    require(value["relocation_qualified"], "non-relocation bytes")
    for off, (target, _, _) in EDGES[start].items():
        require(start+off+4+signed(raw, off) == target, "redirect")
    return value


def verify(binary):
    target = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    callers = []
    for site, bounds in CALLERS.items():
        require(target.exact_fde(bounds[0]) == bounds and relative(target, site, b"\xe8") == JOIN,
                "direct caller")
        lo, hi = bounds
        ops = list(md.disasm(at(target, lo, hi-lo), lo))
        require(sum(i.size for i in ops) == hi-lo and any(
            i.address == site and i.mnemonic == "call" for i in ops), "caller decode")
        callers.append(dict(site=site, bounds=bounds, call=at(target, site, 5).hex()))

    linked, names, root, objects = live_sources(binary)
    chosen = {JOIN: root}
    rows, rebuilt = [], bytearray()
    for start, expected in EDGES.items():
        va = chosen[start]
        _, end = target.exact_fde(start)
        raw = at(target, start, end-start)
        require(linked.exact_fde(va) == (va, va+len(raw)), "live extent")
        copies = [(obj, sec) for name, size in names[va].items() if size == len(raw)
                       for obj, sec in objects.get(name, ()) if len(obj.functions[sec][1]) == size]
        (obj, sec), *duplicates = copies
        name, code, fields = obj.functions[sec]
        for other, section in duplicates:
            require(other.functions[section] == obj.functions[sec] and
                    list(other.edges(section)) == list(obj.edges(sec)), "ambiguous live function")
        require(code == obj.data[sec] and len(code) == len(raw), "object extent")
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in fields]
        require([o for o, _, _ in fields] == list(expected), "relocation sequence")
        require(compare(code, at(linked, va, len(raw)), masks)["relocation_qualified"], "live body")
        ops = list(md.disasm(raw, start))
        require(sum(i.size for i in ops) == len(raw), "instruction coverage")
        refs = []
        for field, (o, k, add, (symbol, _, _)) in zip(fields, obj.edges(sec), strict=True):
            dest, resolution, tag = expected[o]
            kind = 2 if resolution in ("data", "fn") else 4 if resolution is None else 9
            require(field == (o, k, add) == (o, kind, -4) and code[o:o+4] == bytes(4)
                    and tag in symbol, "compiler operand")
            op, = [i for i in ops if i.address+i.size == start+o+4]
            if k == 4:
                require(op.imm_size == 4 and op.imm_offset+4 == op.size, "direct operand")
            else:
                # Capstone 5.0.7 reports disp_size=2 for 66 0f 74 /r.
                # Require a final disp32, RIP base and the decoded value.
                require(op.disp_offset+4 == op.size and op.disp == signed(raw, o)
                        and any(x.type == cs.x86.X86_OP_MEM and x.mem.base == cs.x86.X86_REG_RIP
                                for x in op.operands), "RIP operand")
            addr = destination(linked, va, o)
            if resolution == "data":
                value = DATA[dest]
                require(value == at(target, dest, len(value)) == at(linked, addr, len(value)), "data")
            elif dest == UNWIND[0]:
                for img, stub in ((target, dest), (linked, addr)):
                    require(import_name(img, relative(img, stub, b"\xff\x25"), True) == tag, "PLT")
            else:
                if k == 9:
                    require(target.relative()[dest] == resolution, "target slot")
                    addr = linked.relative()[addr]
                label = symbol.removeprefix(".text.unlikely.").removeprefix(".text.")
                require(label in names[addr], f"live symbol {symbol}")
                if start == JOIN and (resolution if k == 9 else dest) in EDGES:
                    chosen[resolution if k == 9 else dest] = addr
            refs.append(dict(offset=o, destination=dest, resolved=resolution, symbol=symbol))
        comparison = check_body(start, raw, code, masks)
        for pos in range(len(raw)):
            bad = bytearray(raw)
            bad[pos] ^= 1
            try:
                check_body(start, bad, code, masks)
            except ValueError:
                continue
            raise ValueError(f"accepted mutation {start+pos:#x}")
        rows.append(dict(start=start, end=end, symbol=name, target_hex=raw.hex(),
                         target_body_sha256=sha(raw), source_offset=len(rebuilt),
                         source_body_sha256=sha(code), relocations=masks,
                         references=refs, comparison=comparison))
        rebuilt.extend(code)
    return dict(target_sha256=SHA256, records=rows, callers=callers,
                data={hex(k): v.hex() for k, v in DATA.items()}), rebuilt.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result, raw = verify(args.binary)
    for filename, body in (("records.json", json.dumps(result, indent=2)+"\n"), ("rebuilt.hex", raw)):
        path = HERE/filename
        if args.write:
            path.write_text(body)
        require(path.read_text() == body, filename)
    print(SHA256, "Capstone", cs.__version__, len(result["callers"]), "direct calls")
    for row in result["records"]:
        c = row["comparison"]
        print(hex(row["start"]), c["bytes"], c["raw_equal_bytes"], "raw equal,",
              len(row["references"]), "fields, all byte mutations rejected")
