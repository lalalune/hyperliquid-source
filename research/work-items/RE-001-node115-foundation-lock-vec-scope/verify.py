#!/usr/bin/env python3
"""RE-001 #3906: Vec-owning LockId::track twins 0x4f122c0 / 0x4f152a0 in node #115.

Static only. Without arguments, re-derive the target observations from the
pinned binary. With a build directory from build.sh, also measure the probe
and assert the recorded residual (this is a negative result: no window).
"""
import difflib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT/"research/work-items/RE-001-node115-foundation-lock-sender-scope"), str(ROOT/"tools")]
import capstone  # noqa: E402
import rebuild as lock  # noqa: E402

TWINS = {0x4f122c0: dict(caller=[0x5a6ea10], run=0x4fcb590, loc=0x64b8be0),
         0x4f152a0: dict(caller=[0x4e47a7c, 0x4e47b9b], run=0x4fcac10, loc=0x649ee50)}
SIZE, ITEM_DROP = 2613, 0x5b0c670
RUN_AT, DROP_AT = [0x8c, 0x842], [0x9ad, 0x9fd]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def uleb(b, p):
    r = s = 0
    while True:
        c = b[p]
        p += 1
        r |= (c & 0x7f) << s
        s += 7
        if c < 0x80:
            return r, p


def callsites(table):
    if not (table[0] == 0xff):
        raise AssertionError()
    p = 2
    if table[1] != 0xff:
        _, p = uleb(table, p)
    if not (table[p] == 1):
        raise AssertionError()
    n, p = uleb(table, p + 1)
    end, rows = p + n, []
    while p < end:
        row = []
        for _ in range(4):
            v, p = uleb(table, p)
            row.append(v)
        rows.append((row[0], row[0] + row[1], row[2], row[3]))
    return rows


def fields(code, base):
    """Byte offsets of rel32 displacements (rip-relative operands, direct calls/jumps out of the body)."""
    out = set()
    for i in MD.disasm(code, base):
        off = i.address - base
        if i.disp_offset and "rip" in i.op_str:
            out.update(range(off + i.disp_offset, off + i.disp_offset + 4))
        elif i.bytes[0] in (0xe8, 0xe9) and len(i.bytes) == 5:
            dest = i.address + 5 + struct.unpack_from("<i", i.bytes, 1)[0]
            if not base <= dest < base + len(code):
                out.update(range(off + 1, off + 5))
    return out


def location(target, at):
    size, line, col = struct.unpack("<QII", target.read(at + 8, 16))
    return target.read(target.relative[at], size).decode(), line, col


def norm(code):
    out = []
    for i in MD.disasm(code, 0):
        s = f"{i.mnemonic} {i.op_str}"
        s = re.sub(r"\[rip( [+-] 0x[0-9a-f]+)?\]", "[rip+X]", s)
        s = re.sub(r"0xffffffffffff[0-9a-f]{4}$", "qword ptr [rip+X]", s)  # relaxed GOTTPOFF
        if i.mnemonic.startswith("j") or i.mnemonic == "call":
            s = re.sub(r"0x[0-9a-f]+", "T", s)
        out.append((i.address, s))
    return out


def main():
    target = lock.Target()
    print("node115", lock.SHA)
    bodies, tables = {}, {}
    for start, info in TWINS.items():
        fde = target.fdes[start]
        if not (fde["section"] == ".text" and fde["end"] - start == SIZE):
            raise AssertionError()
        body = bodies[start] = target.body(start)
        tables[start] = callsites(target.read(fde["lsda"], 512))
        # Direct callers: decode the caller FDE from its start to confirm the E8 is an instruction.
        found = []
        for site in info["caller"]:
            owner = max(s for s in target.fdes if s <= site)
            ins = {i.address: i for i in MD.disasm(target.body(owner), owner)}
            i = ins[site]
            if not (i.mnemonic == "call" and int(i.op_str, 16) == start):
                raise AssertionError()
            prev = [ins[a] for a in sorted(ins) if site - 40 <= a < site]
            if not (any(p.mnemonic == "xor" and p.op_str == "ecx, ecx" for p in prev)):
                raise AssertionError()
            lea = [p for p in prev if p.mnemonic == "lea" and p.op_str.startswith("r8, [rip")]
            if not (lea and lea[-1].address + lea[-1].size + lea[-1].disp == info["loc"]):
                raise AssertionError()
            found.append(site)
        print(hex(start), "FDE", hex(start), hex(fde["end"]), "LSDA", hex(fde["lsda"]),
              "callers", [hex(s) for s in found], "allow_rayon=0 location", location(target, info["loc"]))
        for at in RUN_AT:
            if not (body[at] == 0xe8 and start + at + 5 + struct.unpack_from("<i", body, at + 1)[0] == info["run"]):
                raise AssertionError()
        for at in DROP_AT:
            if not (body[at] == 0xe8 and start + at + 5 + struct.unpack_from("<i", body, at + 1)[0] == ITEM_DROP):
                raise AssertionError()
        print("  closure", hex(info["run"]), "at", [hex(a) for a in RUN_AT],
              "element drop", hex(ITEM_DROP), "at", [hex(a) for a in DROP_AT])
    a, b = (bodies[s] for s in TWINS)
    diff = [i for i in range(SIZE) if a[i] != b[i]]
    fa, fb = fields(a, 0x4f122c0), fields(b, 0x4f152a0)
    if not (fa == fb and set(diff) <= fa):
        raise AssertionError()
    if not (tables[0x4f122c0] == tables[0x4f152a0] and len(tables[0x4f122c0]) == 25):
        raise AssertionError()
    print("twins: %d differing bytes, all inside %d rel32 field bytes; equal LSDA call-site tables (%d rows)"
          % (len(diff), len(fa), len(tables[0x4f122c0])))
    # Element stride: cleanup frees capacity * 24 (shl 3; lea (rax,rax,2)) with align 8.
    if not (a.count(bytes.fromhex("48c1e003488d3440")) == 2):
        raise AssertionError()
    print("env Vec<24-byte element> dealloc pattern present twice")
    if len(sys.argv) > 1:
        probe(Path(sys.argv[1]), target, a, tables[0x4f122c0])
        arc(Path(sys.argv[1]) / "arc", target)


def probe(directory, target, body, table):
    first = lock.extract(directory / "first")
    if not (first == lock.extract(directory / "repeat")):
        raise AssertionError()
    name, code, rows, lsda, data = first
    print("probe", name, len(code), "bytes (target", len(body), ")")
    src = callsites(lsda)
    same = [r == t for r, t in zip(src, table)]
    shifted = [(s, t) for s, t in zip(src, table) if s != t]
    if not (len(src) == 25 and sum(same) == 18):
        raise AssertionError()
    if not (all(s[3] == t[3] for s, t in zip(src, table))):
        raise AssertionError()
    print("LSDA rows equal", sum(same), "of 25; the rest differ only by landing pad or later offsets:",
          [(hex(s[2]), hex(t[2])) for s, t in shifted])
    x, y = norm(body), norm(code)
    sm = difflib.SequenceMatcher(None, [s for _, s in x], [s for _, s in y], autojunk=False)
    blocks = [op for op in sm.get_opcodes() if op[0] != "equal"]
    for tag, i1, i2, j1, j2 in blocks:
        print("residual", tag, "target", [f"{x[k][0]:#x} {x[k][1]}" for k in range(i1, i2)],
              "probe", [f"{y[k][0]:#x} {y[k][1]}" for k in range(j1, j2)])
    if not (len(blocks) == 3 and x[blocks[0][1]][0] == 0x93b):
        raise AssertionError()
    raw = sum(p == q for p, q in zip(code, body))
    print("raw-equal bytes at equal offsets", raw, "of", len(code), "(offsets shift after the residual)")


def residual(body, code):
    x, y = norm(body), norm(code)
    sm = difflib.SequenceMatcher(None, [s for _, s in x], [s for _, s in y], autojunk=False)
    blocks = [op for op in sm.get_opcodes() if op[0] != "equal"]
    out = []
    for tag, i1, i2, j1, j2 in blocks:
        t = [f"{x[k][0]:#x} {x[k][1]}" for k in range(i1, i2)]
        p = [f"{y[k][0]:#x} {y[k][1]}" for k in range(j1, j2)]
        print("residual", tag, "target", t, "probe", p)
        out.append((tag, [x[k][1] for k in range(i1, i2)], [y[k][1] for k in range(j1, j2)], x[i1][0]))
    return out


def arc(directory, target):
    """Same harness, other environment: does 0x4f18bd0 show the same pad residual?"""
    start = 0x4f18bd0
    fde = target.fdes[start]
    if not (fde["end"] - start == 2602):
        raise AssertionError()
    name, code, rows, lsda, data = lock.extract(directory)
    print("arc probe", name, len(code), "bytes; target", hex(start), fde["end"] - start)
    out = residual(target.body(start), code)
    if not (out[0] == ("insert", [], ["mov rcx, r14"], 0x97d)):
        raise AssertionError()
    if not (out[1] == ("replace", ["mov rax, qword ptr [rip+X]", "dec qword ptr fs:[rax]"],
                      ["dec qword ptr fs:[rcx]"], 0x980)):
        raise AssertionError()
    print("same TLS-offset pad residual; remaining blocks are the Arc field offset and its GOT call")


if __name__ == "__main__":
    main()
