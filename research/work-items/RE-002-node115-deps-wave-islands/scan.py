"""Issue #3929. Resolve direct Rust Location and string slice references in eight #115 ranges."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RANGES = [(0x1e41c80, 0x1f9d4b0), (0x3fd6200, 0x4124df0), (0x398c6f1, 0x3a9f470),
          (0x200e1e8, 0x211c060), (0x212b20f, 0x21cf560), (0x2788198, 0x2823020),
          (0x56a6e78, 0x573f4b0), (0x372255d, 0x37b9ba0)]


def read(data, section, addr, size):
    delta = addr - section["address"]
    if not 0 <= delta <= section["size"] - size:
        return b""
    start = section["offset"] + delta
    return data[start:start + size]


def locations(data, secs):
    rel = secs[".rela.dyn"]
    entries = list(struct.iter_unpack("<QQq", read(data, rel, rel["address"], rel["size"])))
    slots = {a for a, _, _ in entries}
    result = {}
    for a, kind, dst in entries:
        if kind != 8 or a + 8 in slots or a + 16 in slots:
            continue
        row = read(data, secs[".data.rel.ro"], a, 24)
        if not row:
            continue
        _, size, line, col = struct.unpack("<QQII", row)
        if 4 <= size <= 256 and 1 <= line <= 50000 and 1 <= col <= 5000:
            s = read(data, secs[".rodata"], dst, size)
            if s.endswith(b".rs") and all(32 <= x < 127 for x in s):
                result[a] = (s.decode("ascii"), line, col)
    if len(result) != 8475:
        raise ValueError("Location census drift")
    return result


def stack_len(tail, reg):
    # mov [rsp+disp],r64 followed immediately by mov qword [rsp+disp+8],imm32
    rex = 0x48 | ((reg >> 3) << 2)
    for mode, fmt in ((0x40, "b"), (0x80, "i")):
        pos = 4 + struct.calcsize(fmt)
        if not tail.startswith(bytes((rex, 0x89, mode | ((reg & 7) << 3) | 4, 0x24))):
            continue
        if not tail[pos:].startswith(bytes((0x48, 0xc7, mode | 4, 0x24))) or len(tail) < 2*pos + 4:
            continue
        slot, = struct.unpack_from("<" + fmt, tail, 4)
        other, n = struct.unpack_from("<" + fmt + "I", tail, pos + 4)
        if other == slot + 8 and 1 <= n <= 64:
            return n


def rip_loads(lo, hi):
    # GNU objdump supplies instruction starts. Decode the signed displacement independently.
    out = subprocess.check_output(["objdump", "-dw", f"--start-address={lo:#x}",
                                   f"--stop-address={hi:#x}", str(NODE)])
    for line in out.splitlines():
        if b"(%rip)" not in line or b"lea " not in line:
            continue
        cols = line.split(b"\t")
        raw = bytes.fromhex(cols[1].decode())
        if len(raw) != 7 or raw[0] not in (0x48, 0x4c) or raw[1] != 0x8d or raw[2] & 0xc7 != 5:
            continue
        pc = int(cols[0].strip(b" :"), 16)
        dest = pc + 7 + struct.unpack_from("<i", raw, 3)[0]
        if dest != int(line.split(b"# ")[1].split()[0], 16):
            raise ValueError("RIP destination")
        yield pc, raw, dest, ((raw[0] & 4) << 1) | ((raw[2] >> 3) & 7)


def duplicate_call(pc, reg, tail):
    # LEA rdi/rsi, mov esi/edx,13, call rel32
    opcode = {7: 0xbe, 6: 0xba}.get(reg)
    if opcode and len(tail) >= 10 and tail[:6] == bytes((opcode, 13, 0, 0, 0, 0xe8)):
        return pc + 17 + struct.unpack_from("<i", tail, 6)[0]


def scan():
    data = NODE.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError("wrong node")
    secs = {s["name"]: s for s in sections(data)}
    loc = locations(data, secs)
    frames = sorted((f["start"], f["end"], f["fde"]) for f in eh_frame_records(data)[1])
    sites, results = {}, []
    for lo, hi in RANGES:
        rows = [[a, b, fde, [], [], []] for a, b, fde in frames if a < hi and lo < b]
        cursor = lo
        for a, b, *_ in rows:
            if not cursor <= a < b <= hi:
                raise ValueError("partial or overlapping FDE")
            cursor = b
        index = 0
        for pc, raw, dest, reg in rip_loads(lo, hi):
            while index < len(rows) and rows[index][1] <= pc:
                index += 1
            if index == len(rows) or pc < rows[index][0]:
                continue
            a, b, _, refs, strings, calls = rows[index]
            text = read(data, secs[".text"], pc, min(27, b - pc))
            if text[:7] != raw:
                raise ValueError("instruction outside FDE")
            if dest in loc:
                refs.append((pc, dest))
                sites[dest] = loc[dest]
            if read(data, secs[".rodata"], dest, 13) == b"duplicate key":
                callee = duplicate_call(pc, reg, text[7:])
                if callee:
                    calls.append((pc, dest, callee))
            n = stack_len(text[7:], reg)
            if n:
                value = read(data, secs[".rodata"], dest, n)
                if re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]{0,63}", value):
                    strings.append((pc, dest, value.decode("ascii")))
        sizes = Counter()
        counts = Counter()
        paths = Counter()
        fields = Counter()
        errors = Counter()
        for a, b, _, refs, strings, calls in rows:
            errors.update(t for _, _, t in calls)
            category = ("both" if strings else "location") if refs else ("slice" if strings else "neither")
            if calls:
                category = "error+" + category
            sizes[category] += b - a
            counts[category] += 1
            paths.update(loc[t][0] for _, t in refs)
            fields.update(s for _, _, s in strings)
        results.append(dict(lo=lo, hi=hi, gaps=hi-lo-sum(sizes.values()), fdes=counts,
                            sizes=sizes, location_paths=paths, slices=fields, errors=errors, rows=rows))
    return dict(target_sha256=SHA, locations=sites, ranges=results)


if __name__ == "__main__":
    result = scan()
    report = HERE / "records.json"
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
    if sys.argv[1:] == ["--write"]:
        report.write_text(encoded)
    elif report.read_text() != encoded:
        raise ValueError("replay differs")
    print(SHA, len(result["locations"]), "distinct Location slots")
    for r in result["ranges"]:
        print(hex(r["lo"]), len(r["rows"]), "FDEs", sum(r["sizes"].values()), "bytes",
              r["gaps"], "gap bytes", dict(r["fdes"]), dict(r["sizes"]))
        print(sum(r["location_paths"].values()), "Location references", r["location_paths"].most_common())
        print("duplicate key error calls", {hex(k): v for k, v in r["errors"].items()})
        print(sum(r["slices"].values()), "slices", len(r["slices"]), "distinct", r["slices"].most_common(8))
