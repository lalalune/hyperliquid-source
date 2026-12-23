"""MIT. Offline object comparison. Run from the repository root."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
WORK = Path("work/i3922-pair-a").resolve()
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, SIZE, POLL = 0x16bff00, 158, 0x2e3cb60
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(test, reason):
    if not test:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(b, pos):
    return struct.unpack_from("<i", b, pos)[0]


def sections(b):
    check(b[:6] == b"\x7fELF\x02\x01" and b[18:20] == b">\0", "ELF64 x86-64")
    base, = struct.unpack_from("<Q", b, 40)
    step, count, names = struct.unpack_from("<HHH", b, 58)
    rows = [struct.unpack_from("<I20xQQ", b, base + i*step) for i in range(count)]
    tab = rows[names][1]
    return {b[tab+k:b.find(b"\0", tab+k)].decode(): (off, size)
            for k, off, size in rows}


def part(b, sec, name):
    off, size = sec[name]
    return b[off:off+size]


def relocations(b, sec, name, table, strings):
    sym = part(b, sec, table)
    strings = part(b, sec, strings)
    for off, info, add in struct.iter_unpack("<QQq", part(b, sec, ".rela"+name)):
        i = (info >> 32)*24
        k = i32(sym, i)
        label = strings[k:strings.index(b"\0", k)].decode()
        if not label and i:
            label = list(sec)[int.from_bytes(sym[i+6:i+8], "little")]
        yield off, info & 0xffffffff, add, label


def build(folder, unhinted=False):
    path = folder / "response.o"
    args = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-O",
            "-Ccodegen-units=1", "-Coverflow-checks=yes", "--emit=obj"]
    if unhinted:
        args += ["--cfg", "unhinted"]
    subprocess.run([*args, HERE/"response.rs", "-o", path], check=True)
    b = path.read_bytes()
    sec = sections(b)
    code = part(b, sec, ".text.copy_json")
    syms = struct.iter_unpack("<IBBHQQ", part(b, sec, ".symtab"))
    tab = part(b, sec, ".strtab")
    symbols = [(list(sec)[j], val, n) for k, typ, _, j, val, n in syms
               if typ == 18 and tab[k:tab.index(b"\0", k)] == b"copy_json"]
    check(symbols == [(".text.copy_json", 0, SIZE)] and len(code) == SIZE, "symbol")
    rel = list(relocations(b, sec, ".text.copy_json", ".symtab", ".strtab"))
    eh = part(b, sec, ".eh_frame")
    fr = list(relocations(b, sec, ".eh_frame", ".symtab", ".strtab"))
    pc, = [o for o, kind, add, sym in fr if (kind, add, sym) == (2, 0, ".text.copy_json")]
    check((pc+9, 2, 0, ".gcc_except_table.copy_json") in fr, "LSDA reference")
    check(i32(eh, pc+4) == SIZE and eh[pc+8] == 4, "object FDE")
    return (code, rel, part(b, sec, ".gcc_except_table.copy_json"),
            eh[pc+13:pc-4+i32(eh, pc-8)], sha(b))


def registry():
    # One shard at a time. Only the four named destination records survive.
    index = json.loads(Path("research/byte-windows.json").read_bytes())
    check(index["targets"]["node115"]["sha256"] == SHA, "registry digest")
    wanted = {"node115-i3919-jsonrpsee-into-json-2f1cd60": "into_json",
              "node115-std-141e264": "handle_error",
              "node115-native-w3-tls-0315": "_rjem_malloc",
              "node115-native-w3-tls-0320": "_rjem_sdallocx"}
    found = {}
    for path in [None] + index["shards"]:
        for row in (json.loads(Path(path).read_bytes()) if path else index)["windows"]:
            if row["target"] != "node115":
                continue
            a, b = row["start"], row["end"]
            check(a >= VA+SIZE or b <= VA, "registered overlap: "+row["id"])
            if row["id"] in wanted:
                name = wanted[row["id"]]
                check(name in row["label"] and name not in found, "callee role")
                check(sha(text(a, b-a)) == row["target_body_sha256"], name)
                found[name] = dict(id=row["id"], entry=a, end=b, sha256=row["target_body_sha256"])
    check(len(found) == 4, "missing helper")
    return found


def text(a, n):
    off, size = SEC[".text"]
    check(off+4096 <= a and a+n <= off+4096+size, "text bounds")
    return ELF[a-4096:a-4096+n]


def frame(a, n):
    h = part(ELF, SEC, ".eh_frame_hdr")
    base = SEC[".eh_frame_hdr"][0]
    check(h[:4] == bytes.fromhex("011b033b") and len(h) == 12+8*i32(h, 8), "header")
    p, = [base+y for x, y in struct.iter_unpack("<ii", h[12:]) if x+base == a]
    cie = p+4-i32(ELF, p+4)
    check(ELF[cie+8:cie+14] == b"\x01zPLR\0" and ELF[cie+23:cie+25] == b"\x1b\x1b", "CIE")
    check(p+8+i32(ELF, p+8) == a and i32(ELF, p+12) == n and ELF[p+16] == 4, "FDE")
    return p, p+17+i32(ELF, p+17), ELF[p+21:p+4+i32(ELF, p)]


def decode(body, addr):
    ins = list(MD.disasm_lite(body, addr))
    check(sum(i[1] for i in ins) == len(body), "incomplete decode")
    return ins


def resolve(helpers):
    got, size = SEC[".got"]
    relative = {}
    for name in (".dyn", ".plt"):
        for off, kind, add, sym in relocations(ELF, SEC, name, ".dynsym", ".dynstr"):
            if kind == 8 and not sym and got+8192 <= off < got+8192+size:
                relative.setdefault(add, []).append(off)
            if (kind, sym, add) == (6, "memcpy", 0):
                helpers[sym] = dict(slot=off, kind="GLOB_DAT")
            if (kind, sym, add) == (7, "_Unwind_Resume", 0):
                start, n = SEC[".plt"]
                stub, = [i+4096 for i in range(start, start+n, 16)
                         if ELF[i:i+2] == b"\xff\x25" and i+4096+6+i32(ELF, i+2) == off]
                helpers[sym] = dict(slot=stub, jump_slot=off, kind="JUMP_SLOT")
    for entry in helpers.values():
        if "entry" in entry:
            entry["slot"], = relative[entry["entry"]]
    slot, = relative[VA]
    return slot


def callers(slot):
    blob = text(POLL, 8611)
    ins = decode(blob, POLL)
    for pc, literal in [(0x2e3d5e7, b"Parse error"), (0x2e3d8f4, b"Invalid request")]:
        addr = pc+7+i32(blob, pc-POLL+3)
        check(text(pc, 3) == bytes.fromhex("488d05") and ELF[addr:addr+len(literal)] == literal,
              "error literal")
    rows = []
    for j, (a, z, k, op) in enumerate(ins):
        if k == "call" and z == 6 and text(a, 2) == b"\xff\x15" and a+z+i32(blob, a-POLL+2) == slot:
            rows.append(dict(pc=hex(a), setup=ins[j-2:j], raw=text(ins[j-2][0], a+z-ins[j-2][0]).hex()))
    check([r["pc"] for r in rows] == ["0x2e3d638", "0x2e3d8c3", "0x2e3d942", "0x2e3ea39", "0x2e3eb1e"], "poll xrefs")
    return rows


def place(code, rel, helpers):
    check(len(code) == SIZE and len(rel) == 7, "extent or field count")
    calls = {a+z-4: z for a, z, k, op in decode(code, 0) if k == "call"}
    check(sorted(calls) == [r[0] for r in rel], "call coverage")
    out = bytearray(code)
    for off, kind, add, sym in rel:
        check(add == -4 and (kind, calls[off]) in [(9, 6), (4, 5)], "relocation")
        check(code[off-2:off] == b"\xff\x15" if kind == 9 else code[off-1] == 0xe8, "opcode")
        check(i32(code, off) == 0 and (kind == 4) == (sym == "_Unwind_Resume"), "operand")
        struct.pack_into("<i", out, off, helpers[sym]["slot"]+add-(VA+off))
    return bytes(out)


def peers(code, fields):
    h = part(ELF, SEC, ".eh_frame_hdr")
    base = SEC[".eh_frame_hdr"][0]
    candidates = []
    for x, y in struct.iter_unpack("<ii", h[12:]):
        p = base+y
        if i32(ELF, p+12) == SIZE:
            check(p+8+i32(ELF, p+8) == base+x, "peer FDE")
            candidates.append(base+x)
    hits = [a for a in candidates if all(i in fields or v == code[i]
            for i, v in enumerate(text(a, SIZE)))]
    check(hits == [VA], "non-unique body")
    print("unique outside fields among", len(candidates), "same-length indexed FDEs")
    return len(candidates)


def verify():
    check(sha(ELF) == SHA, "node digest")
    check(SEC[".text"] == (0x1418300, 83719936), "text section")
    print(HERE.name, SHA)
    print("python", sys.version.split()[0], "capstone", capstone.__version__,
          subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    helpers = registry()
    slot = resolve(helpers)
    xrefs = callers(slot)
    poll_fde = frame(POLL, 8611)[0]
    fde, lsda, cfa = frame(VA, SIZE)
    print("registry overlap=0 poll", hex(POLL), "slot", hex(slot), "calls", len(xrefs))
    builds = []
    for control in (False, False, True):
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            builds.append(build(Path(tmp), control))
    check(builds[0] == builds[1], "repeat build")
    code, rel, table, cfi, obj_sha = builds[0]
    linked = place(code, rel, helpers)
    target = text(VA, SIZE)
    exception = ELF[lsda:lsda+len(table)]
    def matches(image, lsda_bytes, built=linked):
        return (image == built and len(lsda_bytes) == 20 and lsda_bytes == exception
                and cfi == cfa+b"\0"*4)

    check(matches(target, table), "placement or unwind")
    check(not matches(target[:-1], table), "short extent")
    damaged = bytearray(table)
    damaged[10] ^= 1  # Change the low byte of the landing pad offset.
    check(not matches(target, damaged), "changed landing pad")
    fields = {i for off, *_ in rel for i in range(off, off+4)}
    peer_count = peers(code, fields)
    diff = [i for i in range(SIZE) if target[i] != code[i]]
    check(set(diff) <= fields, "unmasked mismatch")
    bad, bad_rel, bad_table, _, _ = builds[2]
    control = place(bad, bad_rel, helpers)
    outside = [i for i in range(SIZE) if control[i] != target[i]
               and all(not off <= i < off+4 for off, *_ in bad_rel)]
    check(outside and bad_table != exception, "unhinted control")
    for off in range(SIZE):
        mutant = bytearray(target)
        mutant[off] ^= 1
        check(not matches(mutant, table), "accepted byte change")
    for i in range(len(rel)):
        try:
            place(code, rel[:i]+rel[i+1:], helpers)
        except ValueError:
            continue
        raise ValueError("missing field accepted")
    swapped = dict(helpers, into_json=helpers["_rjem_malloc"], _rjem_malloc=helpers["into_json"])
    check(not matches(target, table, place(code, rel, swapped)), "swapped bindings")
    print("FDE", hex(fde), hex(VA), hex(VA+SIZE), "builds=2 identical", obj_sha)
    print("raw", SIZE-len(diff), "/", SIZE, "outside", SIZE-len(fields), "/", SIZE-len(fields),
          "placed", SIZE, "/", SIZE, "RELA", len(rel), "LSDA", len(table))
    print("rejected: truncated body, changed LSDA landing pad")
    print("rejected: 158 single-byte changes, 7 omitted fields, swapped helpers, unhinted build",
          len(outside), "outside its fields")
    return code, dict(target_sha256=SHA, source_sha256=sha((HERE/"response.rs").read_bytes()),
        object_sha256=obj_sha, start=VA, end=VA+SIZE, fde=fde, poll_fde=poll_fde, poll_slot=slot,
        xrefs=xrefs, target_hex=target.hex(), target_body_sha256=sha(target), source_body_sha256=sha(code),
        raw_differences=diff, relocations=[dict(offset=o, kind=k, addend=a, symbol=s, width=4)
            for o, k, a, s in rel], bindings=helpers, disassembly=decode(target, VA),
        lsda_va=lsda, lsda_hex=table.hex(), target_cfi=cfa.hex(), object_cfi=cfi.hex(),
        metrics=dict(equal_length_fdes=peer_count, matching_fdes=1, windows=1, raw_equal_windows=0, qualified_only=1, unmatched=0, bytes=SIZE,
                     raw_equal=SIZE-len(diff), masked=len(fields), placed_equal=SIZE),
        unhinted=dict(code=bad.hex(), relocations=bad_rel, outside_mismatches=outside, lsda=bad_table.hex()))


if __name__ == "__main__":
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(WORK)
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as ELF:
        SEC = sections(ELF)
        body, records = verify()
    for name, data in [("body.bin", body), ("records.json", (json.dumps(records, indent=2)+"\n").encode())]:
        path = HERE/name
        if sys.argv[1:] == ["--record"]:
            path.write_bytes(data)
        check(path.read_bytes() == data, name)
    print("PASS body.bin records.json")
