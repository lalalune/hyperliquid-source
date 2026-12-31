"""MIT. Check the call graph actually reached from the startup symbol. Never link or run."""
import argparse
import hashlib
import io
import json
import mmap
import struct
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd()
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ("rustc +1.95.0 --edition 2021 --target x86_64-unknown-linux-gnu --crate-type bin "
         "-C opt-level=3 -C overflow-checks=yes -C codegen-units={} -C lto=thin --emit obj "
         "--out-dir").split()
# start VA -> (body size, header row, FDE VA, LSDA VA)
START, DROP, BOX, MAP = 0x2b7b640, 0x2ab8cc0, 0x2ac00e0, 0x2a03250
PARENT, CONFIG = 0x2ae41e0, 0x564cce0
OUTER = 0x2cde430
FRAMES = {
    OUTER: (10657, 39206, 0x11986ac, 0x277e50),
    START: (348, 37152, 0x11860d0, 0x26a218),
    DROP: (186, 36187, 0x1178140, 0x25ad70),
    BOX: (86, 36324, 0x1179d2c, 0x25bc00),
    MAP: (381, 35004, 0xd78e80, 0),
    PARENT: (11142, 36493, 0x117c49c, 0x25eac4),
    CONFIG: (598, 108212, 0x13676e0, 0x3bad44),
}
GOT = {
    "reserve": (0x64df480, 0x6355830), "release": (0x64df4a0, 0x635de30),
    "handle_error": (0x64df498, 0x141e264), "panic_in_cleanup": (0x64df4c0, 0x1680cab),
    "build": (0x64e1d08, 0x163a4b0), "augment": (0x64e73c0, 0x564d700),
    "parse": (0x64e1da8, 0x165de90), "select": (0x64e73c8, CONFIG),
    "memcpy": (0x64df508, "memcpy"), "personality": (0x64efa28, 0x5cad7b0),
    "command": (0x64ebcb0, 0x5654bf0), "missing": (0x64df830, 0x1680c10),
}
RESUME = 0x63f0a50


def check(value, message):
    if not value:
        raise ValueError(message)


def one(seq):
    item, = seq
    return item


def digest(data):
    return hashlib.sha256(data).hexdigest()


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def relative(data, off):
    return off + struct.unpack_from("<i", data, off)[0]


def rec(data, off):
    return data[off:off + 4 + u32(data, off)]


def reads(data, off, n):
    return data[off - 4096:off - 4096 + n]


def dynamic(data):
    elf = ELFFile(data)
    for name, delta in [(".text", 4096), (".plt", 4096), (".rodata", 0),
                        (".eh_frame", 0), (".gcc_except_table", 0), (".eh_frame_hdr", 0)]:
        sec = elf.get_section_by_name(name)
        check(sec["sh_addr"] - sec["sh_offset"] == delta, name)
    check(reads(data, RESUME, 2) == b"\xff\x25", "PLT resume")
    slot = relative(data, RESUME - 4096 + 2) + 4096 + 4
    want = dict(GOT.values())
    want[slot] = "_Unwind_Resume"
    found = {}
    names = elf.get_section_by_name(".dynsym")
    for section in [".rela.dyn", ".rela.plt"]:
        for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(section).data()):
            if p not in want:
                continue
            check(p not in found, "multiple dynamic writers")
            if isinstance(want[p], str):
                check(info & 0xffffffff == (7 if p == slot else 6) and a == 0, "dynamic kind")
                found[p] = names.get_symbol(info >> 32).name
            else:
                check(info == 8, "relative kind")
                found[p] = a
    check(found == want, "slot identities")
    return {hex(k): hex(v) if type(v) is int else v for k, v in found.items()}


def frame(data, va):
    n, index, f, ls = FRAMES[va]
    h = 0xb9ea40
    check(data[h:h+4] == b"\x01\x1b\x03\x3b" and index < u32(data, h+8), "header")
    pair = struct.unpack_from("<ii", data, h + 12 + index * 8)
    check(tuple(h + x for x in pair) == (va, f), "header binding")
    c = f + 4 - u32(data, f+4)
    check(relative(data, f + 8) == va and u32(data, f+12) == n, "extent")
    if ls:
        check(c == 0x103d604 and data[f+16] == 4 and relative(data, f+17) == ls, "LSDA")
        check(relative(data, c+19) == GOT["personality"][0], "personality slot")
    else:
        check(c == 0xca6ed8 and data[f+16] == 0, "no LSDA")
    return c, f, ls


def build(directory, units):
    args = [f.format(units) for f in FLAGS] + [directory, "startup.rs"]
    subprocess.run(args, cwd=PACKET, check=True)
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(directory).glob("*.o"))]


def rels(elf, section):
    symbols = elf.get_section_by_name(".symtab")
    result = {}
    for r in elf.get_section_by_name(".rela" + section).iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        offset = r["r_offset"]
        check(offset not in result and sym["st_value"] == 0, "ambiguous object relocation")
        result[offset] = (name, r["r_info_type"], r["r_addend"])
    return result


def resolve(objects, owner, name):
    if name.startswith(".text."):
        return owner, owner.get_section_by_name(name)
    return one((e, e.get_section(s["st_shndx"])) for e in objects
               for s in e.get_section_by_name(".symtab").iter_symbols()
               if s.name == name and s["st_shndx"] != "SHN_UNDEF"
               and s["st_info"]["bind"] == "STB_GLOBAL")


def same(left, right):
    return left[0] is right[0] and left[1].name == right[1].name


def graph(objects):
    root = resolve(objects, None, "startup")
    def edge(node, offset):
        e, sec = node
        name, kind, add = rels(e, sec.name)[offset]
        check((kind, add) == (4, -4), "direct edge")
        return resolve(objects, e, name)
    matched = edge(root, 265)
    check(same(matched, edge(root, 330)), "normal and unwind edges diverge")
    check("startup..Matches$" in matched[1].name, "wrong owner")
    return root, matched, edge(matched, 143), edge(matched, 13)


def compare(raw, target, fixes):
    check(len(raw) == len(target), "unequal extents")
    placed = bytearray(raw)
    mask = set()
    for off, value in fixes.items():
        field = set(range(off, off+4))
        check(off >= 0 and off+4 <= len(raw) and not field & mask, "overlap")
        mask.update(field)
        struct.pack_into("<i", placed, off, value)
    check(placed == target, "mismatch after binding")
    return {"source_hex": raw.hex(), "target_hex": target.hex(), "size": len(raw),
            "raw_equal": sum(a == b for a, b in zip(raw, target)),
            "placement_i32_le": fixes, "outside_fields": len(raw) - len(mask)}


def refuse(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("accepted a corrupt control")


def controls(raw, target, fixes):
    refuse(compare, raw[:-1], target, fixes)
    for i in range(len(raw)):
        bad = bytearray(target)
        bad[i] ^= 1
        refuse(compare, raw, bad, fixes)
    for i, value in fixes.items():
        refuse(compare, raw, target, {**fixes, i: value + 8})
    return {"shortened": 1, "one_bit_per_target_byte": len(raw), "redirected": len(fixes)}


def text(data, objects, nodes, va):
    e, sec = nodes[va]
    raw = sec.data()
    target = reads(data, va, FRAMES[va][0])
    rows, fixes = {}, {}
    for off, (name, kind, add) in rels(e, sec.name).items():
        check(raw[off:off+4] == bytes(4), "nonzero field")
        if kind == 4:
            check(add == -4 and raw[off-1] == 0xe8, "PLT32")
            if name == "_Unwind_Resume":
                dest = RESUME
            else:
                child = resolve(objects, e, name)
                dest = one(addr for addr, node in nodes.items() if same(node, child))
                check((va, off, dest) in [(START, 265, DROP), (START, 330, DROP),
                      (DROP, 13, MAP), (DROP, 51, DROP), (DROP, 143, BOX), (BOX, 32, DROP)],
                      "unexpected direct call")
        elif kind == 9:
            check(add == -4 and raw[off-2:off] in (b"\xff\x15", b"\xff\x25"), "GOTPCREL")
            key = one(k for k in GOT if name == k or (k in ("handle_error", "panic_in_cleanup")
                                                        and name.endswith(k)))
            dest = GOT[key][0]
        else:
            check(kind == 2 and va == START and "APP_NAME" in name, "PC32")
            check({37: -1, 46: -4}[off] == add, "literal addend")
            dest = 0x92a890
            check(e.get_section_by_name(name).data() == data[dest:dest+7] == b"hl-node", "literal")
        fixes[off] = dest + add - (va + off)
        rows[off] = [name, kind, add, hex(dest)]
    check(len(rows) == {START: 13, DROP: 10, BOX: 5, MAP: 4}[va], "field count")
    result = compare(raw, target, fixes)
    result.update(section=sec.name, operands=rows, controls=controls(raw, target, fixes))
    return result


def sites(lsda, va):
    def uleb():
        nonlocal pos
        value = 0
        for n in range(10):
            byte = lsda[pos]
            pos += 1
            value |= (byte & 127) << (7*n)
            if byte < 128:
                return value
        raise ValueError("oversized LEB")
    check(lsda[:2] in (b"\xff\x9b", b"\xff\xff"), "LSDA encoding")
    pos = 2
    if lsda[1] == 0x9b:
        uleb()
    check(lsda[pos] == 1, "site encoding")
    pos += 1
    size = uleb()
    end = pos + size
    rows = []
    while pos < end:
        a, n, pad, action = (uleb() for _ in range(4))
        check(a + n <= FRAMES[va][0] and pad < FRAMES[va][0], "LSDA extent")
        rows.append([va+a, va+a+n, va+pad if pad else 0, action])
    check(pos == end, "incomplete LSDA")
    return rows


def metadata(data, node, va, next_lsda):
    e, sec = node
    c, f, ls = frame(data, va)
    eh = e.get_section_by_name(".eh_frame").data()
    records = rels(e, ".eh_frame")
    obj = one(off for off, r in records.items() if r == (sec.name, 2, 0)) - 8
    oc = obj + 4 - u32(eh, obj + 4)
    pointers = {4: f + 4 - c, 8: va - (f + 8)}
    personality = {}
    lsda = None
    if ls:
        check(records[oc+19] == ("DW.ref.rust_eh_personality", 2, 0), "personality reference")
        check(rels(e, ".data.DW.ref.rust_eh_personality") == {0: ("rust_eh_personality", 1, 0)},
              "personality writer")
        personality[19] = GOT["personality"][0] - (c + 19)
        pointers[17] = ls - (f + 17)
        key = sec.name.replace(".text.", ".gcc_except_table.", 1)
        check(records[obj+17] == (key, 2, 0), "LSDA reference")
        original = data[ls:next_lsda[ls]]
        rebuilt = e.get_section_by_name(key).data()
        lsda = compare(rebuilt, original, {})
        lsda.update(va=hex(ls), sites=sites(original, va), controls=controls(rebuilt, original, {}))
    cie = compare(rec(eh, oc), rec(data, c), personality)
    fde = compare(rec(eh, obj), rec(data, f), pointers)
    cie["controls"] = controls(rec(eh, oc), rec(data, c), personality)
    fde["controls"] = controls(rec(eh, obj), rec(data, f), pointers)
    return {"cie": hex(c), "fde_va": hex(f), "fde": fde, "lsda": lsda}, cie


def trace(data):
    # This cross-check uses the actual LSDA call-site intervals in the two callers.
    expected = {
        OUTER: [(0x2cde533, 0x2ce072b, 0)],
        PARENT: [(0x2ae437a, 0x2ae6680, 0), (0x2ae4385, 0x2ae6974, 0), (0x2ae6689, 0x2ae6693, 1)],
        START: [(0x2b7b73f, 0x2b7b783, 0), (0x2b7b748, 0, 0), (0x2b7b789, 0x2b7b796, 1)],
        CONFIG: [(0x564ce57, 0x564cf0d, 0), (0x564cef7, 0x564cf0d, 0)],
    }
    bindings = {}
    for va, calls in expected.items():
        _, _, ls = frame(data, va)
        rows = sites(data[ls:ls+1024], va)
        for pc, pad, action in calls:
            matched = one(row for row in rows if row[0] <= pc < row[1])
            check(matched[2:] == [pad, action], "landing pad")
            bindings[hex(pc)] = matched
    for pc, dest in [(0x2ae437a, 0x64e73c8), (0x564ce57, 0x64ebcb0), (0x564cef7, 0x64df830),
                     (0x564cf25, 0x64df4a0), (0x2ae6693, 0x64df4c0)]:
        check(reads(data, pc, 2) == b"\xff\x15" and relative(data, pc - 4096+2) + 4100 == dest,
              "indirect call")
    for pc, dest in [(0x2cde533, START), (0x2ce0743, RESUME),
                     (0x2ae4385, DROP), (0x2ae6689, DROP), (0x2ae698c, RESUME),
                     (0x2ae6cdc, RESUME), (0x564cf31, RESUME), (0x2ae668e, 0x2ae6cc8)]:
        opcode = 0xe9 if pc == 0x2ae668e else 0xe8
        check(reads(data, pc, 1)[0] == opcode and relative(data, pc - 4096+1) + 4100 == dest,
              "relative transfer")
    writes = {
        0x2ce072e: "6641c78518020000000041c6851a02000002",
        0x2ae6978: "66c783180200000000c6831a02000002",
        0x2ae6cc8: "66c783180200000000c6831a02000002",
    }
    for addr, encoded in writes.items():
        check(reads(data, addr, len(encoded)//2).hex() == encoded, "cleanup state writes")
    windows = [(0x2cde495, 0x2cde4a7), (0x2cde52b, 0x2cde564), (0x2ce072b, 0x2ce0748),
               (0x2ae41f1, 0x2ae420b), (0x2ae42fb, 0x2ae438a), (0x2ae6680, 0x2ae6699), (0x2ae6974, 0x2ae6991),
               (0x2ae6cc8, 0x2ae6ce1), (0x564ce4d, 0x564ce68), (0x564cef0, 0x564cf36)]
    return {"sites": bindings, "instructions": {hex(a): reads(data, a, b-a).hex() for a, b in windows}}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--scratch", type=Path, default=ROOT / "work")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    old = ROOT / "research/work-items/RE-012-node115-cli-structopt-derive/records.json"
    check(digest(old.read_bytes()) == "d1fb0d645dd6810133ddfdd4d9d8e2c017bef309b42d9a645c1df369b9a3ac02",
          "prior record changed")
    prior = one(r for r in json.loads(old.read_bytes())["records"] if r["start"] == START)
    missing = [(r["offset"], r["target"]) for r in prior["relocations"] if r["result"] == "code-unmatched"]
    check(missing == [(265, DROP), (330, DROP)], "prior unresolved edges")
    out = {"target_sha256": DIGEST, "probe_sha256": digest((PACKET / "startup.rs").read_bytes()),
           "prior_unmatched": missing, "frames": {}, "cies": {}}
    ls_starts = {v[3]: 1 << 32 for v in FRAMES.values() if v[3]}
    with (ROOT / "work/index/node-115-fde.tsv").open() as f:
        next(f)
        for line in f:
            field = line.split("\t")[6]
            if field:
                address = int(field, 16)
                for start in ls_starts:
                    if start < address < ls_starts[start]:
                        ls_starts[start] = address
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        check(digest(data) == DIGEST, "wrong target")
        print("RE-001-i3929-pair23-A-startup-cleanup node115", DIGEST, flush=True)
        print("probe sha256", out["probe_sha256"], flush=True)
        out["dynamic"] = dynamic(data)
        out["trace"] = trace(data)
        with tempfile.TemporaryDirectory(dir=args.scratch.resolve()) as tmp:
            objects = build(tmp, 4)
            nodes = dict(zip((START, DROP, BOX, MAP), graph(objects), strict=True))
            for va, node in nodes.items():
                code = text(data, objects, nodes, va)
                record, cie = metadata(data, node, va, ls_starts)
                check(out["cies"].setdefault(record["cie"], cie) == cie, "inconsistent shared CIE")
                record["text"] = code
                out["frames"][hex(va)] = record
                fde = record["fde"]
                print(hex(va), "text raw", code["raw_equal"], "/", code["size"],
                      "fields", len(code["operands"]), "FDE raw", fde["raw_equal"], "/", fde["size"],
                      "LSDA raw", (record["lsda"] or {}).get("raw_equal", 0), flush=True)
        with tempfile.TemporaryDirectory(dir=args.scratch.resolve()) as tmp:
            # A different codegen split emits an equal-length *unused* global; follow the call.
            other = build(tmp, 16)
            caller, reached, _, _ = graph(other)
            reached_body = reached[1].data()
            check(len(reached_body) == 181, "negative control changed")
            text(data, other, {START: caller, DROP: reached}, START)
            refuse(compare, reached_body, reads(data, DROP, 186), {})
            unused = one((e, sec) for e in other for sec in e.iter_sections()
                         if sec.name.startswith(".text.") and "startup..Matches$" in sec.name
                         and sec["sh_size"] == 186)
            unused_nodes = {DROP: unused}
            for off, dest in [(143, BOX), (13, MAP)]:
                name = rels(unused[0], unused[1].name)[off][0]
                unused_nodes[dest] = resolve(other, unused[0], name)
            text(data, other, unused_nodes, DROP)
            out["control16"] = {"unreached_by_wrapper": unused[1].name, "wrapper": caller[1].name, "reached": reached[1].name,
                                "size": len(reached_body), "source_hex": reached_body.hex()}
            print("16 CGU control: matching wrapper reaches", len(reached_body), "bytes; expected 186, rejected", flush=True)
    encoded = (json.dumps(out, indent=2, sort_keys=True) + "\n").encode()
    result = PACKET / "records.json"
    if args.write:
        result.write_bytes(encoded)
    check(result.read_bytes() == encoded, "stored comparison differs")
    print("records sha256", digest(encoded), flush=True)


if __name__ == "__main__":
    main()
