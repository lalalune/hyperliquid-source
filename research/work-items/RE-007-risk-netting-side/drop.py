"""Bind the checked arithmetic failures in netting-side to their exact drop copy."""
from io import BytesIO
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

P = Path("research/work-items/RE-007-risk-netting-side")
sys.path.insert(0, str(P))
from verify_side import A, SITES, decode, elf, need, uw
from elftools.elf.elffile import ELFFile

MODEL = P.parent / "RE-001-i3925-vaults-error-drop"
copies = runpy.run_path(str(P.parent / "RE-010-node115-error-drop-copies/verify.py"))
OUT, IO, INNER = 0x46ec470, 0x46ec7e0, 0x46ee730
BASE = 0x7d860c
SIZES = {OUT: 842, IO: 209, INNER: 226}
TABLES = {32: (0, 156), 83: (624, 26), 367: (872, 7), 429: (728, 36)}
RUST = ["rustc", "+1.95.0", "--crate-type=staticlib", "-Awarnings", "-O", "--edition=2021",
        "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]


def source():
    s = (P / "side.rs").read_text().split("#[cfg(test)]")[0]
    s = s.replace("../../../research/work-items", str(P.parent.resolve()))
    s = s[:s.index("#[repr(C)]\nstruct Failure")] + f"""#[path="{MODEL.resolve()}/src/lib.rs"]
mod errors;
use errors::Error;
""" + s[s.index("#[cfg(not(test))]"):]
    s = s.replace("    fn discard(err: &mut Failure);", "")
    declarations = s[:s.index("macro_rules! arithmetic")]
    product = s[s.index("#[inline(always)]\nfn product"):s.index("// Object-only ABI")]
    return declarations + product + Path(__file__).with_name("scoped.rs").read_text()


def build(root, deps, control=False):
    root.mkdir()
    src = root / "side.rs"
    src.write_text(source())
    subprocess.run(RUST + deps + (["--cfg", "control"] if control else []) +
                   [src, "--out-dir", root], check=True)
    lib = root / "libside.a"
    units = []
    for name in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if name.startswith("side.side."):
            b = subprocess.check_output(["ar", "p", lib, name])
            if "side" in elf.functions(b):
                units.append(b)
    unit, = units
    return unit


def roles(obj):
    funcs = elf.functions(obj)
    body, fields = funcs["side"]
    need(len(body) == 788 and len(fields) == 26, "caller")
    drop, = [r for (_, dest, _), r in zip(sorted(SITES), fields, strict=True) if dest == OUT]
    need((drop["kind"], drop["addend"], drop["offset"]) == (4, -4, 661), "direct drop")
    outer = drop["symbol"].removeprefix(".text.")
    need("drop_in_place$LT$side..errors..Error$GT$" in outer, "local Error")
    refs = {r["offset"]: r for r in funcs[outer][1]}
    names = {OUT: outer, IO: refs[309]["symbol"].removeprefix(".text."),
             INNER: refs[498]["symbol"].removeprefix(".text.")}
    need("std..io..error..Error" in names[IO] and "errors..tm..T" in names[INNER], "nested")
    return {a: (n, *funcs[n]) for a, n in names.items()} | {A: ("side", body, fields)}


def caller(t, rows):
    _, code, refs = rows[A]
    raw = t.read(A, t.fde_extent(A))
    need(len(raw) == 783, "caller FDE")
    tgt = decode(raw)
    src = {i.address + i.size - 4: i for i in decode(code).values()}
    for (pc, dest, marker), r in zip(sorted(SITES), refs, strict=True):
        x, y = src[r["offset"]], tgt[pc]
        marker = rows[OUT][0] if dest == OUT else marker
        need(x.mnemonic == y.mnemonic and marker in r["symbol"], marker)
        need(r["width"] == 4 and x.bytes[-4:] == bytes(4), "field")
        need(r["kind"] == (4 if dest == OUT else 9 if x.mnemonic == "call" else 2), "kind")
        need(r["addend"] == (116 if dest == 0x64fdaf8 else -4), "addend")
        need(A + pc + y.size + struct.unpack("<i", y.bytes[-4:])[0] == dest, "target field")
    print(hex(A), len(code), len(raw), "26 roles, source CALL +660 target CALL +649")
    print("object", code.hex())
    print("target", raw.hex())
    edges = []
    for ins, sites, count in [
        (decode(code), [166, 187, 317, 331, 374, 379, 402, 419], 179),
        (tgt, [165, 186, 311, 322, 449, 347, 369, 386], 181)
    ]:
        need(len(ins) == count and ins[10].op_str == "rsp, 0x1c8", "caller shape")
        need([p for p, i in ins.items() if i.mnemonic in ("jo", "jno")] == sorted(sites), "overflow")
        paths = []
        for pc in sites:
            i = ins[pc]
            at = i.operands[0].imm if i.mnemonic == "jo" else ins[pc+i.size].operands[0].imm
            paths.append((pc, at, ins[at].mnemonic, ins[at].op_str))
        edges.append(paths)
    edges = list(zip(*edges))
    for x, y in edges:
        print("overflow", x, y)
    for ix, tag in [(1, 196), (2, 196), (3, 195), (5, 195)]:
        for edge, ins, end in zip(edges[ix], (decode(code), tgt), (660, 649)):
            i = ins[edge[1]]
            need(i.mnemonic == "mov" and i.op_str.endswith(hex(tag)), "tag")
            slot = i.op_str.split("ptr ")[1].split(",")[0]
            i = ins[i.address+i.size]
            if i.mnemonic == "jmp":
                i = ins[i.operands[0].imm]
            need((i.mnemonic, i.op_str) == ("lea", "rdi, "+slot), "slot")
            i = ins[i.address+i.size]
            if i.mnemonic == "jmp":
                i = ins[i.operands[0].imm]
            need(i.address == end and i.bytes[0] == 0xe8, "shared release")
            jump = ins[end+5]
            need(jump.mnemonic == "jmp" and ins[jump.operands[0].imm].op_str == "al, 2", "reject")
    table = elf.rodata(t, BASE, 156*4)
    for tag, expected in [(194, 0x46ec5a9), (195, 0x46ec62a), (196, 0x46ec62a)]:
        at = (tag-61)*4
        label = BASE + struct.unpack_from("<i", table, at)[0]
        need(label == expected, "dispatch")
        print("tag", tag, hex(BASE+at), table[at:at+4].hex(), hex(label))
    need(t.read(0x46ec62a, 6) == bytes.fromhex("5b415e415fc3"), "pop and return")
    print("four errors reach release then return tag 2")


def external(t):
    e = ELFFile(BytesIO(t.blob))
    got = e.get_section_by_name(".got")
    free = 0x64df4a0
    need(got["sh_addr"] <= free < got["sh_addr"]+got["sh_size"], "free slot")
    sec = t.secs[".rela.dyn"]
    entry, = [(k, v) for a, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"]))
              if a == free]
    need(entry == (8, 0x635de30), "sdallocx RELATIVE")
    pc = 0x63f0a50
    jmp = elf.rodata(t, pc, 6)
    slot = pc + 6 + struct.unpack_from("<i", jmp, 2)[0]
    need(jmp[:2] == b"\xff\x25" and slot == 0x64ee178, "resume PLT")
    plt = e.get_section_by_name(".rela.plt")
    r, = [row for row in plt.iter_relocations() if row["r_offset"] == slot]
    name = e.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name
    need(r["r_info_type"] == 7 and name == "_Unwind_Resume", "resume slot")
    print("sdallocx RELATIVE", hex(free), hex(entry[1]), name, hex(pc), hex(slot))


def compare(t, node, data, rows):
    external(t)
    obj = uw.Object(data)
    table_obj = copies["last"].Object(data)
    names = {".text." + rows[a][0]: (a, 4) for a in (IO, INNER)}
    names.update({"_rjem_sdallocx": (0x64df4a0, 9), "_Unwind_Resume": (0x63f0a50, 4)})
    for a, (sym, code, refs) in rows.items():
        (_, sec, off, size), = [f for f in obj.functions() if sym in f[0]]
        f, g = obj.frame(sec, off), node.frame(a)
        need(f["range"] == size == len(code) and g["range"] == t.fde_extent(a), "extent")
        if a == A:
            need(f["cie"] == g["cie"] and f["cfa"] != g["cfa"], "caller frame")
            print("caller CFA", f["cfa"].hex(), g["cfa"].hex())
            continue
        need(len(code) == SIZES[a] == t.fde_extent(a), "size")
        for key in ("cie", "personality", "cfa", "lsda", "types", "sites", "filters"):
            need(f[key] == g[key], key)
        raw = t.read(a, len(code))
        result = elf.bp.compare(code, raw, elf.strip(refs))
        need(result["relocation_qualified"], "code")
        print(hex(a), len(code), "raw", result["raw_equal_bytes"], "fields", len(refs),
              "CIE/CFI/LSDA equal", hex(g["fde"]))
        print("object", code.hex())
        print("target", raw.hex())
        placed = bytearray(code)
        for r in refs:
            p, s, add = r["offset"], r["symbol"], r["addend"]
            need(r["width"] == 4 and not any(code[p:p+4]), "RELA")
            if a == OUT and p in TABLES:
                first, count = TABLES[p]
                need(s == ".rodata." + sym and add == first-4 and r["kind"] == 2, "table")
                labels = copies["table"](table_obj, ".text." + sym, s, first, first+4*count)
                cells = struct.unpack(f"<{count}i", elf.rodata(t, BASE+first, count*4))
                need(labels == [BASE+first+c-OUT for c in cells], "case labels")
                need(all(0 <= x < len(code) for x in labels), "case extent")
                dest = BASE
            else:
                dest, kind = names[s]
                need(add == -4 and r["kind"] == kind, "call")
            print("field", p, r["kind"], add, hex(dest+add+4))
            struct.pack_into("<i", placed, p, dest+add-a-p)
        need(placed == raw, "placement")
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            masked = elf.bp.compare(code, bytes(bad), elf.strip(refs))
            in_field = any(r["offset"] <= i < r["offset"] + 4 for r in refs)
            need(masked["relocation_qualified"] == in_field and placed != bad, "byte edit")
        for delta in (-1, 1):
            need(placed != t.read(a+delta, len(raw)), "shift")


def main():
    t = elf.Target()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    root = Path("work/netting-side-error")
    cmd = ["cargo", "+1.95.0", "build", "-j", "4", "--locked", "--offline", "--release",
           "--manifest-path", str(MODEL/"Cargo.toml"), "--target-dir", str(root)]
    print(*cmd)
    subprocess.run(cmd, check=True)
    d = root/"release/deps"
    deps = ["-L", "dependency=" + str(d)]
    for name in ("anyhow", "bytes", "rmp_serde", "serde_json", "tikv_jemallocator"):
        lib, = d.glob(f"lib{name}-*.rlib")
        deps += ["--extern", name+"="+str(lib)]
    print("twice and --cfg control", *RUST)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        first = build(Path(tmp)/"a", deps)
        rows = roles(first)
        need(rows == roles(build(Path(tmp)/"b", deps)), "rebuild")
        neg = roles(build(Path(tmp)/"c", deps, True))
    caller(t, rows)
    compare(t, uw.load_target(), first, rows)
    print("225 case labels equal, 1277 byte edits and six shifts rejected")
    need(rows[A][1] == neg[A][1], "negative control caller changed")
    _, code, refs = neg[OUT]
    result = elf.bp.compare(code, t.read(OUT, 842), elf.strip(refs))
    need(result["non_relocation_difference_offsets"] == [300, 301, 381, 382, 449], "control")
    print("without local io_cleanup", result["non_relocation_difference_offsets"])


if __name__ == "__main__":
    main()
