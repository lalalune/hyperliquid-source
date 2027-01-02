"""MIT. Static #115 summary placement and shortfall regression. Run from root."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x448b800
HELPERS = {
    "margin_resolver7resolve": 0x3c43150,
    "position_summary11maintenance": 0x38b54b0,
    "position_summary8backstop": 0x38b5300,
    "option13unwrap_failed": 0x1680c10,
    "book5event": 0x4524e40,
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, message):
    if not ok:
        raise ValueError(message)


def build(out):
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2",
               CARGO_TARGET_DIR=str(out), RUSTFLAGS="")
    manifest = "src/node115-risk-initial-shortfall/Cargo.toml"

    def cargo(command, *args):
        run = subprocess.run(["cargo", "+1.95.0", command, "--offline", "--locked",
                        "--manifest-path", manifest, *args], env=env, check=True, stdout=subprocess.PIPE, text=True)
        for line in sorted(run.stdout.splitlines()):
            if line.startswith("test ") and " ... " in line:
                print(line)

    cargo("test", "-p", "book", "-p", "margin", "-p", "rows")
    cargo("rustc", "-p", "book", "--profile", "dev", "--lib", "--",
          "-Copt-level=3", "-Cdebuginfo=0", "-Ccodegen-units=1",
          "-Cdebug-assertions=no", "-Coverflow-checks=yes", "--emit=obj")
    obj, = sorted((out / "debug/deps").glob("book-*.o"))
    env["RUSTFLAGS"] = "-Csymbol-mangling-version=v0 -Csave-temps"
    cargo("build", "--release", "--bin", "risk_initial_shortfall")
    bodies = []
    for path in sorted((out / "release/deps").glob("risk_initial_shortfall-*.margin-*.rcgu.o.rcgu.o")):
        with path.open("rb") as f:
            for sec in ELFFile(f).iter_sections():
                if sec.name.startswith(".text.") and "initial_shortfall" in sec.name:
                    bodies.append(sec.data())
    old = (HERE.parent / "RE-007-i3916-risk-initial-shortfall/bodies.bin").read_bytes()
    check(len(old) == 898 and bodies == [old], "shortfall regression")
    print("release linked, shortfall unplaced unchanged", hashlib.sha256(old).hexdigest())
    return ELFFile(io.BytesIO(obj.read_bytes()))


def relocs(obj, section):
    symbols = obj.get_section_by_name(".symtab")
    for r in obj.get_section_by_name(".rela" + section).iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], name, r["r_addend"]


def rip(ins):
    mem, = [op.mem for op in ins.operands if op.type == cs.x86.X86_OP_MEM
            and op.mem.base == cs.x86.X86_REG_RIP]
    return ins.address + ins.size + mem.disp


def compare(obj):
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(raw).hexdigest() == SHA, "node digest")
    print("node115", SHA, "capstone", cs.__version__)
    elf = ELFFile(io.BytesIO(raw))
    ends = {f["start"]: f["end"] for f in fde_extents(raw)[1]}
    text = elf.get_section_by_name(".text")

    def body(va):
        start = text["sh_offset"] + va - text["sh_addr"]
        return raw[start:start + ends[va] - va]

    def decode(va):
        code = body(va)
        ins = {i.address: i for i in MD.disasm(code, va)}
        check(sum(i.size for i in ins.values()) == len(code), "decode")
        return ins

    got = elf.get_section_by_name(".got")
    slots = {}
    filenames = {}
    ro = elf.get_section_by_name(".rodata")
    data = ro.data()
    for path in [b"l1/src/clearinghouse/position.rs", b"l1/src/qtys/impl_ntl.rs"]:
        check(data.count(path) == 1, "file path")
        filenames[ro["sh_addr"] + data.index(path)] = path
    records = {}
    for addr, kind, addend in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if kind == 8 and addend in filenames:
            offset = next(elf.address_offsets(addr))
            n, line, col = struct.unpack_from("<QII", raw, offset+8)
            if n == len(filenames[addend]):
                records.setdefault((filenames[addend], line, col), []).append(addr)
        if kind == 8 and got["sh_addr"] <= addr < got["sh_addr"] + got["sh_size"]:
            slots.setdefault(addend, []).append(addr)
    caller = decode(0x3beb700)[0x3beb901]
    check(caller.mnemonic == "call" and slots[BASE] == [rip(caller)], "caller")
    print(hex(caller.address), caller.mnemonic, caller.op_str, "via", hex(rip(caller)), hex(BASE))
    peer = decode(0x3bebd70)
    locations = {}
    for field, addr, reg in [(299, 0x3bec0d5, "rdi"), (332, 0x3bec061, "rsi")]:
        ins = peer[addr]
        check(ins.mnemonic == "lea" and ins.op_str.startswith(reg), "peer Location")
        locations[field] = rip(ins)
        print("peer", hex(addr), ins.mnemonic, ins.op_str, hex(rip(ins)))
    for field, key in [(299, (b"l1/src/clearinghouse/position.rs", 204, 57)),
                       (332, (b"l1/src/qtys/impl_ntl.rs", 70, 1))]:
        print("Location", key, [hex(x) for x in records[key]])
        check(locations[field] in records[key], "peer source location")
    sec, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN4book7summary")]
    table = sec.name.replace(".text.", ".rodata.")
    code = sec.data()
    target = body(BASE)
    check(len(code) == len(target) == 359, "extent")
    frame, = [off for off, k, name, a in relocs(obj, ".eh_frame")
              if name == sec.name and k == 2 and a == 0]
    check(struct.unpack_from("<I", obj.get_section_by_name(".eh_frame").data(), frame+4)[0]
          == len(code), "object FDE")
    print("compiler.hex", code.hex())
    insns = decode(BASE)
    edges = []
    for addr, ins in insns.items():
        if ins.group(cs.CS_GRP_JUMP) and ins.operands[0].type == cs.x86.X86_OP_IMM:
            dst = ins.operands[0].imm
            check(dst in insns, "branch outside FDE")
            edges.append((addr, dst))
        if ins.mnemonic in ("div", "call", "cmovb", "imul") or addr == BASE + 0x45:
            print(hex(addr), ins.mnemonic, ins.op_str)
    print("instructions", len(insns), "direct branch edges", len(edges))
    # A PC32 table entry encodes S+A-P. Find its pool independently of the LEA.
    rows = list(relocs(obj, table))
    check([r[0] for r in rows] == list(range(0, 20, 4)), "dispatch size")
    for off, kind, symbol, a in rows:
        check(kind == 2 and symbol == sec.name and BASE+a-off in insns, "dispatch relocation")
        print("table PC32", off, "summary +", a, "->", hex(BASE+a-off))
    first = BASE + rows[0][3]
    pool, = [ro["sh_addr"] + 4*i for i, (delta,) in
             enumerate(struct.iter_unpack("<i", data[:len(data)//4*4]))
             if delta + ro["sh_addr"] + 4*i == first]
    index = pool - ro["sh_addr"]
    expected_table = b"".join(struct.pack("<i", BASE+a-pool-off) for off, _, _, a in rows)
    actual_table = data[index:index+20]
    check(expected_table == actual_table, "jump table")
    print("pool", hex(pool), expected_table.hex())
    fields = {}
    for off, kind, name, a in relocs(obj, sec.name):
        check(a == -4 and code[off:off+4] == bytes(4), "RELA addend")
        if kind == 9:
            helper, = [h for h in HELPERS if h in name]
            va = HELPERS[helper]
            dest, = slots[va]
            label = f"{helper} FDE {va:x}..{ends[va]:x}"
        elif kind == 2 and name == table:
            dest, label = pool, "dispatch"
        else:
            check(kind == 2 and name.startswith(".data.rel.ro."), "Location symbol")
            dest = locations[off]
            loc = obj.get_section_by_name(name).data()
            check(len(loc) == 24, "Location size")
            line, col = struct.unpack_from("<II", loc, 16)
            source = Path("src/node115-risk-initial-shortfall/book/src/lib.rs").read_text()
            site = source.splitlines()[line-1][col-1:]
            check(site.startswith({299: "unwrap()", 332: "Location::caller()"}[off]), "source site")
            label = f"Location {line}:{col}"
        print("RELA", off, kind, a, label, hex(dest))
        fields[off] = struct.pack("<i", dest+a-BASE-off)
    check(len(fields) == 9, "field count")
    # Compare expressions directly, without rewriting either body.
    operands = {off+i: b for off, value in fields.items() for i, b in enumerate(value)}
    def validate(candidate, jumps):
        check(jumps == expected_table, "dispatch")
        check(len(candidate) == len(code), "length")
        for i, b in enumerate(candidate):
            check(b == operands.get(i, code[i]), f"byte {i}")
    validate(target, actual_table)
    print("raw differences", [i for i,b in enumerate(code) if b != target[i]])
    print("verified", len(code)-len(operands), "fixed +", len(operands), "RELA + 20 table bytes")
    for i in range(len(target) + len(actual_table)):
        bad = bytearray(target + actual_table)
        bad[i] ^= 1
        try:
            validate(bad[:len(code)], bad[len(code):])
        except ValueError:
            continue
        raise ValueError(f"accepted corruption {i}")
    print("rejected 359 body and 20 dispatch one-bit corruptions")


if __name__ == "__main__":
    os.chdir(ROOT)
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        compare(build(Path(tmp).resolve()))
