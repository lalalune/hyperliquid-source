"""Static Rust 1.95.0 Vec assertion placement for Linux AMD64 node 115."""
import csv
import io
import json
from hashlib import sha256
from pathlib import Path
import struct
import subprocess

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
PREFIX = "RE-002-node115-"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMMIT = "59807616e1fa2540724bfbac14d7976d7e4a3860"
CASES = {
    0x141e29d: ("insert_mut", 0x5bd51a0, 0x5bd5645),
    0x141e2da: ("swap_remove", 0x16352d0, 0x1635401),
    0x141e31e: ("remove", 0x160e510, 0x160e781),
    0x141e35b: ("split_off", 0x5d041f0, 0x5d05197),
}


def check(ok, label):
    if not ok:
        raise ValueError(label)


def one(seq):
    item, = seq
    return item


def digest(data):
    return sha256(data).hexdigest()


def run(*args):
    return subprocess.check_output(args)


def packet(name):
    return json.loads((ITEMS / (PREFIX + name + ".json")).read_bytes())


def archive(name, expected):
    lib = one(libdir.glob("lib" + name + "-*.rlib"))
    check(digest(lib.read_bytes()) == expected, name)
    obj = one(x for x in run("ar", "t", lib).decode().splitlines() if x.endswith(".o"))
    print(lib.name, expected, obj)
    return ELFFile(io.BytesIO(run("ar", "p", lib, obj))), obj


def section(name):
    s = elf.get_section_by_name(name)
    return s["sh_addr"], s.data()


def unique_data(data):
    i = ro.find(data)
    check(i >= 0 and ro.find(data, i + 1) < 0, "ambiguous rodata")
    return ro_va + i


def slot(fn):
    return [a for a, dest in relative.items() if dest == fn and got <= a < got + len(got_data)]


def body(start):
    # Validate index coordinates against the actual signed pcrel/sdata4 FDE.
    addr, end = frames[start]
    size, back, delta, length = struct.unpack_from("<IIiI", eh, addr - eh_va)
    cie = addr + 4 - back - eh_va
    check(eh[cie+8:cie+17] == b"\x01zR\0\x01x\x10\x01\x1b" or
          (eh[cie+8:cie+14] == b"\x01zPLR\0" and eh[cie+24] == 0x1b), "CIE")
    check(size >= 12 and addr + 8 + delta == start and end == start + length, "FDE")
    check(text_va <= start < end <= text_va + len(text), "text")
    return text[start-text_va:end-text_va]


def anchor(packet_name, va):
    r = one(r for r in packet(packet_name + "/linked-comparison")["records"]
            if r["id"] == f"node115-std-{va:x}")
    data = (ITEMS / (PREFIX + packet_name) / "linked-code.bin").read_bytes()
    code = data[r["offset"]:r["offset"]+r["length"]]
    check(code == body(va) and digest(code) == r["sha256"], "linked core")
    return r["source_symbol"]


def relocs(idx):
    sec = one(s for s in alloc.iter_sections()
              if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx)
    return [(r["r_offset"], r["r_info_type"], r["r_addend"],
             symbols.get_symbol(r["r_info_sym"])) for r in sec.iter_relocations()]


def source(start):
    r = rows[start]
    sym = one(symbols.get_symbol_by_name(r["symbol"]))
    idx = sym["st_shndx"]
    data = alloc.get_section(idx).data()
    check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
          sym["st_size"] == len(data) == r["end"] - start and
          member == r["member"] and digest(data) == r["source_body_sha256"], "function")
    fields = relocs(idx)
    check([(o, k, a, 4) for o, k, a, _ in fields] ==
          [(v["offset"], v["kind"], v["addend"], v["width"]) for v in r["relocations"]],
          "prior relocations")
    return data, fields


def location(data, idx):
    # Resolve the nested R_X86_64_64 path from the source object's string section.
    off, kind, addend, ref = one(relocs(idx))
    check((off, kind, len(data)) == (0, 1, 24), "location relocation")
    n, line, col = struct.unpack_from("<QII", data, 8)
    pos = ref["st_value"] + addend
    path = alloc.get_section(ref["st_shndx"]).data()[pos:pos+n]
    check(path == f"/rustc/{COMMIT}/library/alloc/src/vec/mod.rs".encode()
          and (line, col) == (2202, 13), "swap_remove location")
    ptr = unique_data(path)
    return one(a for a, dest in relative.items() if dest == ptr and
               dr <= a <= dr + len(relro) - 24 and relro[a-dr+8:a-dr+24] == data[8:])


def resolve(kind, ref):
    if kind == 9:
        return {usize: fmt_slot, panic: panic_slot}[ref.name]
    check(kind == 2, "PC32")
    idx = ref["st_shndx"]
    data = alloc.get_section(idx).data()
    if ref["st_info"]["type"] == "STT_SECTION":
        return location(data, idx)
    pos = ref["st_value"]
    return unique_data(data[pos:pos+ref["st_size"]])


def caller(start, fn, call):
    code = body(fn)
    ins = list(md.disasm(code, fn))
    i = one(i for i, op in enumerate(ins) if op.address == call)
    op = ins[i]
    check(op.bytes[:2] == b"\xff\x15" and op.size == 6 and
          call + 6 + op.disp == one(slot(start)), "caller GOT")
    result = f"caller={fn:#x} call={call:#x} slot={one(slot(start)):#x}"
    block = ins[i-2 if start == 0x141e2da else i-3].address
    branches = [(x.address, x.mnemonic) for x in ins[:i] if x.group(capstone.CS_GRP_JUMP)
                and x.operands[0].type == capstone.CS_OP_IMM and x.operands[0].imm == block]
    check(branches and any(m in ("jb", "jae") for _, m in branches), "bounds branch")
    result += f" block={block:#x} edges=" + ",".join(f"{a:#x}/{m}" for a, m in branches)
    if start != 0x141e2da:
        lea = ins[i-3]
        check(lea.bytes[:3] == b"\x48\x8d\x15" and
              all(x.mnemonic == "mov" and x.op_str.startswith(reg)
                  for x, reg in zip(ins[i-2:i], ("rdi,", "rsi,"))), "caller ABI")
        loc = lea.address + lea.size + lea.disp
        n, line, col = struct.unpack_from("<QII", relro, loc-dr+8)
        p = relative[loc] - ro_va
        path = ro[p:p+n].decode()
        if "z_forks/" in path or "z_vendor/" in path:
            group = "forks" if "z_forks/" in path else "vendored"
            path = path[path.index("z_forks/" if group == "forks" else "z_vendor/"):]
            _, crate, file = path.split("/", 2)
            check(any(x["directory"] == crate and file in x["source_files"]
                      for x in inventory[group]), "inventory")
        result += f" rdx={loc:#x} {path}:{line}:{col}"
    return result


def compare(a, b):
    check(a == b, "linked mismatch")


def replay(start, case):
    name, fn, call = case
    check("VecppE" + str(len(name)) + name + "13assert_failed" in rows[start]["symbol"], name)
    raw, fields = source(start)
    placed = bytearray(raw)
    bindings = []
    for off, kind, addend, ref in fields:
        addr = resolve(kind, ref)
        check(addend == -4 and raw[off:off+4] == bytes(4), "field")
        struct.pack_into("<i", placed, off, addr + addend - start - off)
        bindings.append(f"{off:#x}/{kind}->{addr:#x}")
    actual = body(start)
    check(digest(actual) == rows[start]["target_body_sha256"], "prior target")
    compare(placed, actual)
    ops = list(md.disasm(placed, start))
    check(ops[-1].address + ops[-1].size == start + len(raw) and
          ops[-1].bytes[:2] == b"\xff\x15" and
          all(not set(op.groups).intersection((1, 2, 3)) for op in ops[:-1]), "single block")
    check([(op.address-start+op.disp_offset, op.address+op.size+op.disp)
           for op in ops if "rip" in op.op_str] ==
          [(o, resolve(k, s)) for o, k, _, s in fields], "RIP references")
    # Corrupt the formatter binding with the other valid alias slot.
    wrong = placed.copy()
    off = one(o for o, _, _, ref in fields if ref.name == usize)
    struct.pack_into("<i", wrong, off, other_slot - start - off - 4)
    try:
        compare(wrong, actual)
    except ValueError:
        pass
    else:
        raise ValueError("alternate slot accepted")
    same = sum(x == y for x, y in zip(raw, actual))
    print(f"{start:#x} {name} raw={same}/{len(raw)} placed={len(raw)}/{len(raw)}",
          *bindings, "corrupt_rejected_bytes=", sum(x != y for x, y in zip(wrong, actual)))
    print(" raw", raw.hex())
    print(" linked", placed.hex())
    print("", caller(start, fn, call))
    return same, len(raw), len(fields)


if __name__ == "__main__":
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(node) == TARGET, "node115")
    elf = ELFFile(io.BytesIO(node))
    inventory = packet("vendor-inventory/inventory")
    facts = json.loads((ITEMS / "RE-002-build-provenance/provenance-115.json").read_bytes())["facts"]
    version = "rustc version 1.95.0 (59807616e 2026-04-14)"
    check(version.encode() in section(".comment")[1] and
          all(any(f["value"] == x for f in facts) for x in (version, COMMIT)), "compiler")
    print(TARGET, version, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    libdir = Path(run("rustc", "+1.95.0", "--print", "target-libdir").decode().strip())
    alloc, member = archive("alloc", "74b8a1e7acb9cb7e505d2a212fab58be7691f138349ca5914c875b6efb843368")
    core, _ = archive("core", "ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2")
    symbols = alloc.get_section_by_name(".symtab")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    text_va, text = section(".text")
    ro_va, ro = section(".rodata")
    eh_va, eh = section(".eh_frame")
    dr, relro = section(".data.rel.ro")
    got, got_data = section(".got")
    relative = {a: v for a, info, v in struct.iter_unpack("<QQq", section(".rela.dyn")[1])
                if info == 8}
    with (ROOT / "work/index/node-115-fde.tsv").open() as f:
        frames = {int(r["start_va"], 16): (int(r["fde_va"], 16), int(r["end_va"], 16))
                  for r in csv.DictReader(f, delimiter="\t")}
    rows = {r["start"]: r for path in ("std-census/census", "rust-sysroot-identity/identity")
            for r in packet(path)["records"]}
    panic = anchor("sysroot-call-link", 0x1680e80)
    panic_slot = one(slot(0x1680e80))
    u64 = anchor("sysroot-shared-bindings-link", 0x1689420)
    witness = 0x141ed40
    src, refs = source(witness)
    seen = body(witness)
    check("NulError" in rows[witness]["symbol"] and digest(seen) == rows[witness]["target_body_sha256"]
          and len(src) == len(seen) and all(a == b for i, (a, b) in enumerate(zip(src, seen))
          if not any(o <= i < o+4 for o, *_ in refs)), "NulError")
    off, _, _, ref = one(r for r in refs if "3impjNtB9_7Display3fmt" in r[3].name and r[1:3] == (9, -4))
    usize = ref.name
    def identity(name):
        s = one(core.get_section_by_name(".symtab").get_symbol_by_name(name))
        return s["st_shndx"], s["st_value"], s["st_size"]
    check(identity(usize) == identity(u64) and identity(u64)[2] == 266, "core alias")
    fmt_slot = witness + off + 4 + struct.unpack_from("<i", seen, off)[0]
    check(fmt_slot in slot(0x1689420), "formatter")
    other_slot = one(set(slot(0x1689420)) - {fmt_slot})
    print(f"NulError {witness:#x}+{off:#x} selects {fmt_slot:#x} over {other_slot:#x}",
          "core alias", identity(usize))
    prior = one(r for r in packet("sysroot-call-link/finite-comparison")["records"]
                if r["id"] == "node115-std-141e2da")
    check(prior["candidates"] == 2 and set(prior["references"][0]["candidates"]) ==
          {fmt_slot, other_slot} and prior["bindings"][0] == fmt_slot, "prior finite trial")
    scores = [replay(a, case) for a, case in CASES.items()]
    totals = tuple(map(sum, zip(*scores)))
    check(totals == (199, 251, 13), "baseline or placement changed")
    print("raw_equal, placed_equal, fields", *totals)
