"""RE-012 #3921. Static userFees staking tier reconstruction on Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
p = runpy.run_path(str(HERE.parent / "RE-012-info-borrow-lend-rows-115/census.py"))
base, margin, q, relocs, resolve, sha, require = (
    p[k] for k in ("base", "prior", "q", "relocs", "resolve", "sha", "require"))
ALLOC, ERROR, FREE, RESUME, GROW = (p[k] for k in ("ALLOC", "ERROR", "FREE", "RESUME", "GROW"))
WINDOW_PREFIX = "node115-info-staking-discount-tiers-"
FROM, CHAIN, DROP = 0x2ED6590, 0x2EE5BC0, 0x2ED8E80
ROOTS = {CHAIN: "userFees stakingDiscountTiers collector for a prefix and mapped 16-byte rows"}
PLAN = {
    CHAIN: (675, "SpecFromIterNested", [ERROR, ALLOC, ERROR, GROW, FREE, RESUME]),
    DROP: (60, "rows..Tiers", [FREE, FREE]),
    **{a: margin["PLAN"][a] for a in (GROW[2], 0x2EF3680)},
}
CONSTANTS = [(0x451210, 8), (0x450170, 16), (0x4599A0, 8)]
POOL = [(".LCPI", 2, a) for a, _ in CONSTANTS]
CALLER = [ALLOC, *POOL, *POOL, ALLOC, ("SpecFromIterNested", 4, CHAIN), ERROR, ERROR,
          FREE, RESUME, ("rows..Tiers", 4, DROP), RESUME]


def projection(node, obj, control=False):
    adapter, = relocs_for(obj, "fees")
    require("4from17" in adapter[2], "From edge")
    elf, sec = resolve(obj, adapter[2])
    raw, target = sec.data(), node.code(FROM)
    refs = list(relocs(elf, sec.name))
    frame = margin["timing"]["frame"](elf, sec)
    sites, lsda = node.sites(FROM)
    doc = dict(symbol=adapter[2], raw=raw.hex(), target=target.hex(), fde=node.frame(FROM),
               source_frame=frame, target_cfi=node.cfi(FROM).hex(), target_sites=sites,
               target_lsda=lsda, relocations=[r[:4] for r in refs])
    print(hex(FROM), len(raw), "vs", len(target), "unmatched", "skip_zero" if control else "prefix")
    if control:
        require(len(raw) != len(target) and not any("SpecFromIter" in r[2] for r in refs), "prefix control")
        return doc
    require((len(raw), len(target)) == (890, 888), "projection sizes")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    src, dst = list(cs.disasm(raw, 0)), list(node.instructions(FROM))
    require(sum(i.size for i in src) == len(raw), "complete source decode")
    source_pc = {i.address: j for j, i in enumerate(src)}
    target_pc = {i.address: j for j, i in enumerate(dst)}
    fields = {}
    for (off, k, sym, add, ref), (tag, kind, va) in zip(refs, CALLER, strict=True):
        require(k == kind and tag in sym and add == -4 and raw[off:off+4] == bytes(4), "caller edge")
        fields[off] = va
        if k == 2:
            n = dict(CONSTANTS)[va]
            data = elf.get_section(ref["st_shndx"]).data()[ref["st_value"]:][:n]
            require(data == node.read(va, n, ".rodata"), "conversion constant")
    require(struct.unpack("<d", node.read(0x4599A0, 8, ".rodata")) == (1e6,), "scale")
    differences, branches = [], []
    for a, b in zip(src, dst, strict=True):
        end = a.address + a.size
        if end - 4 in fields and a.size >= 5:
            dest = fields.pop(end - 4)
            require(a.bytes[:-4] == b.bytes[:-4] and
                    b.address + b.size + struct.unpack("<i", b.bytes[-4:])[0] == dest, "caller destination")
        elif a.group(capstone.CS_GRP_JUMP):
            require(a.mnemonic == b.mnemonic, "branch kind")
            left, right = source_pc[a.operands[0].imm], target_pc[b.operands[0].imm]
            if left != right:
                branches.append([a.address, src[left].address, b.address-FROM, dst[right].address-FROM])
        elif a.bytes != b.bytes:
            require(a.op_str == b.op_str, "different operands")
            differences.append([a.address, a.mnemonic, b.address - FROM, b.mnemonic, b.op_str])
    require(not fields and [x[:4] for x in differences] ==
            [[0x292, "xorpd", 0x292, "xorps"], [0x296, "movupd", 0x295, "movups"]], "encoding gap")
    require(branches == [[0x349, 0x372, 0x347, 0x35B]], "cleanup branch gap")
    doc.update(branches=branches, differences=differences, instructions=len(src))
    return doc, {CHAIN: refs[8][2], DROP: refs[13][2]}, elf


def relocs_for(obj, name):
    elf, sec = resolve(obj, name)
    return relocs(elf, sec.name)


def trace(node):
    cache, sites = {}, {}

    def ins(a, off):
        if a not in cache:
            cache[a] = {i.address - a: i for i in node.instructions(a)}
        i = cache[a][off]
        sites[hex(i.address)] = [hex(a), i.bytes.hex(), i.mnemonic, i.op_str]
        return i

    def check(a, off, op, arg):
        i = ins(a, off)
        require((i.mnemonic, i.op_str) == (op, arg), hex(i.address))

    for start, off, dest in [
        (0x2A41E60, 0x149, 0x297B000), (0x2A41E60, 0x28E, 0x297B000),
        (FROM, 0x2BA, CHAIN), (FROM, 0x36B, DROP),
        (0x2F00C30, 0x593, 0x2EF9110), (0x2EF9110, 0x51, 0x2ED6F70),
        (0x2ED6F70, 0x7A, 0x2EBAE50), (0x2ED7210, 0x12C, 0x2ED9000),
        (0x2EC0950, 0xDC, 0x2ED6910), (0x2EC0950, 0x126, 0x2ED6910),
        (0x2ED6910, 0x4B, 0x2EBFD30), (0x2ED6910, 0x74, 0x2EBFD30),
    ]:
        check(start, off, "call", hex(dest))
    i = ins(0x297B000, 0x125)
    slot = i.address + i.size + i.disp
    require(i.mnemonic == "call" and slot == 0x64E6DA0, "reader slot")
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    require([(k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a == slot] ==
            [(8, FROM)], "reader binding")
    for off, op, arg in [
        (0x277, "mov", "rax, qword ptr [r14 + 0x38]"), (0x27B, "mov", "rcx, qword ptr [r14 + 0x40]"),
        (0x27F, "shl", "rcx, 4"), (0x286, "mov", "qword ptr [rsp + 0x90], 1"),
        (0x292, "xorps", "xmm0, xmm0"), (0x295, "movups", "xmmword ptr [rsp + 0x98], xmm0"),
        (0x2B2, "lea", "rsi, [rsp + 0x90]"), (0x2FB, "movups", "xmmword ptr [rbx + 0x30], xmm0"),
    ]:
        check(FROM, off, op, arg)
    for off, op, arg in [
        (0x105, "cmp", "ebx, 1"), (0x108, "jne", hex(CHAIN+0x11D)),
        (0x111, "movups", "xmm0, xmmword ptr [r14 + 8]"), (0x11A, "inc", "rcx"),
        (0x126, "cmp", "r15, rbp"), (0x129, "je", hex(CHAIN+0x1E8)),
        (0x13C, "cmp", "rsi, 0xc0"), (0x260, "call", hex(GROW[2])),
    ]:
        check(CHAIN, off, op, arg)
    check(0x2EBAE50, 0xBA, "jmp", "0x2ed7210")
    check(0x2ED7210, 0x120, "add", "rbx, 0x30")
    check(0x2ED9000, 0x14, "jmp", "0x2ec0950")
    check(0x2EC0950, 0x12B, "add", "r14, 0x10")
    check(0x2ED6910, 0x5C, "add", "rbx, 8")
    for a, off, text in [(0x2ED6F70, 0x69, "feeSchedule"), (0x2ED9000, 8, "stakingDiscountTiers"),
                         (0x2ED6910, 0x37, "bpsOfMaxSupply"), (0x2ED6910, 0x60, "discount")]:
        i = ins(a, off)
        address = i.address + i.size + i.disp
        require(i.mnemonic == "lea" and node.read(address, len(text), ".rodata") == text.encode(), text)
        sites[hex(i.address)].extend([hex(address), text])
    return dict(sites=sites, frames=[node.frame(a) for a in cache], slot=hex(slot))


def census(build):
    node = q["Image"](q["NODE"])
    obj = p["objects"](build / "rows")
    caller, names, owner = projection(node, obj)
    negative = projection(node, p["objects"](build / "skip_zero"), True)
    helpers = {}
    for va, plan in PLAN.items():
        name = names[va]
        require(plan[1] in name, "callee")
        e, sec = resolve(obj, name, owner)
        row = base["compare"](node, e, sec, va, plan)
        row["symbol"] = name
        helpers[va] = row
        for f in row["fields"]:
            dest = int(f["dest"], 16)
            if dest in PLAN:
                names[dest] = f["symbol"]
    row = helpers.pop(CHAIN)
    raw = bytes.fromhex(row["raw"])
    mask = {f["offset"] + i for f in row["fields"] for i in range(4)}
    def place(body, shift):
        buf = bytearray(body)
        for field in row["fields"]:
            off = field["offset"]
            va = int(field["dest"], 16) + (shift if off == 609 else 0)
            struct.pack_into("<i", buf, off, va + field["addend"] - CHAIN - off)
        return bytes(buf)

    target = node.code(CHAIN)
    require(place(raw, 0) == target and place(raw, 1) != target, "reserve control")
    require(place(bytes([raw[0] ^ 1]) + raw[1:], 0) != target, "opcode control")
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"]-a == len(raw)]
    matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                      enumerate(zip(node.code(a), raw, strict=True)))]
    require(matches == [CHAIN], "collector uniqueness")
    print(hex(CHAIN), "unique of", len(spans), "same-size single-start FDEs")
    row.update(start=CHAIN, end=CHAIN+len(raw), label=ROOTS[CHAIN], source_offset=0,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
               examined=len(spans), matches=matches)
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=[row], caller=caller, skip_zero=negative, helpers=helpers,
               trace=trace(node), runtime=base["bindings"](node),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), raw


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            dependency="rust-alloc", source_kind="Rust Vec SpecFromIterNested for userFees",
                            boundary_basis="Full #115 FDE, fee schedule call path, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
