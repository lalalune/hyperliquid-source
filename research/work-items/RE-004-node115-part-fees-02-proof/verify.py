"""Offline #115 cap placement. Compare expressions without rewriting code."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CAP = "src/node115-fees/src/open_order_cap.rs"
RAW = "src/node115-raw-threshold/lib.rs"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=on"]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def compile_cap():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        out = Path(d) / "unit"
        for src in (RAW, CAP):
            print(src, sha((ROOT / src).read_bytes()))
            subprocess.run(RUST + ["--test", src, "-o", out], cwd=ROOT, check=True)
            log = subprocess.check_output([out, "--test-threads=1"], text=True)
            print(*[line for line in log.splitlines() if line.startswith("test ") and line.endswith("ok")])
        subprocess.run(RUST + ["--crate-type=lib", "--emit=obj", CAP, "-o", out],
                       cwd=ROOT, check=True)
        return ELFFile(io.BytesIO(out.read_bytes()))


def relocs(obj, section):
    tab = obj.get_section_by_name(".symtab")
    for r in obj.get_section_by_name(".rela" + section).iter_relocations():
        s = tab.get_symbol(r["r_info_sym"])
        idx = s["st_shndx"]
        dest = obj.get_section(idx) if isinstance(idx, int) else None
        yield (r["r_offset"], r["r_info_type"], r["r_addend"],
               s.name or dest.name, dest, s["st_value"])


def decode(data, va):
    ins = list(md.disasm(data, va))
    check(sum(i.size for i in ins) == len(data), "decode gap")
    return ins


def rip(i):
    op, = [x for x in i.operands if x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP]
    return i.address + i.size + op.mem.disp


def asm(i):
    return f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}"


def cfg(ins):
    by_pc = {i.address: i for i in ins}
    todo, seen = [ins[0].address], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = by_pc[pc]
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == X86_OP_IMM, "indirect branch")
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret"):
            todo.append(pc + i.size)
    check(seen == set(by_pc), "unreached instructions")
    return len(seen)


def compare(raw, target, predictions):
    # Keep ET_REL immutable. Each tuple predicts a separate field expression.
    covered = set()
    check(len(raw) == len(target), "extent")
    for off, value in predictions:
        indices = set(range(off, off + 4))
        check(not covered.intersection(indices) and off >= 0 and off + 4 <= len(raw), "bounds")
        covered.update(indices)
        check(target[off:off + 4] == struct.pack("<i", value), f"field +{off:x}")
    check(all(a == b or n in covered for n, (a, b) in enumerate(zip(raw, target))), "fixed bytes")
    return sum(a == b for a, b in zip(raw, target))


def corrupt(raw, target, predictions, off, name):
    check(0 <= off < len(target), "corrupt offset out of range")
    bad = bytearray(target)
    bad[off] ^= 1
    try:
        compare(raw, bad, predictions)
    except ValueError as e:
        print("rejected", name, hex(off), e)
        return
    raise ValueError("accepted " + name)


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(image) == SHA, "target digest")
    print("node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    obj = compile_cap()
    elf = ELFFile(io.BytesIO(image))
    secs = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]

    def read(va, n):
        s, = [s for s in secs if s["sh_addr"] <= va and va+n <= s["sh_addr"]+s["sh_size"]]
        p = s["sh_offset"] + va - s["sh_addr"]
        return image[p:p+n]

    _, frames, _ = fde_extents(image)
    fdes = {f["start"]: f for f in frames}

    def body(va):
        return read(va, fdes[va]["end"] - va)

    windows = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())["windows"]
    peers = {w["start"]: w for w in windows if w["target"] == "node115"}
    del windows

    def peer(va):
        w = peers[va]
        data = body(va)
        check(w["end"] == fdes[va]["end"] and sha(data) == w["target_body_sha256"], w["id"])
        print("peer", w["id"], hex(va), len(data), sha(data)[:16])
        return data

    caller = 0x23ebea0
    call, = [i for i in decode(body(caller), caller) if i.address == 0x23ede73]
    check(call.mnemonic == "call" and call.operands[0].type == X86_OP_IMM, "caller")
    start = call.operands[0].imm
    check(start == 0x2a82220, "cap entry")
    print("incoming", asm(call))
    fold, sibling = 0x2a8ae60, 0x5495210
    fold_ins = decode(peer(fold), fold)
    sib_ins = decode(peer(sibling), sibling)
    row, privileged, once, report = 0x2a8a770, 0x421a520, 0x5c87d50, 0x4524e40
    for va in (row, privileged, once, report):
        peer(va)
    check(any(x.mem.disp == 0x978 for i in decode(body(row), row)
              for x in i.operands if x.type == X86_OP_MEM), "compact count map")

    rela = elf.get_section_by_name(".rela.dyn").data()
    ptr = {p: a for p, k, a in struct.iter_unpack("<QQq", rela) if k == 8}
    got = elf.get_section_by_name(".got")

    def slot(va):
        p, = [p for p, a in ptr.items() if a == va and
              got["sh_addr"] <= p < got["sh_addr"] + got["sh_size"]]
        print("GOT", hex(p), "->", hex(va))
        return p

    pred_got, once_got, report_got = map(slot, (privileged, once, report))
    pred_call, = [i for i in sib_ins if i.mnemonic == "call" and
                  i.operands[0].type == X86_OP_MEM and rip(i) == pred_got]
    print("predicate peer", asm(pred_call))
    count_slot = slot(0x64fd9b0)
    check(ptr[ptr[count_slot]] == 0x3d1e770, "count initializer")
    peer(0x3d1e770)
    for va in (row, sibling):
        refs = [i for i in decode(body(va), va) if any(
            x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP for x in i.operands)
            and rip(i) == count_slot]
        print("count default", asm(refs[0]))
    mask, = [i for i in sib_ins if i.mnemonic == "pcmpeqb" and any(x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP for x in i.operands)]
    print("mask", asm(mask))
    direct = [i for i in fold_ins if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM]
    check(len(direct) == 2, "fold lookups")
    symbols = {"open_row": row, ".LCPI": rip(mask), "is_privileged": pred_got,
               "Once4call": once_got, "report_overflow": report_got}
    tables, locations, errors = [], [], []
    for j, (role, flag, default) in enumerate([("PERP", 120, 0x44e9f40), ("SPOT", 80, 0x3d25c00)]):
        lookup = direct[j].operands[0].imm
        peer(lookup)
        symbols[role.lower() + "_user"] = lookup
        block = [i for i in fold_ins if direct[j].address < i.address and
                 (j or i.address < direct[1].address)]
        refs = [i for i in block if any(x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP
                                       for x in i.operands)]
        print(role, asm(direct[j]))
        for i in refs:
            print(asm(i), "->", hex(rip(i)))
        state, base, again, guard, table, loc, init, first, a, second, b = map(rip, refs)
        check(state == guard == base + flag and again == base and ptr[base] == default, role)
        peer(default)
        check(init == once_got and a == b == report_got, "fold GOT")
        check(table + 40 == loc and ptr[table+24] in fdes and ptr[table+32] in fdes, "lazy table")
        print("table methods", hex(ptr[table+24]), hex(ptr[table+32]))
        symbols["EMPTY_" + role] = base
        tables.append(table)
        locations.append(loc)
        errors.extend([first, second])
    check(errors[0] == errors[1] and locations[0] != locations[1], "site sharing")
    for va, suffix in zip(locations + errors, ["once.rs", "once.rs", "impl_ntl.rs",
                                              "impl_ntl.rs", "scaled_vlm.rs", "raw_vlm.rs"], strict=True):
        size, line, col = struct.unpack("<QII", read(va+8, 16))
        path = read(ptr[va], size).decode()
        check(path.endswith("/" + suffix), "location")
        print("location", hex(va), path, line, col)
    check(read(locations[0], 24) == read(locations[1], 24) and
          ptr[locations[0]] == ptr[locations[1]], "Once contents")

    section, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and
                "20check_open_order_cap" in s.name]
    raw = section.data()
    print("ET_REL", section.name, raw.hex())
    print("mask bytes", read(rip(mask), 16).hex())
    predictions, shared = [], []
    group = None
    # Identify local track_caller records by source position, independent of
    # compiler-assigned anonymous section numbers.
    sites = {(122, 5): errors[0], (140, 6): errors[2], (140, 22): errors[3]}
    for off, kind, add, name, dest, value in relocs(obj, section.name):
        if name.startswith(".data.rel.ro"):
            check(kind == 2 and add == -4, "metadata reference")
            if dest.data_size == 40:
                address = tables[group]
                check(dest.data()[:24] == read(address, 24), "vtable prefix")
                methods = list(relocs(obj, name))
                check([(o, k, a) for o, k, a, *_ in methods] == [(24, 1, 0), (32, 1, 0)], "methods")
                for pos, _, _, symbol, method, _ in methods:
                    va = ptr[address + pos]
                    code = peer(va)
                    fields = list(relocs(obj, method.name))
                    skip = {o+n for o, k, *_ in fields for n in range(4) if k in (2, 9)}
                    print("method", pos, "R_X86_64_64", symbol, method.data().hex())
                    for o, k, a, sym, *_ in fields:
                        print("  RELA", hex(o), k, a, sym)
                    check(len(skip) == 12 and len(code) == method.data_size and
                          all(a == b or n in skip for n, (a, b) in enumerate(zip(code, method.data()))),
                          "vtable code")
            else:
                length, line, col = struct.unpack("<QII", dest.data()[8:])
                (o, k, a, _, pathsec, _), = relocs(obj, name)
                check((o, k) == (0, 1), "path relocation")
                path = pathsec.data()[a:a+length]
                if path.endswith(b"/once.rs"):
                    check((line, col) == (219, 20), "Once location")
                    address = locations[group]
                    shared.append((off, name, address))
                else:
                    check(path == CAP.encode(), "caller path")
                    address = sites[line, col]
                print("source", path.split(b"/")[-1].decode(), line, col)
        else:
            key, = [key for key in symbols if key in name]
            address = symbols[key]
            if key in ("perp_user", "spot_user"):
                group = int(key == "spot_user")
            if key == "open_row":
                print("row helper size local/target", dest.data_size, len(body(row)))
            if key == ".LCPI":
                check(dest.data()[value:value+16] == read(address, 16), "mask data")
            expected = (4 if key in ("open_row", "perp_user", "spot_user") else
                        2 if key.startswith(("EMPTY_", ".LCPI")) else 9)
            check(kind == expected, "relocation type")
        displacement = address + add - (start + off)
        predictions.append((off, displacement))
        print("RELA", hex(off), kind, add, name, "S", hex(address),
              "predicted", struct.pack("<i", displacement).hex())
    check(len(predictions) == 27 and len(shared) == 2 and shared[0][1] == shared[1][1]
          and shared[0][2] != shared[1][2], "Once split")
    target = peer(start)
    ins = decode(target, start)
    print("CFG", cfg(ins))
    print("target", target.hex())
    for i in ins:
        if 0x2a824d6 <= i.address <= 0x2a82528 or i.mnemonic == "call":
            print(asm(i))
    equal = compare(raw, target, predictions)
    print("raw", equal, "of", len(raw), "fixed", len(raw)-4*len(predictions),
          "predicted fields", len(predictions))
    corrupt(raw, target, predictions, shared[1][0], "Once")
    corrupt(raw, target, predictions, 0x2a824dd-start, "carry branch")
    corrupt(raw, target, predictions, 0x2a82503-start, "clamp")
    for off, _, wrong in shared:
        other, = [o for o, _, va in shared if va != wrong]
        naive = [(o, wrong-4-start-o if o == other else v) for o, v in predictions]
        try:
            compare(raw, target, naive)
        except ValueError as e:
            residual = [hex(o+n) for o, v in naive
                        for n, byte in enumerate(struct.pack("<i", v)) if target[o+n] != byte]
            print("rejected single Once address", hex(wrong), e, "remaining", residual)
            continue
        raise ValueError("single Once accepted")


if __name__ == "__main__":
    main()
