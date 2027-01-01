"""Offline RE-002 replay. Run from repository root."""
import hashlib
import io
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROOT = b"/home/ubuntu/hl/code_Mainnet/z_vendor/"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
PUSH = (0x2ea7d40, 0x2ea7fd0, 0x2ea8260)
CALLERS = (0x2ea6c20, 0x2ea74b0)
HELPERS = (0x2ea9270, 0x2ea5e90, 0x2ea4ee0, 0x2ea5230)


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def build(tmp, version):
    manifest = (P / "probe.toml").read_text(encoding="utf-8")
    lock = (P / "probe.lock").read_text(encoding="utf-8")
    if version == "1.15.1":
        lock = lock.replace(
            "3c5e1a9a646d36c3599cd173a41282daf47c44583ad367b8e6837255952e5c67",
            "67b1b7a3b5fe4f1376887184045fcf45c69e92af734b7aaddc05fb777b6fbd03")
    (tmp / "Cargo.toml").write_text(manifest.replace("1.13.2", version), encoding="utf-8")
    (tmp / "Cargo.lock").write_text(lock.replace("1.13.2", version), encoding="utf-8")
    (tmp / "src").mkdir(exist_ok=True)
    (tmp / "src/lib.rs").write_text("// Dependency-only comparison crate.\n", encoding="utf-8")
    args = ["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
            "-j2", "--target-dir", "target", "--message-format=json"]
    messages = subprocess.check_output(args, cwd=tmp, text=True)
    archive, = [Path(m["filenames"][0]) for m in map(json.loads, messages.splitlines())
                if m["reason"] == "compiler-artifact" and m["target"]["name"] == "icu_normalizer"]
    out = tmp / version
    out.mkdir()
    subprocess.run(["ar", "x", archive], cwd=out, check=True)
    functions = {}
    for path in sorted(out.glob("*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                sec = elf.get_section(sym["st_shndx"])
                if sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"]:
                    functions[sym.name] = (elf, sec)
    return functions


def relocations(elf, section):
    rel = elf.get_section_by_name(".rela" + section.name)
    if rel:
        symbols = elf.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            yield r, symbols.get_symbol(r["r_info_sym"])


def source_location(elf, symbol):
    loc = elf.get_section(symbol["st_shndx"])
    _, size, line, col = struct.unpack("<QQII", loc.data())
    (r, path), = relocations(elf, loc)
    check(r["r_offset"] == 0 and r["r_info_type"] == 1, "path relocation")
    start = path["st_value"] + r["r_addend"]
    name = elf.get_section(path["st_shndx"]).data()[start:start+size]
    return name, line, col


def body_match(obj, target):
    elf, sec = obj
    data = sec.data()
    mask = set()
    for r, _ in relocations(elf, sec):
        check(r["r_info_type"] in (2, 4, 9), "unexpected relocation")
        mask.update(range(r["r_offset"], r["r_offset"] + 4))
    check(len(data) == len(target), "extent mismatch")
    diff = {i for i, (x, y) in enumerate(zip(data, target)) if x != y}
    check(diff <= mask, f"{sec.name} non-reloc differences {len(diff-mask)}")
    return len(data), len(mask), len(diff)


def cfg(data, start):
    ins = {i.address: i for i in MD.disasm(data, start)}
    check(sum(i.size for i in ins.values()) == len(data), "decode")
    todo, seen = [start], {}
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        i = seen[a] = ins[a]
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type != cs.CS_OP_IMM:
                continue
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2") and a+i.size < start+len(data):
            todo.append(a+i.size)
    return seen


def main():
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(raw).hexdigest() == SHA, "target digest")
    print("node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", cs.__version__)
    inv = json.loads((P.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text(encoding="utf-8"))
    prov = json.loads((P.parent / "RE-002-build-provenance/provenance-115.json").read_text(encoding="utf-8"))
    check(inv["target"]["sha256"] == prov["sha256"] == SHA, "record target")
    row, = [x for x in inv["vendored"] if x["directory"] == "icu_normalizer"]
    fact, = [x for x in prov["facts"] if x["key"] == "crate.z_vendor_dir"
             and x["value"]["dir"] == "icu_normalizer"]
    path = ROOT + b"icu_normalizer/src/lib.rs"
    check(row["source_files"] == ["src/lib.rs"] and
          row["version_in_path"] is fact["value"]["version_in_path"] is None and
          raw.count(path) == fact["evidence"]["occurrences"] == 1 and
          raw.index(path)+len(ROOT)-len(b"z_vendor/") == int(fact["evidence"]["file_offset"], 16), "inventory")
    elf = ELFFile(io.BytesIO(raw))
    def read(a, n):
        off, = elf.address_offsets(a, n)
        return raw[off:off+n]

    rela = {r["r_offset"]: r["r_addend"] for r in
            elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}
    def location(a):
        size, line, col = struct.unpack("<QII", read(a+8, 16))
        return read(rela[a], size), line, col

    locs = {a: location(a)[1:] for a, p in rela.items() if p == 0x43aee8}
    check(len(locs) == 6 and read(0x43aee8, len(path)) == path, "locations")
    print("locations", [(hex(a), *lc) for a, lc in sorted(locs.items())])
    bodies = {}
    wanted = {*PUSH, *CALLERS, *HELPERS, 0x1681da0, 0x1681e40}
    with open("work/index/node-115-fde.tsv") as f:
        next(f)
        for line in f:
            fields = line.split()
            a = int(fields[0], 16)
            if a in wanted:
                pos = int(fields[4], 16)
                _, cie, delta, size = struct.unpack("<IIiI", read(pos, 16))
                check(pos+4-cie == int(fields[5], 16) and pos+8+delta == a and
                      size == int(fields[2]) and a+size == int(fields[1], 16), "FDE")
                bodies[a] = read(a, size)
    check(set(bodies) == wanted, "missing FDE")
    for n, a in enumerate(CALLERS):
        ins = cfg(bodies[a], a)
        calls = sorted((i.address, i.operands[0].imm) for i in ins.values()
                       if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM
                       and i.operands[0].imm in PUSH)
        check([v for _, v in calls] == [PUSH[n], PUSH[2]], "dispatch")
        print("caller", hex(a), [(hex(i), hex(v)) for i, v in calls])

    def edges(data, a, obj, funcs, version):
        ins = cfg(data, a)
        offsets = {i.address+i.size-a-4: i for i in ins.values()}
        helper = []
        locations = []
        panics = []
        for r, sym in relocations(*obj):
            k = r["r_offset"]
            i = offsets[k]
            check(r["r_addend"] == -4, "addend")
            dest = a+k+4+struct.unpack_from("<i", data, k)[0]
            kind = r["r_info_type"]
            if kind == 4:
                check(i.mnemonic == "call" and i.operands[0].imm == dest, "direct")
                expected = (HELPERS[0], HELPERS[1], HELPERS[3 if a == PUSH[2] else 2])
                check(dest == expected[len(helper)], "redirected helper")
                match = body_match(funcs[sym.name], bodies[dest])
                helper.append((hex(dest), match))
            elif kind == 2:
                check(i.mnemonic == "lea" and i.disp_offset == i.size-4, "location lea")
                name, line, col = source_location(obj[0], sym)
                target, tl, tc = location(dest)
                crate, suffix = target.removeprefix(ROOT).split(b"/", 1)
                pin = version if crate == b"smallvec" else "1.5.0"
                check(name.endswith(b"/"+crate+b"-"+pin.encode()+b"/"+suffix), "source path")
                locations.append((hex(dest), line, col, tl, tc))
            else:
                check(kind == 9 and i.mnemonic == "call" and i.disp_offset == i.size-4, "GOT")
                fn = rela[dest]
                op = {0x1681da0: "add", 0x1681e40: "sub"}[fn]
                check(sym.name.endswith("panic_const_"+op+"_overflow"), "panic symbol")
                code = list(MD.disasm(bodies[fn], fn))
                lea, = [x for x in code if x.mnemonic == "lea"]
                msg = ("attempt to "+("add" if op == "add" else "subtract")+" with overflow").encode()
                check(read(lea.address+lea.size+lea.disp, len(msg)) == msg, "panic message")
                panics.append((hex(dest), hex(fn), op))
        check(len(helper) == len(locations) == len(panics) == 3, "edge count")
        return helper, locations, panics

    with tempfile.TemporaryDirectory(dir="work") as tmp:
        for version in ("1.13.2", "1.15.1"):
            funcs = build(Path(tmp).resolve(), version)
            print("smallvec", version, "union")
            for a in PUSH:
                tag = "push_decomposition32" if a == PUSH[2] else "push_decomposition16"
                candidates = [funcs[s] for s in sorted(funcs) if tag in s]
                check(candidates, "no symbol")
                data = bodies[a]
                results = [(body_match(obj, data), edges(data, a, obj, funcs, version))
                           for obj in candidates]
                check(all(x == results[0] for x in results), "ambiguous edges")
                counts, (helpers, locations, panics) = results[0]
                mismatch = [x for x in locations if x[1:3] != x[3:]]
                check(mismatch == ([] if version == "1.13.2" else
                                   [("0x6460800", 1128, 13, 1124, 13)]), "coordinates")
                print(hex(a), tag, len(results), counts, "locations", locations)
                if a != PUSH[1]:
                    print("helpers", helpers, "panic", panics)
            bad = bytearray(data)
            struct.pack_into("<i", bad, 0x241, HELPERS[2]-(a+0x245))
            body_match(candidates[0], bad)
            try:
                edges(bad, a, candidates[0], funcs, version)
            except ValueError as exc:
                check(str(exc) == "redirected helper", "wrong rejection")
                print("control: masked comparison passed, rejected", exc)
            else:
                raise ValueError("corruption accepted")


if __name__ == "__main__":
    main()
