"""RE-002 #3929. Run from the checkout root after the locked build."""
import csv
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent.parent
WAVE = ROOT / "RE-002-node115-rmp-serde-json-monomorph-census"
RMP = ROOT / "RE-002-node115-rmp-inner-fields"
CLEAN = ROOT / "RE-002-node115-rmp-cleanup-link"
DEPS = Path("work/vbuild/x86_64-unknown-linux-gnu/release/deps")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def records(path):
    return {r["start"]: r for r in json.loads(path.read_bytes())["records"]}


def compiler_body(obj, section):
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        body = elf.get_section_by_name(section).data()
        rela = elf.get_section_by_name(".rela" + section)
        syms = elf.get_section(rela["sh_link"])
        fields = {}
        for rel in rela.iter_relocations():
            sym = syms.get_symbol(rel["r_info_sym"])
            name = sym.name or elf.get_section(sym["st_shndx"]).name
            fields[rel["r_offset"]] = (rel["r_info_type"], rel["r_addend"], name)
        return body, fields


def get_sources():
    wave = {r["start"]: r for r in json.loads((WAVE / "census.json").read_bytes())["windows"]}
    leaves = []
    for va, unit in [(0x17fbcd0, "00"), (0x1f9dd80, "06")]:
        obj, = DEPS.glob(f"*rmp_json_lib*cgu.{unit}.rcgu.o.rcgu.o")
        row = wave[va]
        name = ".text." + row["source_symbol"]
        body, fields = compiler_body(obj, name)
        check(digest(body) == row["source_body_sha256"], "wave 13 leaf")
        check(fields == {38: (9, -4, "bcmp"), 68: (9, -4, "bcmp")}, "GOTPCREL")
        print(name, body.hex(), fields)
        leaves.append((obj, name, body))
    obj = leaves[0][0]
    with obj.open("rb") as stream:
        name, = [s.name for s in ELFFile(stream).iter_sections()
                 if s.name.startswith(".text._ZN9rmp_serde") and "any_inner" in s.name
                 and s.data_size == 1910]
    caller, fields = compiler_body(obj, name)
    print(name, digest(caller), "relocations", len(fields))
    print("caller PLT32", fields[1103], fields[1370])
    check(fields[1103][:2] == fields[1370][:2] == (4, -4), "PLT32")
    check("visit_borrowed_bytes" in fields[1103][2] and
          compiler_body(obj, fields[1103][2]) == compiler_body(obj, leaves[0][1]),
          "borrowed alias")
    check(".text." + fields[1370][2] == leaves[1][1], "string symbol")
    return leaves, caller, fields


def link(tmp, leaves, starts, slot):
    # Keep real input sections and their undefined symbol through a partial link.
    objects = []
    script = tmp / "layout.ld"
    for i, (obj, name, _) in enumerate(leaves):
        part = tmp / f"v{i}.o"
        script.write_text(f'SECTIONS {{ .v{i} : {{ *("{name}") }} /DISCARD/ : {{ *(*) }} }}')
        subprocess.run(["ld", "-r", "-T", script, "-o", tmp / "part.o", obj], check=True)
        subprocess.run(["objcopy", "--strip-unneeded", tmp / "part.o", part], check=True)
        objects.append(part)
    script.write_text("SECTIONS { " + " ".join(
        f".v{i} {va:#x} : {{ *(.v{i}) }}" for i, va in enumerate(starts))
        + f" .got {slot:#x} : {{ *(.got) }} }}")
    out = tmp / "visitors.so"
    subprocess.run(["ld", "-shared", "-T", script, "-o", out, *objects], check=True)
    with out.open("rb") as stream:
        elf = ELFFile(stream)
        rel, = elf.get_section_by_name(".rela.dyn").iter_relocations()
        check(rel["r_offset"] == slot and rel["r_info_type"] == 6 and
              elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == "bcmp",
              "linked GLOB_DAT")
        return [elf.get_section_by_name(f".v{i}").data() for i in range(2)]


def decode(va, body):
    ins = {i.address: i for i in MD.disasm(body, va)}
    check(sum(i.size for i in ins.values()) == len(body), "instruction extent")
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            check(i.operands[0].imm in ins, "branch outside CFG")
    return ins


def verify_leaf(va, data, linked):
    check(data == linked, "full linked mismatch")
    return decode(va, data)


def main():
    data = NODE.read_bytes()
    check(digest(data) == SHA, "node digest")
    print("RE-002 #3929 Linux x86-64 #115", SHA)
    for file in ("de", "ser"):
        path = f"z_vendor/serde/src/private/{file}.rs"
        check(path.encode() in data, path)
        print(path, "file offset", hex(data.index(path.encode())))
    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        bias = text["sh_addr"] - text["sh_offset"]
        frame = elf.get_section_by_name(".eh_frame")
        frame_bias = frame["sh_addr"] - frame["sh_offset"]
    imports = subprocess.check_output(["readelf", "-rW", NODE], text=True).splitlines()

    def got(symbol):
        line, = [s for s in imports if "R_X86_64_GLOB_DAT" in s and
                 f" {symbol}@GLIBC_2.2.5 + 0" in s]
        print(line)
        return int(line.split()[0], 16)

    slot, wrong = got("bcmp"), got("memcmp")
    leaves, caller, fields = get_sources()
    with open("work/index/node-115-fde.tsv") as stream:
        index = {int(r["start_va"], 16): r for r in csv.DictReader(stream, delimiter="\t")
                 if r["section"] == ".text" and int(r["size"]) in (101, 104, 1910)}

    def body(va):
        row = index[va]
        fde = int(row["fde_va"], 16)
        cie, delta, n = struct.unpack_from("<IiI", data, fde - frame_bias + 4)
        check(fde + 4 - cie == int(row["cie_va"], 16) and fde + 8 + delta == va
              and n == int(row["size"]) and va + n == int(row["end_va"], 16), "FDE")
        return data[va-bias:va-bias+n]

    def candidates(raw, rels):
        def literals(b):
            return bytes(x for i, x in enumerate(b) if i not in mask)
        mask = {p + j for p in rels for j in range(4)}
        return sorted(a for a, row in index.items() if int(row["size"]) == len(raw)
                      and literals(body(a)) == literals(raw))

    groups = [candidates(raw, (38, 68)) for _, _, raw in leaves]
    callers = candidates(caller, fields)
    print("literal candidates", [[hex(a) for a in g] for g in [*groups, callers]])
    check(all(len(g) == 3 for g in [*groups, callers]), "rank ambiguity")
    starts = [g[0] for g in groups]
    with tempfile.TemporaryDirectory(dir="work") as directory:
        linked = link(Path(directory), leaves, starts, slot)
        misplaced = link(Path(directory), leaves, starts, wrong)
    for va, (_, _, raw), code, alternate in zip(starts, leaves, linked, misplaced):
        target = body(va)
        ins = verify_leaf(va, target, code)
        diff = [i for i, (x, y) in enumerate(zip(raw, target)) if x != y]
        print(hex(va), "raw differences", diff, "linked", code.hex(), "equal", len(code))
        for p in (38, 68):
            call = ins[va+p-2]
            check(call.mnemonic == "call" and call.operands[0].mem.base == cs.x86.X86_REG_RIP
                  and call.address + call.size + call.disp == slot != wrong, "helper")
        check(all(alternate[p:p+4] != target[p:p+4] for p in (38, 68)), "wrong slot")
        print("memcmp slot rejected at both calls")
        bad = bytearray(target)
        bad[38] ^= 1
        try:
            verify_leaf(va, bad, code)
        except ValueError as error:
            print("rejected corrupt first GOT displacement", error)
        else:
            raise ValueError("accepted corruption")

    prior = records(RMP / "comparison.json")
    cleanup = records(CLEAN / "partial-comparison.json")
    for rank, va in enumerate(callers):
        target = body(va)
        ins = decode(va, target)
        check(digest(caller) == prior[va]["unlinked_sha256"], "dispatch source")
        row = cleanup.get(va, prior[va])
        archive = CLEAN / "partial-code.bin" if va in cleanup else RMP / "placed.bin"
        with archive.open("rb") as stream:
            stream.seek(row["source_offset"])
            old = stream.read(len(target))
        check(digest(old) == row["source_body_sha256"], "previous image")
        diff = {i for i, (x, y) in enumerate(zip(old, target)) if x != y}
        remaining = {r["offset"] for r in row["relocations"]}
        check(remaining == {326, 444, 1103, 1370, 1495, 1644} and
              len(diff) == 19 and diff <= {p+j for p in remaining for j in range(4)},
              "prior differences")
        for p, group in zip((1103, 1370), groups):
            dest = group[rank]
            call = ins[va+p-1]
            predicted = struct.pack("<i", dest + fields[p][1] - (va+p))
            check(call.mnemonic == "call" and call.size == 5 and call.operands[0].imm == dest
                  and target[p:p+4] == predicted and old[p:p+4] == bytes(4), "rank prediction")
            check(all(struct.pack("<i", other-4-va-p) != predicted for other in group
                      if other != dest), "alternate rank")
            diff.difference_update(range(p, p+4))
            print(hex(va), "+", p, hex(dest), "compiler", caller[p-1:p+4].hex(),
                  "predicted rel32", predicted.hex(), "other ranks rejected")
        check(len(diff) == 12, "residual count")
        print("remaining unequal offsets", sorted(diff), "equal", len(target)-len(diff))
    print("PASS")


if __name__ == "__main__":
    main()
