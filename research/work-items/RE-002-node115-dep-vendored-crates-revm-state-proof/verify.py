"""Static RE-002 node #115 revm-state replay. Run from the repository root."""
import argparse
import csv
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import tomllib

import capstone
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROOT = Path(__file__).resolve().parent.parent
WAVE = ROOT / "RE-002-i3929-revm-serde-h2-vendor-wave4"
PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/revm-state/src/lib.rs"
MSG = b"transaction id overflow"
PANIC = 0x1680e80
SITES = {
    # FDE start: (load, storage operand, location record, literal)
    0x2970360: (0x29705cf, "r13 + 0x120", 0x6440eb0, 0x6016f1),
    0x2973130: (0x2973371, "rbx + 0x120", 0x6440eb0, 0x6016f1),
    0x4322450: (0x43226cf, "r13 + 0x120", 0x6485870, 0x7ca508),
    0x4324d60: (0x4324fa1, "rbx + 0x120", 0x6485870, 0x7ca508),
    0x54647c0: (0x546826f, "rbx + 0x390", 0x64a88e0, 0x928cea),
    0x547e630: (0x547ee53, "rsp + 0xa00", 0x64a88e0, 0x928cea),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def provenance(data):
    inv = json.loads((ROOT / "RE-002-node115-vendor-inventory/inventory.json").read_text())
    prov = json.loads((ROOT / "RE-002-build-provenance/provenance-115.json").read_text())
    check(inv["target"]["sha256"] == prov["sha256"] == SHA, "inventory target")
    row, = [r for r in inv["vendored"] if r["directory"] == "revm-state"]
    fact, = [f for f in prov["facts"] if f["value"] == dict(dir="revm-state", version_in_path=None)]
    check(row["version_in_path"] is None and row["source_files"] == ["src/lib.rs"], "inventory")
    check(data.count(PATH) == 1 and data.index(PATH) == 0x44abe5 and
          int(fact["evidence"]["file_offset"], 16) == data.index(b"z_vendor/revm-state/"), "path")
    print("path=0x44abe5 vendor=0x44ac02 version_in_path=null", PATH.decode())


def prior(read, rel):
    doc = json.loads((WAVE / "census.json").read_text())
    blob = (WAVE / "bodies.bin").read_bytes()
    check(doc["target_sha256"] == SHA and digest(blob) == doc["bodies_sha256"], "wave inputs")
    rows = [r for r in doc["records"] if r["crate"] == "revm-state"]
    check([r["start"] for r in rows] == [0x295f490, 0x43156c0, 0x5c3c370], "wave set")
    for r in rows:
        a, n, off = r["start"], r["bytes"], r["source_offset"]
        src, dst = blob[off:off+n], read(".text", a, n)
        check(digest(src) == r["source_body_sha256"] and digest(dst) == r["target_body_sha256"], "body")
        diff = {i for i in range(n) if src[i] != dst[i]}
        mask = {i for m in r["relocations"] for i in range(m["offset"], m["offset"]+m["width"])}
        check(diff <= mask and n-len(diff) == r["raw_equal_bytes"], "wave mismatch")
        print(f"prior {a:#x} raw={n-len(diff)}/{n} mask={len(mask)} outside={len(diff-mask)}")
        if n == 499:
            op = next(MD.disasm(dst[21:], a+21))
            check(mask == set(range(24, 28)) and rip(op) == 0x64dfa78 and
                  rel[rip(op)] == 0x64ffe90, "shared BSS reference")
            print("  GOT 0x64dfa78 -> 0x64ffe90")


def rip(op):
    mem = op.operands[-1].mem
    check(mem.base == capstone.x86.X86_REG_RIP, "RIP operand")
    return op.address + op.size + mem.disp


def boundary(code, start, read, rel):
    load, operand, loc, msg = SITES[start]
    ins = list(MD.disasm(code, start))
    check(sum(i.size for i in ins) == len(code), "incomplete FDE decode")
    by_va = {o.address: i for i, o in enumerate(ins)}
    k = by_va[load]
    get, dec, branch, put = ins[k:k+4]
    mem = f"dword ptr [{operand}]"
    check([(o.mnemonic, o.op_str) for o in (get, dec, put)] ==
          [("mov", "eax, "+mem), ("dec", "eax"), ("mov", mem+", eax")], "update")
    check(branch.mnemonic == "je", "zero edge")
    cold = branch.operands[0].imm
    j = by_va[cold]
    literal, location, size, call = ins[j:j+4]
    check(literal.mnemonic == location.mnemonic == "lea" and
          literal.op_str.startswith("rdi,") and location.op_str.startswith("rdx,") and
          rip(literal) == msg and rip(location) == loc, "arguments")
    check(read(".rodata", msg, len(MSG)) == MSG and size.mnemonic == "mov" and
          size.op_str == "esi, 0x2f", "message")
    check(rel[loc] == 0x44abe5 and read(".data.rel.ro", loc+8, 16) ==
          struct.pack("<QII", len(PATH), 60, 21), "location")
    check(call.mnemonic == "call" and rip(call) == 0x64df6b8 and
          rel[rip(call)] == PANIC, "panic target")
    return branch, cold, call.address, code[cold-start:call.address+call.size-start]


def public_probe(folder):
    lock = tomllib.loads((WAVE / "harness/w_revm41/Cargo.lock").read_text())
    sources = {}
    for name, version in [("nonmax", "0.5.5"), ("revm-state", "41.0.0")]:
        pkg, = [p for p in lock["package"] if p["name"] == name and p["version"] == version]
        base = f"{name}-{version}"
        raw = (folder / (base+".crate")).read_bytes()
        check(digest(raw) == pkg["checksum"], base)
        print(base, digest(raw))
        with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as tar:
            sources[name] = tar.extractfile(base+"/src/lib.rs").read()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        wd = Path(tmp)
        (wd/"nonmax.rs").write_bytes(sources["nonmax"])
        lines = sources["revm-state"].splitlines(keepends=True)
        # Preserve coordinates, isolating the import and complete TransactionId definition.
        unit = b"\n"*19 + lines[19] + b"\n"*3 + b"".join(lines[23:63])
        (wd/"probe.rs").write_bytes(unit + b"\n#[no_mangle] pub fn advance(x: &mut TransactionId){ x.increment() }\n")
        rust = ["rustc", "+1.95.0", "-O"]
        subprocess.run(rust + ["--edition=2018", "--crate-type=rlib", "nonmax.rs"], cwd=wd, check=True)
        subprocess.run(rust + ["--edition=2021", "--crate-type=lib", "--emit=obj",
                               "--extern", "nonmax=libnonmax.rlib", "probe.rs"], cwd=wd, check=True)
        obj = ELFFile(BytesIO((wd/"probe.o").read_bytes()))
    code = obj.get_section_by_name(".text.advance").data()
    print("advance.o text", code.hex())
    check([(o.mnemonic, o.op_str) for o in MD.disasm(code[:10], 0)] == [
        ("mov", "eax, dword ptr [rdi]"), ("dec", "eax"), ("je", "9"),
        ("mov", "dword ptr [rdi], eax"), ("ret", ""), ("push", "rax")], "probe branch")
    rela = obj.get_section_by_name(".rela.text.advance")
    syms = obj.get_section(rela["sh_link"])
    check([(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rela.iter_relocations()]
          == [(13, 2, -4), (20, 2, -4), (31, 9, -4)], "probe relocations")
    msg, loc, panic = [syms.get_symbol(r["r_info_sym"]) for r in rela.iter_relocations()]
    loc_sec = obj.get_section(loc["st_shndx"])
    path_ref, = obj.get_section_by_name(".rela"+loc_sec.name).iter_relocations()
    path_sym = syms.get_symbol(path_ref["r_info_sym"])
    check((path_ref["r_offset"], path_ref["r_info_type"], path_ref["r_addend"]) == (0, 1, 0)
          and obj.get_section(path_sym["st_shndx"]).data() == b"probe.rs\0", "probe filename")
    check(obj.get_section(msg["st_shndx"]).data() == MSG and
          obj.get_section(loc["st_shndx"]).data()[8:] == struct.pack("<QII", 8, 60, 21)
          and panic.name.endswith("4core9panicking9panic_fmt"), "probe symbols")
    print("probe", panic.name, "probe.rs:60:21")
    return code[10:]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archives", type=Path)
    args = parser.parse_args()
    data = Path("artifacts/node/115/hl-node").read_bytes()
    check(digest(data) == SHA, "node digest")
    print("RE-002 #3929 node115", SHA)
    provenance(data)
    elf = ELFFile(BytesIO(data))
    sections = {s.name: s for s in elf.iter_sections()}

    def read(name, va, n):
        s = sections[name]
        off = va-s["sh_addr"]
        check(0 <= off <= s["sh_size"]-n, name)
        p = s["sh_offset"]+off
        return data[p:p+n]

    rel = {a: v for a, t, v in struct.iter_unpack("<QQq", sections[".rela.dyn"].data()) if t == 8}
    check({a for a, v in rel.items() if v == 0x44abe5} == {s[2] for s in SITES.values()}, "locations")
    bss = sections[".bss"]
    check(bss["sh_addr"] <= 0x64ffe90 < bss["sh_addr"]+bss["sh_size"], "BSS")
    prior(read, rel)
    with open("work/index/node-115-fde.tsv") as f:
        rows = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")
                if int(r["start_va"], 16) in SITES or r["start_va"] == hex(PANIC)}

    def body(start):
        row = rows[start]
        va = int(row["fde_va"], 16)
        _, delta, pc, n = struct.unpack("<IIiI", read(".eh_frame", va, 16))
        cie = va+4-delta
        prefix = read(".eh_frame", cie, 25)
        # Only the two observed CIE layouts, both pcrel sdata4.
        check((cie == 0x103d604 and prefix[8:14] == b"\x01zPLR\0" and prefix[24] == 27) or
              (cie == 0xca6ed8 and prefix[8:12] == b"\x01zR\0" and prefix[16] == 27), "CIE")
        check(va+8+pc == start and start+n == int(row["end_va"], 16), "FDE")
        return read(".text", start, n)

    helper = body(PANIC)
    check(digest(helper) == "28fc3434a04bb9e49d5a0164306a5c31abf6bce26425d99d27031ac1c9beb2e3",
          "catalogue panic_fmt")
    sink = list(MD.disasm(helper, PANIC))[-1]
    check(sink.mnemonic == "call" and rel[rip(sink)] == 0x5c826c0, "unwind edge")
    print("GOT 0x64df6b8 -> 0x1680e80 -> GOT 0x64e1f30 -> 0x5c826c0")
    probe = public_probe(args.archives) if args.archives else None
    for a, (load, mem, loc, msg) in SITES.items():
        code = body(a)
        branch, cold, call, block = boundary(code, a, read, rel)
        print(f"{a:#x}+{len(code)} {load:#x} [{mem}] je@{branch.address:#x} -> {cold:#x}"
              f" msg={msg:#x} loc={loc:#x} call={call:#x} {block.hex()}")
        if probe:
            # Evaluate object PC32/GOTPCREL using the independently checked target bindings.
            linked = bytearray(probe)
            for offset, dest in [(3, msg), (10, loc), (21, 0x64df6b8)]:
                struct.pack_into("<i", linked, offset, dest-4-(cold+offset))
            check(linked == block, "linked cold block")
            print("  object raw differences", [i for i in range(len(block)) if probe[i] != block[i]],
                  "after binding 0/25")
    a = next(iter(SITES))
    code = bytearray(body(a))
    branch = boundary(code, a, read, rel)[0]
    code[branch.address-a+branch.size-branch.imm_size-1] ^= 1  # JE -> JNE
    for bad, pointers, why in [(code, rel, "zero edge"),
                               (body(a), rel | {0x64df6b8: 0x5c826c0}, "panic target")]:
        try:
            boundary(bad, a, read, pointers)
        except ValueError as exc:
            check(str(exc) == why, "unexpected control failure")
            print("rejected", why)
        else:
            raise ValueError("accepted corruption")


if __name__ == "__main__":
    main()
