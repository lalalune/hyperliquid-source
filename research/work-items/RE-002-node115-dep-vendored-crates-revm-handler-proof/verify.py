"""Static #115 handler check. Supply both .crate files to also replay rustc."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
W2 = ITEMS / "RE-002-node115-zforks-wave2-byte-matches"
W3 = ITEMS / "RE-002-node115-thinlto-wave3-census"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rip(i):
    require(i.modrm & 199 == 5, "RIP-relative operand")
    return i.address + i.size + i.disp


def check_sum(code, site, loc):
    ins = iter(MD.disasm(code, site))
    lea = next(ins)
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rdi,") and
            rip(lea) == loc, "location")
    first = next(ins)
    carry = next(ins)
    second = next(ins)
    while second.mnemonic == "mov" and second.op_str.startswith("qword ptr [rsp"):
        second = next(ins)
    carry2 = next(ins)
    require(first.mnemonic == second.mnemonic == "add" and
            first.operands[0].size == second.operands[0].size == 8 and
            first.operands[0].reg == second.operands[0].reg and
            first.reg_name(first.operands[0].reg) in ("r12", "r13", "r14", "r15"),
            "accumulator")
    require(carry.mnemonic == carry2.mnemonic == "jb" and
            carry.operands[0].imm == carry2.operands[0].imm, "carry edges")
    return carry.operands[0].imm, carry2.address-site, first.op_str, second.op_str


def target():
    inv = json.loads((ITEMS/"RE-002-node115-vendor-inventory/inventory.json").read_text(encoding="utf-8"))
    prov = json.loads((ITEMS/"RE-002-build-provenance/provenance-115.json").read_text(encoding="utf-8"))
    path = ROOT / inv["target"]["path"]
    b = path.read_bytes()
    require(digest(b) == SHA == prov["sha256"] == inv["target"]["sha256"], "target")
    print("RE-002 #115", SHA, "capstone", capstone.__version__)
    vendor, = [d for d in inv["vendored"] if d["directory"] == "revm-handler"]
    fact, = [d for d in prov["facts"] if d["key"] == "crate.z_vendor_dir"
             and d["value"]["dir"] == "revm-handler"]
    require(vendor["version_in_path"] is fact["value"]["version_in_path"] is None,
            "version")
    with path.open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        base = text["sh_addr"]
        delta = base - text["sh_offset"]
        ro = elf.get_section_by_name(".data.rel.ro")
        rel = dict((x, a) for x, t, a in struct.iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8)
        eh = elf.get_section_by_name(".eh_frame")
        require(eh["sh_addr"] == eh["sh_offset"], "unwind mapping")
    prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/revm-handler/"
    require(b.count(prefix) == fact["evidence"]["occurrences"] == 3 and
            b.index(b"z_vendor/revm-handler/") == int(fact["evidence"]["file_offset"], 16),
            "path census")
    locations = set()
    coords = {}
    for name in vendor["source_files"]:
        path_bytes = prefix + name.encode()
        va = b.index(path_bytes + b"\0")
        rows = []
        for x, a in rel.items():
            if a == va:
                off = x - ro["sh_addr"]
                require(0 <= off <= ro["sh_size"]-24, "location bounds")
                size, line, col = struct.unpack_from("<QII", b, ro["sh_offset"]+off+8)
                require(size == len(path_bytes), "path length")
                rows.append((line, col))
                if (name, line, col) == ("src/post_execution.rs", 90, 24):
                    locations.add(x)
        coords[name] = sorted(set(rows))
        require(all(rows.count(c) == 3 for c in coords[name]), "triples")
        print(name, hex(va), len(rows), coords[name])
    require(sum(map(len, coords.values())) == 13, "coordinates")

    starts = {0x2962aa0, 0x29a1290, 0x433e7a0, 0x4345480, 0x54647c0}
    helper = 0x1681da0
    records = [r for r in json.loads((W2/"records.json").read_text(encoding="utf-8"))["records"]
               if r["crate"] == "revm-handler"]
    wanted = starts | {helper} | {r["start"] for r in records}
    bounds = {}
    with (ROOT/"work/index/node-115-fde.tsv").open() as f:
        next(f)
        for row in f:
            fields = row.split()
            a = int(fields[0], 16)
            if a in wanted:
                p = int(fields[4], 16)
                # #115 .eh_frame pcrel sdata4 initial_location, 4-byte range
                disp, n = struct.unpack_from("<iI", b, p+8)
                require(p+8+disp == a and a+n == int(fields[1], 16)
                        and base <= a < a+n <= base+text["sh_size"], "FDE")
                bounds[a] = a+n
    require(bounds.keys() == wanted, "missing FDE")
    bodies = (W2/"bodies.bin").read_bytes()
    require(len(records) == 4 and sum(r["size"] for r in records) == 1194, "wave2 count")
    for r in records:
        a, n, o = r["start"], r["size"], r["source_offset"]
        src, dst = bodies[o:o+n], b[a-delta:a-delta+n]
        require(bounds[a] == a+n and digest(src) == r["source_body_sha256"]
                and digest(dst) == r["target_body_sha256"], "wave2 hashes")
        mask = {i for x in r["relocations"]
                for i in range(x["offset"], x["offset"]+x["width"])}
        diff = {i for i in range(n) if src[i] != dst[i]}
        require(diff and diff <= mask, "wave2 relocation comparison")
        print("wave2", hex(a), n, "different", len(diff), "reloc bytes", len(mask),
              "outside", sorted(diff-mask))
    for a in sorted(starts):
        body = b[a-delta:bounds[a]-delta]
        ins = {i.address:i for i in MD.disasm(body, a)}
        require(sum(i.size for i in ins.values()) == len(body), "decode")
        lea, = [i for i in ins.values() if i.mnemonic == "lea" and
                i.modrm & 199 == 5 and rip(i) in locations]
        site = lea.address
        code = body[site-a:site-a+48]
        dest, offset, one, two = check_sum(code, site, rip(lea))
        call = ins[dest]
        require(call.mnemonic == "call" and rip(call) == 0x64df520 and
                rel[rip(call)] == helper, "panic call")
        print(hex(a), hex(bounds[a]), hex(site), hex(rip(lea)), one, "/", two,
              "both jb", hex(dest), "slot", hex(rip(call)))
    damaged = bytearray(code)
    damaged[offset+1] ^= 1  # near JB becomes JAE
    try:
        check_sum(bytes(damaged), site, rip(lea))
    except ValueError as e:
        require(str(e) == "carry edges", "unexpected rejection")
        print("rejected second JB -> JAE", hex(site+offset), e)
    else:
        raise ValueError("accepted changed branch")
    h = list(MD.disasm(b[helper-delta:bounds[helper]-delta], helper))
    message = b"attempt to add with overflow"
    require([i.mnemonic for i in h] == ["push","mov","mov","lea","mov","call"]
            and h[2].op_str == "rdx, rdi" and h[3].op_str.startswith("rdi,")
            and b[rip(h[3]):rip(h[3])+len(message)] == message
            and h[4].op_str == "esi, 0x39", "panic helper")
    print(hex(helper), hex(rip(h[3])), message.decode(), "next", hex(rel[rip(h[5])]))
    return coords


def sources(coords, paths):
    pins = [(W2/"w2_revm40", "20.0.3"), (W3/"w3_revm41", "41.0.0")]
    copies = []
    for (folder, version), archive in zip(pins, paths, strict=True):
        lock = tomllib.loads((folder/"Cargo.lock").read_text(encoding="utf-8"))
        pin, = [p for p in lock["package"] if p["name"] == "revm-handler"]
        require(version == pin["version"] and digest(Path(archive).read_bytes())
                == pin["checksum"], "archive lock")
        with tarfile.open(archive) as tar:
            def read(name):
                return tar.extractfile(f"revm-handler-{version}/{name}").read()
            vcs = json.loads(read(".cargo_vcs_info.json"))["git"]["sha1"]
            print(version, pin["checksum"], vcs)
            copies.append({name: read(name) for name in coords})
    require(copies[0] == copies[1], "source difference")
    for name, data in copies[0].items():
        print(name, digest(data))
        for line, col in coords[name]:
            print(line, col, data.splitlines()[line-1][col-1:col+20].decode().rstrip())
    line = copies[0]["src/post_execution.rs"].decode().splitlines()[89]
    template = (HERE/"probe.rs").read_text(encoding="utf-8")
    head, tail = template.split("    // INSERT")
    source = head + "\n"*(89-head.count("\n")) + line + tail
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        Path(tmp, "post_execution.rs").write_text(source, encoding="utf-8")
        for checks in ("yes", "no"):
            subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "-O",
                            "-C", "overflow-checks="+checks, "--emit", "obj",
                            "post_execution.rs"], cwd=tmp, check=True)
            with Path(tmp, "post_execution.o").open("rb") as f:
                obj = ELFFile(f)
                code = obj.get_section_by_name(".text.probe").data()
                ops = list(MD.disasm(code, 0))
                print("overflow-checks="+checks, code.hex(), " ".join(i.mnemonic for i in ops))
                edges = [i.operands[0].imm for i in ops if i.mnemonic == "jb"]
                if checks == "no":
                    require(not edges, "unchecked control")
                    continue
                require(edges == [ops[-2].address]*2 and ops[-2].mnemonic == "lea"
                        and ops[-1].mnemonic == "call", "compiled edges")
                rela = obj.get_section_by_name(".rela.text.probe")
                loc, panic = list(rela.iter_relocations())
                sym = obj.get_section(rela["sh_link"])
                data = obj.get_section(sym.get_symbol(loc["r_info_sym"])["st_shndx"])
                pos = struct.unpack_from("<II", data.data(), 16)
                name = sym.get_symbol(panic["r_info_sym"]).name
                require(pos == (90, 24) and name.endswith("panic_const_add_overflow")
                        and panic["r_offset"] == ops[-1].address+2, "compiled panic")
                print("object", pos, name)


if __name__ == "__main__":
    coords = target()
    if len(sys.argv) > 1:
        sources(coords, sys.argv[1:])
