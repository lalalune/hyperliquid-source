"""RE-002 static boundary replay. Run from the repository root."""
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SRC = Path("src/node115-db/vendor/bzip2-sys-0.1.13+1.0.8")
C = SRC / "bzip2-1.0.8"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ERROR = 0x161dcf0
FLAGS = "-O3 -fPIC -ffunction-sections -fdata-sections -D_FILE_OFFSET_BITS=64"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def packet(name):
    return HERE.parent / ("RE-002-node115-" + name)


def report(name):
    data = json.loads((packet(name) / "linked-comparison.json").read_text())
    assert data["target_sha256"] == SHA
    return data


def provenance(raw, elf):
    inv = json.loads((packet("vendor-inventory") / "inventory.json").read_text())
    facts = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_text())
    row, = [r for r in inv["vendored"] if r["directory"] == "bzip2-sys"]
    fact, = [r for r in facts["facts"] if r["key"] == "crate.z_vendor_dir"
             and r["value"]["dir"] == row["directory"]]
    assert row["version_in_path"] is fact["value"]["version_in_path"] is None
    assert row["source_files"] == ["lib.rs"]
    suffix = b"z_vendor/bzip2-sys/lib.rs"
    off = raw.index(suffix)
    assert raw.count(suffix) == 1 and off == int(fact["evidence"]["file_offset"], 16)
    path = b"/home/ubuntu/hl/code_Mainnet/" + suffix
    slot = 0x64043a8
    rel = elf.get_section_by_name(".rela.dyn")
    ptr, = [a for p, t, a in struct.iter_unpack("<QQq", rel.data()) if p == slot and t == 8]
    ro = elf.get_section_by_name(".rodata")
    assert ptr == raw.index(path) + ro["sh_addr"] - ro["sh_offset"]
    dr = elf.get_section_by_name(".data.rel.ro")
    size, line, col = struct.unpack_from("<QII", dr.data(), slot - dr["sh_addr"] + 8)
    local, = [n for n, s in enumerate((SRC / "lib.rs").read_text().splitlines(), 1)
              if 'panic!("bz internal error:' in s]
    assert (size, line, col, local) == (len(path), 74, 5, 73)
    print("path offset", hex(off), "location", hex(slot), line, col, "local panic line", local)
    for f in [SRC / "lib.rs", SRC / "build.rs", C / "bzlib.h", C / "bzlib_private.h"]:
        print(f.name, digest(f.read_bytes()))


def frames(elf, wanted):
    base = elf.get_section_by_name(".eh_frame")["sh_addr"]
    rows = {}
    proc = subprocess.Popen(["readelf", "-wf", NODE], stdout=subprocess.PIPE, text=True)
    for line in proc.stdout:
        if " FDE " in line and " pc=" in line:
            a, b = (int(x, 16) for x in line.split(" pc=")[1].split(".."))
            if a in wanted:
                assert a not in rows
                rows[a] = (b, base + int(line.split()[0], 16))
    assert proc.wait() == 0 and rows.keys() == wanted
    return rows


def decode(data, a):
    ins = list(md.disasm(data, a))
    assert ins[-1].address + ins[-1].size == a + len(data)
    return ins


def destination(i):
    assert i.bytes[0] in (0xe8, 0xe9) and i.size == 5
    value = i.address + 5 + struct.unpack("<i", i.bytes[1:])[0]
    assert i.operands[0].imm == value
    return value


def argument(ins, j, reg):
    # Demand a straight-line suffix and the nearest write to the argument.
    aliases = {
        "edi": {"rdi", "edi", "di", "dil"},
        "esi": {"rsi", "esi", "si", "sil"},
        "ecx": {"rcx", "ecx", "cx", "cl", "ch"},
        "edx": {"rdx", "edx", "dx", "dl", "dh"},
    }[reg]
    for k in range(j - 1, max(-1, j - 25), -1):
        i = ins[k]
        assert not any(i.group(g) for g in (cs.CS_GRP_CALL, cs.CS_GRP_JUMP, cs.CS_GRP_RET))
        if aliases.intersection(i.reg_name(r) for r in i.regs_access()[1]):
            assert i.op_str.startswith(reg + ", ")
            if i.mnemonic == "xor" and i.op_str == reg + ", " + reg:
                return k, 0
            assert i.mnemonic == "mov" and i.operands[1].type == cs.CS_OP_IMM
            return k, i.operands[1].imm
    raise ValueError(reg)


def edges(text, base, targets):
    result = {}
    for m in re.finditer(rb"[\xe8\xe9](?=(....))", text, re.S):
        pc = base + m.start()
        dest = pc + 5 + struct.unpack("<i", m[1])[0]
        if dest in targets:
            result[pc] = dest
    return result


def stream(a, ins, build, symbols):
    index = {i.address: j for j, i in enumerate(ins)}
    found = {}
    print(hex(a), build["unit"])
    for off, kind, name, target, addend in build["fields"]:
        if not name.startswith("BZ2_bz"):
            continue
        pc = a + off - 1
        j = index[pc]
        i = ins[j]
        assert (kind, target, addend) == (4, symbols[name], -4)
        assert i.mnemonic == "call" and destination(i) == target
        found[pc] = target
        msg = [hex(pc), i.bytes.hex(), name, hex(target)]
        if name.endswith("End"):
            print(*msg)
            continue
        enc = "Compress" in name
        init = name.endswith("Init")
        if init or enc:
            regs = (["esi", "edx", "ecx"] if enc else ["esi", "edx"]) if init else ["esi"]
            args = [argument(ins, j, r)[1] for r in regs]
            assert args == (([1, 0, 30] if enc else [0, 0]) if init else [2])
            msg.append(str(args))
        if init or not enc:
            test, branch = ins[j+1:j+3]
            assert (test.mnemonic, test.op_str) == ("test", "eax, eax")
            assert branch.mnemonic in (("je", "jne") if init else ("je",))
            taken = branch.operands[0].imm
            assert taken in index
            zero = taken if branch.mnemonic == "je" else ins[j+3].address
            msg.append("zero=" + hex(zero))
        if not init:
            k = j + (1 if enc else 3)
            cmp, branch, setup, end = ins[k:k+4]
            assert (cmp.mnemonic, cmp.op_str, branch.mnemonic) == ("cmp", "eax, 4", "je")
            success = branch.operands[0].imm
            assert success in index and setup.mnemonic == "mov"
            assert end.mnemonic == "call" and destination(end) == symbols[name + "End"]
            msg.append("four=" + hex(success) + " other_cleanup=" + hex(end.address))
        print(*msg)
    return found


def check_site(data, va, linked, code):
    site = decode(data, va)
    assert destination(site[-1]) == ERROR
    if argument(site, len(site)-1, "edi")[1] != code:
        raise ValueError("wrong error code")
    assert data == linked


def callbacks(tmp, symbols, bodies, hashes):
    found = {}
    codes = set()
    controls = total = before = 0
    for unit in ["blocksort", "compress", "decompress", "huffman", "bzlib"]:
        src = C / (unit + ".c")
        print(src.name, digest(src.read_bytes()))
        obj = tmp / "unit.o"
        subprocess.run(["gcc", *FLAGS.split(), "-DBZ_NO_STDIO", "-c", src, "-o", obj], check=True)
        if unit == "blocksort":
            stdio = tmp / "stdio.o"
            subprocess.run(["gcc", *FLAGS.split(), "-c", src, "-o", stdio], check=True)
            with stdio.open("rb") as f:
                syms = ELFFile(f).get_section_by_name(".symtab")
                assert syms.get_symbol_by_name("BZ2_bz__AssertH__fail")
                assert not syms.get_symbol_by_name("bz_internal_error")
                print("stdio alternative blocksort references BZ2_bz__AssertH__fail")
        with obj.open("rb") as handle:
            elf = ELFFile(handle)
            for rel in elf.iter_sections():
                if not rel.name.startswith(".rela.text."):
                    continue
                symtab = elf.get_section(rel["sh_link"])
                calls = [r for r in rel.iter_relocations()
                         if symtab.get_symbol(r["r_info_sym"]).name == "bz_internal_error"]
                if not calls:
                    continue
                name = rel.name.removeprefix(".rela.text.")
                a = symbols[name]
                data = elf.get_section(rel["sh_info"]).data()
                assert len(data) == len(bodies[a])
                assert digest(data) == hashes[name]
                source = decode(data, a)
                target = decode(bodies[a], a)
                index = {i.address: j for j, i in enumerate(source)}
                for r in calls:
                    off = r["r_offset"]
                    assert (r["r_info_type"], r["r_addend"]) == (4, -4)
                    pc = a + off - 1
                    j = index[pc]
                    k, code = argument(source, j, "edi")
                    assert (k, code) == argument(target, j, "edi")
                    assert code not in codes
                    codes.add(code)
                    start = source[k].address - a
                    linked = data[start:off] + struct.pack("<i", ERROR - pc - 5)
                    actual = bodies[a][start:off+4]
                    check_site(actual, a + start, linked, code)
                    total += len(actual)
                    before += sum(x == y for x, y in zip(data[start:off+4], actual))
                    found[pc] = ERROR
                    print(name, hex(pc), target[j].mnemonic, code, linked.hex())
                    # Change the actual EDI immediate, leaving the branch intact.
                    corrupt = bytearray(actual)
                    corrupt[source[k].imm_offset] ^= 1
                    try:
                        check_site(bytes(corrupt), a + start, linked, code)
                    except ValueError as err:
                        assert str(err) == "wrong error code"
                        controls += 1
                    else:
                        raise AssertionError("accepted changed EDI")
    assert codes == set(range(1001, 1008)) | {2002, 3001, 3004, 3005, 3006, 3007, 4001, 4002}
    print("callback slices bytes", total, "equal before", before, "after", total)
    print("changed EDI rejected", controls)
    return found


def main():
    raw = NODE.read_bytes()
    assert digest(raw) == SHA
    print("RE-002 #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    for tool in ["gcc", "readelf"]:
        print(subprocess.check_output([tool, "--version"], text=True).splitlines()[0])
    print(FLAGS, "-DBZ_NO_STDIO")
    c = report("bzip2-c-link")
    start = c["sections"][".code"]["va"]
    symbols = {r["symbol"]: start + r["offset"] for r in c["records"]}
    api = {a for name, a in symbols.items() if name.startswith("BZ2_bz")}
    assert len(api) == 6
    with NODE.open("rb") as handle:
        elf = ELFFile(handle)
        provenance(raw, elf)
        section = elf.get_section_by_name(".text")
        text, base = section.data(), section["sh_addr"]
        hits = edges(text, base, api | {ERROR})
        callers = {0x5db0df0, 0x5e21b00, 0x60e40e0, 0x616c010}
        bounds = frames(elf, callers | set(symbols.values()) | {ERROR})
    bodies = {a: text[a-base:b-base] for a, (b, _) in bounds.items()}
    for a, (b, fde) in sorted(bounds.items()):
        print("FDE", hex(fde), hex(a), hex(b), digest(bodies[a]))
    linked = (packet("bzip2-c-link") / "linked-code.bin").read_bytes()
    assert digest(linked) == c["sections"][".code"]["sha256"]
    assert linked == text[start-base:start-base+len(linked)]
    for r in c["records"]:
        body = bodies[symbols[r["symbol"]]]
        assert digest(body) == r["sha256"] and len(body) == r["length"]
    rust = report("bzip2-sort-error-link")
    callback, = [r for r in rust["records"] if r["start"] == ERROR]
    assert digest(bodies[ERROR]) == callback["sha256"]
    ins = decode(bodies[ERROR], ERROR)
    assert ins[-1].mnemonic == "call"
    assert any(i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")
               and i.address + i.size + i.disp == 0x64043a8 for i in ins)
    seen = {}
    for suffix in ["source-link", "text-tail"]:
        name = "rocksdb-snappy-" + suffix
        code = (packet(name) / "linked-code.bin").read_bytes()
        for r in report(name)["records"]:
            a = r["start"]
            if a not in callers:
                continue
            assert bounds[a] == (r["end"], r["fde"])
            assert digest(bodies[a]) == r["sha256"]
            assert bodies[a] == code[r["offset"]:r["offset"]+len(bodies[a])]
            seen.update(stream(a, decode(bodies[a], a), r["builds"][0], symbols))
    assert len(seen) == 19
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        hashes = {r["symbol"]: r["source_sha256"] for r in c["records"]}
        errors = callbacks(Path(tmp), symbols, bodies, hashes)
    assert len(errors) == 15 and hits == seen | errors
    print("text E8/E9 resolved", len(hits), "stream", len(seen), "callback", len(errors))


if __name__ == "__main__":
    main()
