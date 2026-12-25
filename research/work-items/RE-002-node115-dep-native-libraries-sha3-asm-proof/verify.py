"""Offline, read-only ELF comparisons. Run from repository root with assertions."""
import csv
import hashlib
import io
import json
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PIN = "dd5dc2c0d691cbf7595cde551ced329cca99c2387c2cbc97754c5d0cd045d3ee"
PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/keccak-asm/src/state.rs"
STARTS = (0x143d110, 0x1441040, 0x1702ac0, 0x26746c0, 0x467f040, 0x57c1c40)
PANIC = "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_sub_overflow"
TARGETS = {"KECCAK_ASM_SHA3_absorb": 0x633a380, "KECCAK_ASM_SHA3_squeeze": 0x633a460,
           PANIC: 0x1681e40, "_rjem_sdallocx": 0x635de30}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"]).decode()
    assert "host: x86_64-unknown-linux-gnu" in version and "59807616e1fa254" in version
    print(version.strip(), "capstone", cs.__version__, "elftools", elftools.__version__)
    archive = Path("work/sha3/k.crate").read_bytes()
    assert sha(archive) == PIN
    with tarfile.open(fileobj=io.BytesIO(archive)) as f:
        state = f.extractfile("keccak-asm-0.1.8/src/state.rs").read()
    print("keccak-asm 0.1.8", PIN, "state.rs", sha(state))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root / "state.rs").write_bytes(state)
        (root / "owned.rs").write_bytes((HERE / "owned.rs").read_bytes())
        cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-O",
               "-C", "overflow-checks=y", "--emit=obj", "-A", "dead_code",
               "--remap-path-prefix=state.rs=" + PATH.decode(), "owned.rs"]
        print(*cmd)
        subprocess.run(cmd, cwd=root, check=True)
        return ELFFile(io.BytesIO((root / "owned.o").read_bytes()))


def reloc(obj, section):
    symbols = obj.get_section_by_name(".symtab")
    for r in obj.get_section_by_name(".rela" + section).iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        assert sym["st_value"] == 0
        yield r["r_offset"], r["r_info_type"], name, r["r_addend"]


def bindings(elf, raw, windows, obj, loc):
    inv = json.loads((HERE.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
    [vendor] = [v for v in inv["vendored"] if v["directory"] == "keccak-asm"]
    assert vendor["source_files"] == ["src/state.rs"] and vendor["version_in_path"] is None
    facts = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_text())["facts"]
    [fact] = [v for v in facts if v["key"] == "crate.z_vendor_dir"
              and v["value"]["dir"] == "keccak-asm"]
    assert fact["value"]["version_in_path"] is None and raw.count(PATH) == 1
    assert int(fact["evidence"]["file_offset"], 16) == raw.index(PATH) + PATH.index(b"z_vendor")
    assert obj.get_section_by_name(".rodata.str1.1").data() == PATH + b"\0"
    assert list(reloc(obj, loc)) == [(0, 1, ".rodata.str1.1", 0)]
    location = obj.get_section_by_name(loc).data()
    assert location == struct.pack("<QQII", 0, len(PATH), 113, 40)
    [path] = list(elf.address_offsets(0x43fdc1))
    assert path == raw.index(PATH)
    native = HERE.parent / "RE-002-node115-keccak-native-link/linked-text.bin"
    assert sha(native.read_bytes()) == "67a848a6862bf18c57ae3f6297156b3f6d6a2f5668a05130deafe1804c39b875"
    assert read(0x633a000, 1613) == native.read_bytes()
    print("native 1613/1613", sha(native.read_bytes()))
    names = elf.get_section_by_name(".dynsym")
    slots = {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        if kind == 8 and add in TARGETS.values():
            [name] = [n for n, a in TARGETS.items() if a == add]
            w = windows[add]
            assert w["raw_equal"] and w["label"].endswith(name)
            assert sha(read(add, w["bytes"])) == w["target_body_sha256"]
            print(w["id"], hex(add), w["bytes"], w["target_body_sha256"])
        elif kind == 8 and add == 0x43fdc1:
            assert read(off + 8, 16) == location[8:]
            name = loc
        elif kind == 6 and names.get_symbol(r["r_info_sym"]).name in ("memcpy", "memset"):
            name = names.get_symbol(r["r_info_sym"]).name
            assert add == 0
        else:
            continue
        assert name not in slots
        slots[name] = off
    [resume] = [r["r_offset"] for r in elf.get_section_by_name(".rela.plt").iter_relocations()
                if r["r_info_type"] == 7 and names.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    plt = elf.get_section_by_name(".plt")
    [stub] = [a for a in range(plt["sh_addr"], plt["sh_addr"] + plt["sh_size"], 16)
              if read(a, 2) == b"\xff\x25" and a+6+struct.unpack("<i", read(a+2, 4))[0] == resume]
    slots["_Unwind_Resume"] = stub
    print("resume JUMP_SLOT", hex(resume), "PLT", hex(stub))
    return slots


def cfg(code, va, fields):
    ins = {i.address: i for i in MD.disasm(code, va)}
    todo, seen, refs = [va], set(), {}
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        nxt = pc + i.size
        if i.mnemonic in ("call", "lea"):
            op = i.operands[-1]
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                refs[nxt-va-4] = nxt + op.mem.disp
            elif i.mnemonic == "call":
                assert op.type == cs.CS_OP_IMM
                refs[nxt-va-4] = op.imm
            if pc-va == 0xcf:
                todo.append(va + 0x177)  # cleanup from verified LSDA
                continue
            if pc-va == 0x190:
                continue
        if i.group(cs.CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret"):
            todo.append(nxt)
    assert set(ins) - seen == {va + 0xd5} and ins[va + 0xd5].mnemonic == "ud2"
    assert sum(i.size for i in ins.values()) == len(code)
    assert refs == fields, "external edge mismatch"
    return len(seen)


def unwind(obj, rows):
    eh = obj.get_section_by_name(".eh_frame").data()
    lsda = obj.get_section_by_name(".gcc_except_table.owned").data()
    assert lsda.hex() == "ffff011100c8010000c8010df70200d501c0010000000000"
    assert list(reloc(obj, ".eh_frame"))[-2:] == [
        (84, 2, ".text.owned", 0), (93, 2, ".gcc_except_table.owned", 0)]
    fde = eh[76:]
    assert len(fde) == 76 and fde[4:8] == struct.pack("<I", 36)
    print("object FDE", fde.hex(), "PC32 +8 .text.owned +17 .gcc_except_table.owned")
    print("LSDA", lsda.hex())
    for va in STARTS:
        row = rows[va]
        assert row["section"] == ".text" and int(row["end_va"], 16) == va + 405
        f, c, l = [int(row[k], 16) for k in ("fde_va", "cie_va", "lsda_va")]
        assert c == 0x103d604 and read(c, 19) == eh[44:63] and read(c+23, 9) == eh[67:76]
        expected = (fde[:4] + struct.pack("<Ii", f+4-c, va-f-8) + fde[12:17]
                    + struct.pack("<i", l-f-17) + fde[21:])
        assert read(f, 76) == expected and read(l, 24) == lsda
        print(hex(va), "FDE", hex(f), "LSDA", hex(l), "100/100")


raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(raw) == NODE
print("#115", NODE)
elf = ELFFile(io.BytesIO(raw))
assert elf["e_machine"] == "EM_X86_64"


def read(va, size):
    [pos] = list(elf.address_offsets(va, size))
    return raw[pos:pos+size]


obj = build()
body = obj.get_section_by_name(".text.owned").data()
print("object .text.owned", len(body), sha(body), body.hex())
assert len(body) == 405
rels = list(reloc(obj, ".text.owned"))
[loc] = [name for _, kind, name, _ in rels if kind == 2]
windows = {w["start"]: w for w in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
           ["windows"] if w["start"] in (*STARTS, *TARGETS.values())}
slots = bindings(elf, raw, windows, obj, loc)
with open("work/index/node-115-fde.tsv") as fp:
    unwind(obj, {int(r["start_va"], 16): r for r in csv.DictReader(fp, delimiter="\t")})
fields = {}
for off, kind, name, add in rels:
    assert add == -4 and kind == (2 if name == loc else 4 if name == "_Unwind_Resume" else 9)
    assert body[off:off+4] == bytes(4)
    fields[off] = slots[name]
    print(off, {2: "PC32", 4: "PLT32", 9: "GOTPCREL"}[kind], name, add, hex(slots[name]))
assert len(fields) == 10
prior = HERE.parent / "RE-002-i3929-alloy-rlp-vendor-census"
records = json.loads((prior / "census.json").read_text())["records"]
saved = (prior / "bodies.bin").read_bytes()
total = 0
for va in STARTS:
    w = windows[va]
    [r] = [x for x in records if x["id"] == w["id"]]
    start = r["source_offset"]
    assert saved[start:start+405] == body and sha(body) == r["source_body_sha256"]
    assert r["relocations"] == [dict(offset=o, width=4, kind=k, addend=a) for o,k,n,a in rels]
    code = read(va, 405)
    count = cfg(code, va, fields)
    # Compare spans and relocation values separately, never rewrite instructions.
    cursor = 0
    for off, dest in fields.items():
        assert code[cursor:off] == body[cursor:off]
        assert code[off:off+4] == struct.pack("<i", dest - 4 - (va + off))
        cursor = off + 4
    assert code[cursor:] == body[cursor:]
    assert sha(code) == w["target_body_sha256"] == r["target_body_sha256"]
    diff = [j for j in range(405) if code[j] != body[j]]
    assert len(diff) == 405-r["raw_equal_bytes"]
    assert w["raw_equal_bytes"] in (405, r["raw_equal_bytes"])
    total += len(diff)
    print(w["id"], "reachable", count, "raw delta", len(diff), "placed 405/405", sha(code))
    bad = bytearray(code)
    bad[393] ^= 8
    try:
        cfg(bytes(bad), va, fields)
    except AssertionError as exc:
        assert str(exc) == "external edge mismatch"
    else:
        raise AssertionError("corrupt cleanup accepted")
assert total == 227
print("raw 2203/2430 placed 2430/2430 FDE+LSDA 600/600 cleanup corruptions rejected 6/6")
