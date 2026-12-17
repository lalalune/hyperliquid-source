"""Run from repository root with Python 3.11+ and assertions enabled."""
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node")
assert hashlib.sha256(node.read_bytes()).hexdigest() == digest
elf = ELFFile(node.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
print("node115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
compiler = subprocess.check_output(["rustc", "+1.95.0", "-V"]).strip()
comment = elf.get_section_by_name(".comment").data()
assert compiler.replace(b"rustc ", b"rustc version ") in comment and b"LLD 22.1.2" in comment
print(compiler.decode(), "target LLD 22.1.2")


def section(name):
    sec = elf.get_section_by_name(name)
    return sec["sh_addr"], sec.data()


text_va, text = section(".text")
ro_va, ro = section(".rodata")
data_va, data = section(".data.rel.ro")
eh_va, eh = section(".eh_frame")
relative = {a: v for a, t, v in struct.iter_unpack("<QQq", section(".rela.dyn")[1]) if t == 8}
inventory = json.loads((packet.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((packet.parent / "RE-002-build-provenance/provenance-115.json").read_text())
assert inventory["target"]["sha256"] == prov["sha256"] == digest
item, = [x for x in inventory["vendored"] if x["directory"] == "bitvec"]
fact, = [x for x in prov["facts"] if x["key"] == "crate.z_vendor_dir"
         and x["value"]["dir"] == "bitvec"]
assert item["version_in_path"] is fact["value"]["version_in_path"] is None
prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/bitvec/"
paths = {ro_va+m.start(): m[1].decode() for m in re.finditer(prefix+rb"([a-z/]+\.rs)\0", ro)}
assert sorted(paths.values()) == sorted(item["source_files"])
assert len(paths) == fact["evidence"]["occurrences"] == 6
assert min(paths) + prefix.index(b"z_vendor") == int(fact["evidence"]["file_offset"], 16)
assert b"z_forks/bitvec/" not in ro


def location(a):
    n, line, col = struct.unpack_from("<QII", data, a-data_va+8)
    idx = relative[a]-ro_va
    path = ro[idx:idx+n].decode()
    assert ro[idx+n] == 0
    return path, line, col


records = {a: location(a) for a, p in relative.items() if p in paths}
assert len(records) == 12
for a, (path, line, col) in sorted(records.items()):
    assert path == prefix.decode() + paths[relative[a]]
    print("location", hex(a), paths[relative[a]], line, col)

names = dict(partial_head=0x5bdf110, partial_tail=0x5bdf1a0, empty=0x5bdf210,
             major=0x5bdf230, minor=0x5bdf310, spanning=0x5bdf370)
caller = 0x5bdf610
helpers = {"shl": 0x1681e00, "sub": 0x1681e40}
wanted = set(names.values()) | set(helpers.values()) | {caller}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
bodies = {}
ins = {}
with open("work/index/node-115-fde.tsv") as rows:
    next(rows)
    for row in rows:
        fields = row.split()
        start = int(fields[0], 16)
        if start not in wanted:
            continue
        # These FDEs have pcrel sdata4 initial locations and 4-byte ranges.
        fde = int(fields[4], 16)
        delta, size = struct.unpack_from("<iI", eh, fde-eh_va+8)
        assert fde+8+delta == start and start+size == int(fields[1], 16)
        code = text[start-text_va:start-text_va+size]
        decoded = {i.address: i for i in md.disasm(code, start)}
        assert sum(i.size for i in decoded.values()) == size
        for i in decoded.values():
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
                assert i.operands[0].imm in decoded
        bodies[start] = code
        ins.update(decoded)
assert set(bodies) == wanted


def rip(i):
    assert any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
               for o in i.operands)
    return i.address + i.size + i.disp


# Discover the selector edges in instruction order, including both cmove arms.
edges = [(pc, rip(i)) for pc, i in sorted(ins.items()) if caller <= pc < 0x5bdf6e8
         and i.mnemonic == "lea" and i.disp_size == 4 and "rip" in i.op_str]
assert [v for _, v in edges] == [names[k] for k in
    ("partial_head", "empty", "spanning", "partial_tail", "minor", "major")]
for pc, dest in edges:
    print("selector", hex(pc), ins[pc].op_str.split(",")[0], hex(dest))
assert (ins[0x5bdf6d0].mnemonic, ins[0x5bdf6d0].op_str) == ("cmove", "r9, rcx")
assert (ins[0x5bdf6e8].mnemonic, ins[0x5bdf6e8].op_str) == ("call", "r9")
assert rip(ins[0x5bdf8c5]) == 0x64bf0c8
assert records[0x64bf0c8][1:] == (1585, 3)
print("caller", hex(caller), len(bodies[caller]), hashlib.sha256(bodies[caller]).hexdigest(),
      "call r9 @0x5bdf6e8")
for kind, addr in helpers.items():
    msg = rip(ins[addr+7])-ro_va
    expected = b"attempt to " + (b"subtract" if kind == "sub" else b"shift left") + b" with overflow"
    assert ro[msg:msg+len(expected)] == expected
    print("helper", hex(addr), expected.decode())


def object_location(obj, sec):
    _, n, line, col = struct.unpack("<QQII", sec.data())
    rel, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
    assert rel["r_info_type"] == 1 and rel["r_offset"] == 0
    sym = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
    pos = sym["st_value"] + rel["r_addend"]
    path = obj.get_section(sym["st_shndx"]).data()[pos:pos+n].decode()
    return path, line, col


def compare(obj, name, sec, target, verbose=True):
    addr = names[name]
    raw = sec.data()
    assert len(raw) == len(target)
    rels = obj.get_section_by_name(".rela"+sec.name)
    fields = set()
    mismatches = []
    for rel in rels.iter_relocations() if rels else ():
        off = rel["r_offset"]
        assert rel["r_addend"] == -4 and raw[off:off+4] == bytes(4)
        sym = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
        dest = addr+off+4+struct.unpack_from("<i", target, off)[0]
        if rel["r_info_type"] == 2:
            i = ins[addr+off-3]
            assert i.mnemonic == "lea" and rip(i) == dest and sym["st_value"] == 0
            path, line, col = object_location(obj, obj.get_section(sym["st_shndx"]))
            actual, ln, column = location(dest)
            suffix = actual.split("/bitvec/")[-1] if dest in records else "library/core/src/ops/bit.rs"
            assert path.endswith("/"+suffix) and actual.endswith("/"+suffix)
            assert column == col
            if line != ln:
                mismatches.append((suffix, line, ln))
            detail = f"{suffix} object={line}:{col} target={ln}:{column}"
        else:
            assert rel["r_info_type"] == 9
            i = ins[addr+off-2]
            assert i.mnemonic == "call" and rip(i) == dest
            kind, = [k for k in helpers if "panic_const_"+k+"_overflow" in sym.name]
            assert relative[dest] == helpers[kind]
            detail = f"{kind} -> {relative[dest]:#x}"
        assert i.disp_size == 4 and i.address+i.disp_offset == addr+off
        fields.update(range(off, off+4))
        if verbose:
            print(name, f"+{off:#x} -> {dest:#x}", detail)
    diff = [j for j, (x, y) in enumerate(zip(raw, target)) if x != y]
    assert set(diff) <= fields, "non-relocation difference"
    print(name, hex(addr), len(raw), hashlib.sha256(target).hexdigest(),
          "raw_diff", ",".join(map(str, diff)) or "-", "field_bytes", len(fields))
    return mismatches, len(fields), len(diff)


def build(folder):
    with tempfile.TemporaryDirectory(dir="work") as dest:
        cmd = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "-j2",
               "--manifest-path", str(folder/"Cargo.toml"), "--target-dir", dest, "--", "--emit=obj"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stderr[-2000:])
        objpath, = Path(dest).glob("release/deps/domain_probe-*.o")
        with objpath.open("rb") as stream:
            obj = ELFFile(stream)
            # The separate set() probe emits the same bounds assertion as the caller.
            bounds = []
            for rel in obj.get_section_by_name(".rela.text.inspect_bounds").iter_relocations():
                sym = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
                if rel["r_info_type"] == 2:
                    section_ref = obj.get_section(sym["st_shndx"])
                    if section_ref.name.startswith(".data.rel.ro") and section_ref.data_size == 24:
                        bounds.append(object_location(obj, section_ref))
            (path, line, col), = bounds
            assert path.endswith("/src/slice.rs") and col == 3
            assert line == (1585 if folder == packet else 1601)
            print("bounds src/slice.rs", line, col, "target", *records[0x64bf0c8][1:])
            failures = []
            total = masked = different = 0
            for name, addr in names.items():
                sec, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN6bitvec6domain")
                        and name+"17h" in s.name]
                errors, mask, diff = compare(obj, name, sec, bodies[addr])
                failures.extend(errors)
                total += len(bodies[addr])
                masked += mask
                different += diff
                if name == "minor":
                    for pos in (0x11, 0x45):
                        bad = bytearray(bodies[addr])
                        bad[pos] ^= 1
                        try:
                            compare(obj, name, sec, bad, verbose=False)
                        except AssertionError:
                            print("rejected minor xor 1 at", hex(pos))
                        else:
                            raise ValueError("corrupt input accepted")
            print("bytes", total, "raw differences", different, "relocation bytes", masked,
                  "equal outside", total-masked, "coordinate differences", failures)
            assert (total, masked, different) == (592, 88, 66)
            return failures


print("registry bitvec 1.0.1")
assert build(packet) == []
print("checkout bitvec 1.1.1")
assert sorted(build(packet/"comparison")) == [
    ("src/domain.rs", n+1, n) for n in (416, 420, 455, 474)]
print("PASS")
