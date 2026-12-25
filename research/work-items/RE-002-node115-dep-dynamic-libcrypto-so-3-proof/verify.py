"""Offline comparison only. No ELF loading or instruction rewriting."""
import hashlib
import io
import json
import struct
import tomllib
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
root = Path("research/work-items")
raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(raw) == digest
elf = ELFFile(io.BytesIO(raw))
section = elf.get_section_by_name
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
facts = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text())
inventory = json.loads((root / "RE-002-node115-vendor-inventory/inventory.json").read_text())
assert facts["sha256"] == inventory["target"]["sha256"] == digest
needed = [t.needed for t in section(".dynamic").iter_tags("DT_NEEDED")]
assert needed == next(f["value"] for f in facts["facts"] if f["key"] == "dynamic.needed")
print("NEEDED", *needed)
for row in inventory["vendored"]:
    if row["directory"] in ("openssl", "openssl-sys"):
        assert row["version_in_path"] is None
        for name in row["source_files"]:
            assert f'z_vendor/{row["directory"]}/{name}'.encode() in raw
        print(row["directory"], len(row["source_files"]), "unversioned source paths")
assert not any("openssl" in f["directory"] for f in inventory["forks"])

versions = {a["vna_other"]: (v.name, a.name)
            for v, aux in section(".gnu.version_r").iter_versions() for a in aux}
sym, ver = section(".dynsym"), section(".gnu.version")
imports = {}
relative = {}
got = section(".got")
for r in section(".rela.dyn").iter_relocations():
    slot = r["r_offset"]
    if not got["sh_addr"] <= slot < got["sh_addr"] + got["sh_size"]:
        continue
    if r["r_info_type"] == 8:
        relative.setdefault(r["r_addend"], []).append(slot)
    elif r["r_info_type"] == 6:
        j = r["r_info_sym"]
        idx = ver.get_symbol(j)["ndx"]
        if idx in versions:
            name = sym.get_symbol(j).name
            assert name not in imports and r["r_addend"] == 0
            imports[name] = (slot, *versions[idx])
crypto = sorted(n for n, v in imports.items() if v[1] == "libcrypto.so.3")
assert len(crypto) == 28
assert {imports[n][2] for n in crypto} == {"OPENSSL_3.0.0"}
assert next(f["value"] for f in facts["facts"]
            if f["key"] == "dynamic.max_symbol_versions")["OPENSSL"] == "3.0.0"
lock = root / "RE-002-i3922-tls-harness-unit-sweep/harness/Cargo.lock"
pins = {"openssl": "0.10.73", "openssl-sys": "0.9.118",
        "native-tls": "0.2.14", "tokio-native-tls": "0.3.1"}
packages = tomllib.loads(lock.read_text())["package"]
assert sorted((pkg["name"], pkg["version"]) for pkg in packages
              if pkg["name"] in pins) == sorted(pins.items())
print("comparison lock only", pins)
print("crypto GLOB_DAT", len(crypto), *crypto)
for name, lib in [("SSL_free", "libssl"), ("BIO_meth_free", "libcrypto")]:
    slot, provider, version = imports[name]
    assert (provider, version) == (lib + ".so.3", "OPENSSL_3.0.0")
    print(name, hex(slot), provider, version)

eh = section(".eh_frame")
frames = CallFrameInfo(io.BytesIO(eh.data()), eh["sh_size"], eh["sh_addr"],
                       DWARFStructs(True, 32, 8), for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
text = section(".text")


def frame(addr):
    f = frames._parse_entry_at(addr - eh["sh_addr"])
    assert isinstance(f, FDE)
    va, size = f["initial_location"], f["address_range"]
    assert text["sh_addr"] <= va and va+size <= text["sh_addr"]+text["sh_size"]
    off = text["sh_offset"] + va - text["sh_addr"]
    data = raw[off:off+size]
    ins = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in ins.values()) == size
    print("FDE", hex(addr), hex(va), size, sha(data))
    return va, data, ins


def direct(i):
    assert i.mnemonic in ("call", "jmp") and i.operands[0].type == cs.CS_OP_IMM
    return i.operands[0].imm


def rip(i):
    mem = i.operands[-1].mem
    assert mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + mem.disp


def registered(row, target):
    src = row["source"]
    data = Path(src["path"]).read_bytes()[src["offset"]:][:src["length"]]
    assert sha(data) == src["body_sha256"]
    assert sha(target) == row["target_body_sha256"] and len(data) == len(target)
    print(row["id"], "raw", sum(a == b for a, b in zip(data, target)), "/", len(data))
    return data


def helper(shard, address, target, label):
    path = Path("research/byte-windows") / ("dep-" + shard + "-02.json")
    assert str(path) in registry["shards"]
    row, = [x for x in json.loads(path.read_text())["windows"] if x["start"] == address]
    assert label in row["label"] and registered(row, target) == target


registry = json.loads(Path("research/byte-windows.json").read_text())
rows = {x["start"]: x for x in registry["windows"]}
# Disjoint witnesses. No outgoing operand from the MidHandshake body used.
other, _, callers = frame(0x115b7cc)
base = direct(callers[other + 0x522])
assert base == direct(callers[other + 0x752])
peer, _, a = frame(0x1168bc0)
io_drop = direct(a[peer + 68])
assert io_drop == direct(a[peer + 135])
slot = rip(a[peer + 58])
assert rip(a[peer + 90]) == slot
alloc, alloc_bytes, _ = frame(0x102d9c8)
assert relative[alloc] == [slot]
helper("native-libraries", alloc, alloc_bytes, "_rjem_sdallocx")
io_va, io_bytes, io_ins = frame(0x116606c)
assert io_va == io_drop
helper("rust-core", io_va, io_bytes, "std..io..error..Error")
assert all(rip(io_ins[io_va+k]) == slot for k in (105, 132, 179, 195))
print("peer io_drop", hex(io_drop), "allocator GOT", hex(slot), "RELATIVE", hex(alloc))

parent, pdata, p = frame(0x11654f8)
assert [(p[parent+k].mnemonic, p[parent+k].op_str) for k in (10, 27, 30, 36)] == [
    ("movzx", "eax, byte ptr [rdi + 0x68]"), ("cmp", "eax, 4"),
    ("jne", hex(parent+211)), ("lea", "rdi, [rbx + 0x70]")]
assert direct(p[parent+40]) == base
va, target, ins = frame(0xd77818)
assert va == base
source = registered(rows[base], target)
parent_source = registered(rows[parent], pdata)


def record(addr):
    ref = rows[addr]["relocations"]
    doc = json.loads(Path(ref["path"]).read_text())
    for key in ref["pointer"][:-1]:
        doc = doc[key]
    assert doc["start"] == addr and doc["source_body_sha256"] == rows[addr]["source"]["body_sha256"]
    return doc


def equation(body, actual, start, field, dest, kind, name):
    pos = field["offset"]
    assert field["kind"] == kind and field["width"] == 4 and field["addend"] == -4
    assert body[pos:pos+4] == bytes(4)
    expected = struct.pack("<i", dest + field["addend"] - (start + pos))
    observed = actual[pos:pos+4]
    assert observed == expected, name
    print(hex(start+pos), name, "kind", kind, "to", hex(dest), "expected=actual", expected.hex())


parent_diff = [k for k, pair in enumerate(zip(parent_source, pdata)) if pair[0] != pair[1]]
assert len(parent_diff) == 100 and parent_diff[:2] == [41, 42]
print("parent unequal offsets", *parent_diff)
edge = record(parent)["relocations"][0]
assert edge["offset"] == 41
equation(parent_source, pdata, parent, edge, base, 4, "MidHandshake")
r = record(base)
assert "MidHandshake" in r["source_symbol"]
print("compiler section", r["object"], sha(source))
print(source.hex())
diff = [k for k, (x, y) in enumerate(zip(source, target)) if x != y]
assert diff == [f["offset"]+j for f in r["relocations"] for j in range(4)]
assert len(diff) == 20 and r["raw_equal_bytes"] == 232
bindings = {"SSL_free": imports["SSL_free"][0], "BIO_meth_free": imports["BIO_meth_free"][0],
            "_rjem_sdallocx": slot, "io::Error": io_drop}
for f, ref in zip(r["relocations"], r["references"], strict=True):
    name = "io::Error" if "std..io..error..Error" in ref[0] else ref[0]
    equation(source, target, base, f, bindings[name], 4 if name == "io::Error" else 9, name)

# Traverse the actual branch edges. Stop at returns and both external tails.
def edges(code):
    pending, visited = [base], set()
    while pending:
        pc = pending.pop()
        if pc in visited:
            continue
        visited.add(pc)
        i = code[pc]
        if i.mnemonic == "ret" or (i.mnemonic == "jmp" and pc-base in (97, 236)):
            continue
        if i.group(cs.CS_GRP_JUMP):
            pending.append(i.operands[0].imm)
        if i.mnemonic != "jmp":
            pending.append(pc+i.size)
    assert visited == set(code)
    return len(visited)


def check_paths(code):
    def at(k):
        return code[base+k]

    def branch(k, op, to):
        i = at(k)
        assert i.mnemonic == op and i.operands[0].imm == base+to, "branch"

    assert at(31).op_str == "r14, rdi"
    assert at(73).op_str == "rax, r15"
    assert at(9).op_str == "r15, qword ptr [rdi]"
    for k, tag in [(12, 2), (54, 1)]:
        assert at(k).operands[1].imm % (1 << 64) == (1 << 63) + tag
        assert at(k+10).op_str == "r15, rax"
        branch(k+13, "je", 242)
    assert at(34).op_str == "rdi, qword ptr [rdi + 0x20]"
    assert at(44).op_str == "rdi, qword ptr [r14 + 0x28]"
    for k, name in [(38, "SSL_free"), (48, "BIO_meth_free")]:
        assert at(k).mnemonic == "call" and rip(at(k)) == bindings[name], name
    assert at(76).mnemonic == "neg" and at(76).op_str == "rax"
    branch(79, "jno", 102)
    assert at(81).op_str == "r14, 8" and direct(at(97)) == io_drop
    branch(113, "je", 209)
    assert rip(at(119)) == rip(at(236)) == slot
    assert at(128).op_str == "r12, 0x48"
    branch(135, "je", 209)
    for k in (157, 184, 204):
        assert at(k).mnemonic == "call" and at(k).op_str == "r13"
    assert at(137).op_str == "rdi, qword ptr [r12 - 0x20]"
    assert at(160).op_str == "rdi, qword ptr [r12 - 8]"
    assert all(at(k).op_str == "byte ptr [rdi], 0" for k in (147, 174))
    assert at(187).op_str == "rsi, qword ptr [r12 - 0x38]"
    assert at(192).op_str == "rsi, rsi"
    branch(195, "jle", 128)
    branch(212, "je", 242)
    assert at(214).op_str == "r15, 3" and at(218).op_str == "rsi, [r15 + r15*8]"
    assert at(251).mnemonic == "ret"


check_paths(ins)
print("reachable instructions", edges(ins), "state 4 SSL/BIO offsets", hex(112+32), hex(112+40))
for offset, reason in [(50, "BIO_meth_free"), (195, "branch")]:
    damaged = bytearray(target)
    damaged[offset] ^= 1
    try:
        check_paths({i.address: i for i in md.disasm(bytes(damaged), base)})
    except AssertionError as exc:
        assert str(exc) == reason
        print("rejected corrupt input", offset, reason)
    else:
        raise AssertionError("corrupt input accepted")
