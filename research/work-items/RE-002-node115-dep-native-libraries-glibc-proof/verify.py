"""Offline #115 cgroup-v1 cleanup and libc operand proof. MIT."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__, "run with assertions enabled"
ROOT = Path("research/work-items")
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
Q, D, P = 0x5c81db0, 0x5c73130, 0x5c9d330
sha = lambda b: hashlib.sha256(b).hexdigest()
load = lambda path: json.loads(Path(path).read_bytes())


def one(items):
    value, = items
    return value


def build():
    harness = (ROOT / "RE-002-node115-std-surface-link/harness").resolve()
    rust = ["rustc", "+1.95.0"]
    sysroot = Path(subprocess.check_output(rust + ["--print", "sysroot"], text=True).strip())
    triple = "x86_64-unknown-linux-gnu"
    lib = sysroot / "lib/rustlib"
    pins = [
        (lib/"src/rust/library/std/src/sys/thread/unix.rs", "95920ddfd37a3864783624e0fa8df849fe919a8c5a9b733892e1bea38c0f411d"),
        (one(sorted((lib/triple/"lib").glob("libstd-*.rlib"))), "2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95"),
        (harness/"jem_abi.rs", "bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789"),
        (harness/"std_surface.rs", "40dc914cd421632f96fb8e00c660c3ed0c5d0d49b7f658f1531096b57b3c190a"),
        (harness/"main.rs", "59bb435ee06df9cbfc3d82d4be5838672f8d0ba0587b6d052a73a7bcac4d8b6f")]
    print(subprocess.check_output(rust + ["-V"], text=True).strip(), triple,
          "pyelftools", elftools.__version__, "capstone", capstone.__version__)
    for path, digest in pins:
        assert sha(path.read_bytes()) == digest
        print("input", "libstd.rlib" if path.suffix == ".rlib" else path.name, digest)
    flags = rust + "--edition=2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 --target".split() + [triple]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        for name, src in [("jem_abi", "jem_abi.rs"), ("probe_lib", "std_surface.rs")]:
            subprocess.run(flags + ["--crate-type=rlib", "--crate-name="+name,
                           "-C", "embed-bitcode=yes", "-o", "lib"+name+".rlib", harness/src],
                           cwd=tmp, check=True)
        subprocess.run(flags + ["--crate-type=bin", "--crate-name=probe_bin", "-C", "lto=thin",
                       "-C", "save-temps", "--extern", "jem_abi=libjem_abi.rlib",
                       "--extern", "probe_lib=libprobe_lib.rlib", "-o", "probe_bin", harness/"main.rs"],
                       cwd=tmp, check=True)
        return ELFFile(io.BytesIO(one(sorted(Path(tmp).glob("probe_bin.std-*.o"))).read_bytes()))


data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(data) == NODE
print("node115", NODE)
elf = ELFFile(io.BytesIO(data))
assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN"
sec = elf.get_section_by_name
inv = load(ROOT/"RE-002-node115-vendor-inventory/inventory.json")
prov = load(ROOT/"RE-002-build-provenance/provenance-115.json")
assert inv["target"]["sha256"] == prov["sha256"] == NODE
assert not any("glibc" in x["directory"] for x in inv["forks"] + inv["vendored"])
facts = {x["key"]: x["value"] for x in prov["facts"] if x["key"].startswith("dynamic.")}
assert [t.needed for t in sec(".dynamic").iter_tags("DT_NEEDED")] == facts["dynamic.needed"]
versions = {v["vna_other"]: (n.name, v.name) for n, aux in sec(".gnu.version_r").iter_versions() for v in aux}
assert max(tuple(map(int, v.split("_")[1].split("."))) for n, v in versions.values()
           if n == "libc.so.6" and v.startswith("GLIBC_")) == (2, 39)
assert facts["dynamic.max_symbol_versions"]["GLIBC"] == "2.39"
print("no glibc directory; libc.so.6 maximum GLIBC_2.39")
segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def read(a, size):
    s = one(s for s in segments if s["p_vaddr"] <= a and a+size <= s["p_vaddr"]+s["p_filesz"])
    i = a - s["p_vaddr"] + s["p_offset"]
    return data[i:i+size]


def rel(a):
    return a + struct.unpack("<i", read(a, 4))[0]


index = {int(t[0], 16): t for t in (line.split("\t") for line in
         Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:])}
windows = {w["start"]: w for w in load("research/catalogue/byte-coverage.json")["windows"]}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def body(a):
    w, row = windows[a], index[a]
    f = int(row[4], 16)
    assert rel(f+8) == a and int.from_bytes(read(f+12, 4), "little") == w["bytes"]
    assert int(row[1], 16) == w["end"] == a+w["bytes"]
    b = read(a, w["bytes"])
    assert sha(b) == w["target_body_sha256"]
    return b


def cfg(a):
    b = body(a)
    ins = {i.address:i for i in md.disasm(b, a)}
    assert sum(i.size for i in ins.values()) == len(b)
    for i in ins.values():
        if i.mnemonic.startswith("j") and i.mnemonic != "jmp":
            assert i.operands[0].imm in ins
    return ins


parent = cfg(P)
assert "available_parallelism" in windows[P]["label"]
for call, literal in [(0x5c9e0f9, b"cpu.cfs_quota_us"), (0x5c9e11b, b"cpu.cfs_period_us")]:
    assert parent[call].mnemonic == "call" and parent[call].operands[0].imm == Q
    assert parent[call-7].op_str.startswith("rdx, [rip") and parent[call-23].op_str == f"ecx, {len(literal):#x}"
    addr = call + parent[call-7].disp
    assert read(addr, len(literal)) == literal
    print("available_parallelism", hex(call), hex(addr), literal.decode(), "->", hex(Q))

relative = {}
imports = {}
dyn = sec(".dynsym")
for section, kind in [(".rela.dyn", 6), (".rela.plt", 7)]:
    for r in sec(section).iter_relocations():
        slot = r["r_offset"]
        if r["r_info_type"] == 8:
            relative[slot] = r["r_addend"]
        if r["r_info_type"] != kind:
            continue
        idx = r["r_info_sym"]
        sym = dyn.get_symbol(idx)
        if sym.name not in ("close", "memcpy", "_Unwind_Resume"):
            continue
        assert sym["st_shndx"] == "SHN_UNDEF" and r["r_addend"] == 0
        provider = versions[sec(".gnu.version").get_symbol(idx)["ndx"]]
        assert provider == {"close": ("libc.so.6", "GLIBC_2.2.5"), "memcpy": ("libc.so.6", "GLIBC_2.14"),
                            "_Unwind_Resume": ("libgcc_s.so.1", "GCC_3.0")}[sym.name]
        assert (sym.name, kind) not in imports
        imports[sym.name, kind] = slot
        print(section, kind, hex(slot), idx, sym.name, *provider)
plt = sec(".plt")
resume = one(a for a in range(plt["sh_addr"], plt["sh_addr"]+plt["sh_size"], 16)
             if read(a, 2) == b"\xff\x25" and rel(a+2)+4 == imports["_Unwind_Resume", 7])
obj = build()
get = obj.get_section_by_name
symbols = get(".symtab")


def refs(section):
    for r in get(".rela"+section.name).iter_relocations():
        s = symbols.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], r["r_addend"], s


def section_of(s):
    assert s["st_value"] == 0
    return obj.get_section(s["st_shndx"])


q = one(s for s in obj.iter_sections() if s.name.startswith(".text.") and "quota_v1s0_" in s.name)
drop = one(section_of(s) for off, _, _, s in refs(q) if off == 0x452)
assert "6Result" in drop.name and "2fs4File" in drop.name and "2io5error5Error" in drop.name

# Match other compiler sections against separate registered FDEs before checking
# any operand of the two subjects. Strip only LLVM's private suffix.
helpers = {
    "do_reserve_and_handle": 0x5c7f850, "4File6open_c": 0x5c97060,
    "4File4open0": 0x5c810e0, "run_with_cstr_allocating": 0x5c78c10,
    "PathBuf3pop": 0x5c99020, "drop_in_placeNtNtNt": 0x5c74b90,
    "Read14read_to_string": 0x5ca8380, "trim_matches": 0x5c68700,
    "panic_in_cleanup": 0x1680cab,
}
seen = set()


def resolve(sym, kind):
    if sym.name in ("close", "memcpy"):
        assert kind == 9
        return sym.name, imports[sym.name, 6]
    if sym.name == "_Unwind_Resume":
        assert kind == 4
        return sym.name, resume
    if sym.name.startswith("anon."):
        descriptor = section_of(sym)
        off, typ, add, string = one(refs(descriptor))
        assert (off, typ, add) == (0, 1, 0)
        msg = section_of(string).data()
        assert msg == b"file name contained an unexpected NUL byte"
        assert descriptor.data() == struct.pack("<QQQ", 0, len(msg), 20)
        slot = one(a for a, v in relative.items() if v == 0x948f33 and read(a, 24) == descriptor.data())
        assert read(relative[slot], len(msg)) == msg
        print("R_X86_64_64", hex(slot), "RELATIVE", hex(relative[slot]), msg.hex(), descriptor.data().hex())
        return "NUL descriptor", slot
    if sym["st_shndx"] == "SHN_UNDEF":
        key = "panic_in_cleanup"
        a = helpers[key]
        assert kind == 9 and key in sym.name and sym.name in windows[a]["label"]
        assert windows[a]["raw_equal"]
        print("external core", key, hex(a), sha(body(a)))
        seen.add(key)
        return key, one(p for p, v in relative.items() if v == a)
    section = section_of(sym)
    if section.name == drop.name:
        return "Result<File,Error> drop", D
    name = section.name.split("_R", 1)[1].split(".llvm.")[0]
    key = one(k for k in helpers if k in name)
    a = helpers[key]
    assert "_R"+name in windows[a]["label"]
    if key not in seen:
        original, target = section.data(), body(a)
        assert len(original) == len(target)
        fields = set()
        if get(".rela"+section.name):
            for off, typ, _, _ in refs(section):
                assert typ in (2, 4, 9, 41, 42)
                fields.update(range(off, off+4))
        assert all(x == y or i in fields for i, (x,y) in enumerate(zip(original, target)))
        print("peer", key, hex(a), "nonfield", len(target)-len(fields), "/", len(target), sha(original), sha(target))
        seen.add(key)
    if kind == 9:
        got = sec(".got")
        a = one(p for p,v in relative.items() if v == a and got["sh_addr"] <= p < got["sh_addr"]+got["sh_size"])
    return key, a


def diffs(left, right):
    assert len(left) == len(right)
    return [i for i, (x,y) in enumerate(zip(left, right)) if x != y]


def reject(label, test):
    try:
        test()
    except AssertionError:
        print("rejected", label)
        return
    raise RuntimeError(label)


def compare(section, a):
    ins = cfg(a)
    raw, target = section.data(), body(a)
    assert sha(raw) == {
        Q: "8e09fb8613c5c8fab4d412871a76e111edcca3b4aa38cdbad61ad039087c4c18",
        D: "955b704e3d2c3506550fa5117c560b3d360f393d7e8107ac1bc38a05d2a1167a",
    }[a]
    print(hex(a), "object", sha(raw), raw.hex())
    print(hex(a), "node", sha(target), "raw differences", diffs(raw, target))
    expected = {}
    for off, kind, add, s in refs(section):
        assert add == -4 and raw[off:off+4] == bytes(4)
        i = one(i for i in ins.values() if i.address+i.size == a+off+4)
        assert (i.imm_offset if kind == 4 else i.disp_offset) == a+off-i.address
        label, dest = resolve(s, kind)
        value = struct.pack("<i", dest+add-(a+off))
        expected[off] = value
        print(hex(off), {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[kind], add, label, hex(dest), value.hex())
    assert len(expected) == (20 if a == Q else 2)

    def check(candidate):
        cursor = 0
        for off, field in sorted(expected.items()):
            assert cursor <= off and candidate[cursor:off] == raw[cursor:off]
            assert candidate[off:off+4] == field
            cursor = off+4
        assert candidate[cursor:] == raw[cursor:]

    check(target)
    if a == Q:
        base = ROOT/"RE-002-node115-thinlto-constant-references"
        row = one(r for r in load(base/"linked-comparison.json")["records"] if r["start"] == Q)
        start = row["source_offset"]
        prior = (base/"linked-code.bin").read_bytes()[start:start+len(raw)]
        assert sha(prior) == row["source_body_sha256"] == "3769d538b897a51c8c001381936162f9395c68df8757657c2be85123f320359d"
        offsets = diffs(prior, target)
        residual = {r["offset"] for r in row["relocations"]}
        assert len(residual) == 9 and len(offsets) == 34
        assert all(any(o <= i < o+4 for o in residual) for i in offsets)
        assert all(prior[o:o+4] == raw[o:o+4] for o in residual)
        print("registered", sha(prior), "differences", offsets)
    else:
        assert len(diffs(raw, target)) == 5
    off = 0x43e if a == Q else 19
    bad = bytearray(target)
    bad[off] ^= 1
    reject("corrupt close displacement "+hex(a+off), lambda: check(bad))
    assert imports["close", 7] != imports["close", 6]
    wrong = struct.pack("<i", imports["close", 7]-4-a-off)
    reject("JUMP_SLOT substituted for close GLOB_DAT",
           lambda: check(target[:off]+wrong+target[off+4:]))
    print("verified", hex(a), len(target), "bytes including", len(expected), "fields")


# Hold out the caller. Distinguish drop twins by their independent error peer.
template = drop.data()
matches = []
for a, row in index.items():
    if row[2] != "23":
        continue
    b = read(a, 23)
    if b[:10] == template[:10] and b[14:19] == template[14:19]:
        assert rel(a+19)+4 == imports["close", 6]
        error = rel(a+10)+4
        print("drop shape", hex(a), "error peer", hex(error))
        matches.append((a, error))
assert len(matches) == 4
assert one(a for a, error in matches if error == helpers["drop_in_placeNtNtNt"]) == D
compare(drop, D)
compare(q, Q)
assert seen == set(helpers)


def sites(blob):
    assert blob[:4] == bytes.fromhex("ff9b2d01")
    pos = 5
    end = pos + blob[4]

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 35, 7):
            assert pos < end
            b = blob[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("oversized ULEB")

    rows = []
    while pos < end:
        start, size, pad, action = (uleb() for _ in range(4))
        rows.append((Q+start, Q+start+size, Q+pad if pad else 0, action))
    assert rows[-1][1] == windows[Q]["end"]
    assert all(l[1] == r[0] for l,r in zip(rows, rows[1:]))
    return rows


fde = int(index[Q][4], 16)
cie = fde+4-int.from_bytes(read(fde+4, 4), "little")
assert read(cie+8, 6) == b"\x01zPLR\0" and read(cie+23, 2) == b"\x1b\x1b"
assert read(fde+16, 1) == b"\x04"
lsda = rel(fde+17)
assert lsda == int(index[Q][6], 16)
table = get(q.name.replace(".text.", ".gcc_except_table.")).data()
assert len(table) == 52 and read(lsda, len(table)) == table
print("FDE", hex(fde), "LSDA", hex(lsda), table.hex())
instructions = cfg(Q)


def landing(blob):
    pads = {}
    for start, end, pad, action in sites(blob):
        if pad:
            assert pad in instructions
            for va, i in instructions.items():
                if start <= va < end and i.mnemonic == "call":
                    pads[va] = (pad, action)
    assert pads == {0x5c82021: (0x5c821fa, 0), 0x5c82068: (0x5c821e6, 0),
                    0x5c82080: (0x5c821e6, 0), 0x5c82201: (0x5c8220e, 1)}
    return pads


for call, (pad, action) in landing(table).items():
    print("LSDA call", hex(call), "pad", hex(pad), "action", action)
bad_table = bytearray(table)
bad_table[12] ^= 1
reject("corrupt PathBuf::pop landing pad", lambda: landing(bad_table))
print("PASS two complete FDE code ranges 1147 bytes; 52 exception bytes")
