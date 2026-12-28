"""Offline RE-002 #115 WithRejection poll boundary. Run from repo root."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

P = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = "273df4e4d71889bbc533ce4bbdfa7931758df30438fabffa6e0dd9bf0f82dc89"
path = Path("artifacts/node/115/hl-node")
data = path.read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
assert hashlib.sha256((P / "with_rejection.rs").read_bytes()).hexdigest() == SOURCE
print("RE-002 #115", SHA, "capstone", cs.__version__)
inv = json.loads((P.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text(encoding="utf-8"))
facts = json.loads((P.parent / "RE-002-build-provenance/provenance-115.json").read_text(encoding="utf-8"))
assert inv["target"]["sha256"] == SHA
item, = [x for x in inv["vendored"] if x["directory"] == "axum-extra"]
fact, = [x for x in facts["facts"] if x["key"] == "crate.z_vendor_dir"
         and x["value"]["dir"] == "axum-extra"]
assert item["version_in_path"] is fact["value"]["version_in_path"] is None
assert item["source_files"] == ["src/extract/with_rejection.rs"]
needle = b"z_vendor/axum-extra"
assert data.count(needle) == fact["evidence"]["occurrences"] == 1
assert data.index(needle) == int(fact["evidence"]["file_offset"], 16) == 0x43f1ac
print("inventory + provenance", hex(data.index(needle)), item)

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with path.open("rb") as f:
    elf = ELFFile(f)
    sections = {s.name: s for s in elf.iter_sections()}
    assert b"rustc version 1.95.0 (59807616e 2026-04-14)" in sections[".comment"].data()
    rel = {a: v for a, t, v in struct.iter_unpack("<QQq", sections[".rela.dyn"].data())
           if t == 8}


def raw(section, va, size):
    s = sections[section]
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - size
    pos = s["sh_offset"] + off
    return data[pos:pos + size]


ins = {}
for fde, start, end in [(0x11b315c, 0x2e3ed10, 0x2e414d3),
                        (0x11998e0, 0x2cfe100, 0x2cfe3e2),
                        (0x11b325c, 0x2e45a40, 0x2e4600d)]:
    length, back, pc, size = struct.unpack("<IIiI", raw(".eh_frame", fde, 16))
    cie = fde + 4 - back
    assert cie == 0x103d604 and length >= 12
    # zPLR, R=0x1b (signed pcrel four-byte initial location).
    assert raw(".eh_frame", cie + 4, 21) == bytes.fromhex(
        "00000000017a504c5200017810079b11244b051b1b")
    assert fde + 8 + pc == start and start + size == end
    body = raw(".text", start, size)
    decoded = list(md.disasm(body, start))
    assert sum(i.size for i in decoded) == size
    ins.update({i.address: i for i in decoded})
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) bytes={size} insns={len(decoded)}")


def check(a, op):
    i = ins[a]
    assert i.mnemonic + " " + i.op_str == op, (hex(a), i.mnemonic, i.op_str)


def rip(a, op):
    i = ins[a]
    assert i.mnemonic == op and i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return a + i.size + i.disp


def table(a, count):
    base = rip(a, "lea")
    check(a + 7, "movsxd rax, dword ptr [rcx + rax*4]")
    check(a + 11, "add rax, rcx")
    buf = raw(".rodata", base, count * 4)
    rows = [base + x for x, in struct.iter_unpack("<i", buf)]
    assert all(x in ins for x in rows)
    print("dispatch", hex(base), *(hex(x) for x in rows))
    return rows


def vtable(site, drop, size, poll):
    va = rip(site, "lea")
    assert struct.unpack("<QQ", raw(".data.rel.ro", va + 8, 16)) == (size, 8)
    assert rel[va] == drop and rel[va + 24] == poll
    print(f"lea {site:#x} -> {va:#x} drop={drop:#x} size={size} align=8 poll={poll:#x}")


check(0x2e3ed39, "movzx eax, byte ptr [rsi + 0x270]")
check(0x2e3ed53, "jmp rax")
assert table(0x2e3ed40, 6)[5] == 0x2e3ee81
check(0x2e3ee81, "mov r14, qword ptr [rbx + 0x278]")
check(0x2e3ee88, "mov rax, qword ptr [rbx + 0x280]")
check(0x2e3ee8f, "jmp 0x2e3f264")
check(0x2e3f24f, "mov qword ptr [rbx + 0x278], r14")
vtable(0x2e3f256, 0x2dee600, 304, 0x2cfe100)
check(0x2e3f25d, "mov qword ptr [rbx + 0x280], rax")
check(0x2e3f272, "call qword ptr [rax + 0x18]")
check(0x2e3f275, "movabs r12, 0x8000000000000001")
check(0x2e3f287, "lea rax, [r12 + 0x36]")
check(0x2e3f28c, "cmp r15, rax")
check(0x2e3f28f, "jne 0x2e3f2a4")
check(0x2e3f29d, "mov al, 5")
check(0x2e3f29f, "jmp 0x2e40dda")
check(0x2e40dda, "mov byte ptr [rbx + 0x270], al")
check(0x2cfe117, "movzx eax, byte ptr [rsi + 0x128]")
check(0x2cfe12c, "jmp rax")
rows = table(0x2cfe11e, 4)
assert rows[0] == 0x2cfe12e and rows[3] == 0x2cfe1ac
check(0x2cfe192, "mov qword ptr [rbx + 0x118], r15")
vtable(0x2cfe199, 0x2deded0, 576, 0x2e45a40)
check(0x2cfe1a0, "mov qword ptr [rbx + 0x120], rax")
check(0x2cfe1aa, "jmp 0x2cfe1ba")
check(0x2cfe1ac, "mov r15, qword ptr [rbx + 0x118]")
check(0x2cfe1b3, "mov rax, qword ptr [rbx + 0x120]")
check(0x2cfe1c5, "call qword ptr [rax + 0x18]")
check(0x2cfe1c8, "movabs r13, 0x8000000000000037")
check(0x2cfe1da, "cmp r12, r13")
check(0x2cfe1dd, "jne 0x2cfe1e9")
check(0x2cfe1df, "mov qword ptr [r14], r13")
check(0x2cfe1e2, "mov al, 3")
check(0x2cfe1e4, "jmp 0x2cfe2ef")
check(0x2cfe2ed, "mov al, 1")
check(0x2cfe2ef, "mov byte ptr [rbx + 0x128], al")
check(0x2cfe339, "mov byte ptr [rbx + 0x128], 2")
check(0x2e45a61, "movzx eax, byte ptr [rsi + 0x238]")
check(0x2e45a76, "jmp rax")
inner = table(0x2e45a68, 4)


def panic_edges(entries, suffix, expected):
    for index, helper in [(1, 0x1681e60), (2, 0x1681e80)]:
        site = entries[index]
        loc = rip(site, "lea")
        slot = rip(site + 7, "call")
        assert rel[slot] == helper, "wrong resume helper"
        n, line, col = struct.unpack("<QII", raw(".data.rel.ro", loc + 8, 16))
        name = raw(".rodata", rel[loc], n)
        assert name == b"/home/ubuntu/hl/code_Mainnet/z_vendor/" + suffix
        assert (line, col) == expected
        print(f"state={index} {site:#x} loc={loc:#x}->{rel[loc]:#x} {suffix.decode()} "
              f"{line}:{col} got={slot:#x}->{helper:#x}")


suffix = b"axum-extra/src/extract/with_rejection.rs"
panic_edges(rows, suffix, (121, 88))
panic_edges(inner, b"axum/src/json.rs", (113, 88))
bad = bytearray(raw(".rodata", 0x60fa38, 16))
bad[4:8] = bad[8:12]
try:
    panic_edges([0x60fa38 + x for x, in struct.iter_unpack("<i", bad)], suffix, (121, 88))
except AssertionError as e:
    assert str(e) == "wrong resume helper"
    print("REJECT state 1 redirected to state 2:", e)
else:
    raise AssertionError("corrupted dispatch accepted")


def inspect_object(obj, version, column):
    e = ELFFile(obj)
    syms = e.get_section_by_name(".symtab")
    rs, = [s for s in e.iter_sections() if s.name.startswith(".rela.text.")
           and "axprobe..with_rejection" in s.name and "12from_request" in s.name
           and "drop_in_place" not in s.name]
    body = e.get_section(rs["sh_info"]).data()
    reloc = {r["r_offset"]: r for r in rs.iter_relocations()}

    def symbol(r):
        return syms.get_symbol(r["r_info_sym"])

    calls = sorted(k for k, r in reloc.items() if "panic_const_async_fn_resumed" in symbol(r).name)
    first, second = calls
    start = first - 9
    assert second == first + 13
    assert sorted(k - start for k in reloc if start <= k < start + 26) == [3, 9, 16, 22]
    for k, ending in zip(calls, ["resumed_panic", "resumed"]):
        call, lea = reloc[k], reloc[k - 6]
        assert call["r_info_type"] == 9 and symbol(call).name.endswith(ending)
        assert lea["r_info_type"] == 2 and lea["r_addend"] == call["r_addend"] == -4
        loc = e.get_section(symbol(lea)["st_shndx"])
        n, line, col = struct.unpack_from("<QII", loc.data(), 8)
        ptr, = e.get_section_by_name(".rela" + loc.name).iter_relocations()
        assert ptr["r_offset"] == 0 and ptr["r_info_type"] == 1
        strings = e.get_section(symbol(ptr)["st_shndx"]).data()
        off = symbol(ptr)["st_value"] + ptr["r_addend"]
        assert strings[off:off+n].endswith(b"with_rejection.rs")
        assert (line, col) == (121, column)
    src = body[start:start+26]
    dst = raw(".text", rows[2], 26)
    assert rows[1] == rows[2] + 13
    fixed = [i for i in range(26) if i % 13 in (0, 1, 2, 7, 8)]
    assert all(src[i] == dst[i] for i in fixed)
    print(f"async-trait {version} closure={len(body)} bytes block=+{start:#x} "
          f"src={src.hex()} dst={dst.hex()} fixed=10/10 PC32=2 GOTPCREL=2 "
          f"loc={line}:{col} target_coordinate_match={col == 88}")


print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for sub, version, col in [("", "0.1.83", 88), ("control", "0.1.89", 5)]:
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d = Path(tmp).resolve()
        for name in ["probe.rs", "with_rejection.rs"]:
            shutil.copyfile(P / name, d / name)
        shutil.copyfile(P / sub / "Cargo.lock", d / "Cargo.lock")
        manifest = (P / sub / "Cargo.toml").read_text(encoding="utf-8").replace("../probe.rs", "probe.rs")
        assert f'"={version}"' in manifest
        (d / "Cargo.toml").write_text(manifest, encoding="utf-8")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                        "--quiet", "-j2", "--target-dir", str(d / "target"), "--", "--emit=obj"],
                       cwd=d, check=True)
        obj, = (d / "target/release/deps").glob("axprobe-*.o")
        with obj.open("rb") as f:
            inspect_object(f, version, col)
