# SPDX-License-Identifier: MIT
"""Run from repository root. Static Rust/LLD cross-builds only."""
import bisect
import hashlib
import mmap
import os
from pathlib import Path
import struct
import subprocess as sp
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ["rustc", "+1.95.0"]
TARGETS = (0x24CDA60, 0x24CDBC0, 0x4561F70, 0x5800F40)
CALLS = {
    0x2D187E3: 0, 0x2D18932: 1, 0x2D190DA: 0, 0x2D19229: 1,
    0x3C15671: 2, 0x4D7327C: 3, 0x4D73B06: 3,
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def frames(elf):
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    table = hdr.data()
    base = hdr["sh_addr"]
    assert table[:4] == bytes.fromhex("011b033b")
    assert len(table) == 12 + 8 * struct.unpack_from("<I", table, 8)[0]
    return {base + a: base + b for a, b in struct.iter_unpack("<ii", table[12:])}


def frame_size(elf, index, va):
    # All inspected callers and callees use a zR CIE with signed pcrel sdata4.
    eh = elf.get_section_by_name(".eh_frame")
    addr = index[va]
    offset = addr - eh["sh_addr"] + eh["sh_offset"]
    elf.stream.seek(offset)
    n, back, delta, size = struct.unpack("<IIiI", elf.stream.read(16))
    assert n >= 13 and addr + 8 + delta == va
    elf.stream.seek(offset + 4 - back + 4)
    assert elf.stream.read(13) == bytes.fromhex("00000000017a5200017810011b")
    return size


def direct(call, raw):
    assert raw[0] == 0xE8 and len(raw) == 5
    return call + 5 + struct.unpack_from("<i", raw, 1)[0]


def check_body(frame, ref):
    if len(frame) != 102 or frame != ref:
        raise ValueError("unequal 102-byte FDE")


def check_edges(edges):
    if edges != CALLS:
        raise ValueError("wrong direct-call map")


def target(elf, data):
    assert digest(data) == SHA and len(data) == 105896032
    print("node115", SHA)
    text = elf.get_section_by_name(".text")
    lo = text["sh_offset"]
    hi = lo + text["sh_size"]
    bias = text["sh_addr"] - lo
    assert bias == 0x1000
    index = frames(elf)
    starts = sorted(index)
    assert len(starts) == 135313
    ref = data[TARGETS[0] - bias:TARGETS[0] - bias + 102]
    print("target bytes", ref.hex(), "sha256", digest(ref))
    hits = []
    pos = lo
    while (pos := data.find(ref, pos, hi)) >= 0:
        va = pos + bias
        assert frame_size(elf, index, va) == 102
        print("text", hex(va), hex(va + 102), "fde", hex(index[va]))
        hits.append(va)
        pos += 1
    assert tuple(hits) == TARGETS
    relas = elf.get_section_by_name(".rela.dyn").data()
    refs = [(s, d) for s, info, d in struct.iter_unpack("<QQq", relas)
            if info == 8 and d in TARGETS]
    assert refs == []
    print("R_X86_64_RELATIVE addends to entries", len(refs))
    # Scan rel32 opcodes, then decode forwards from the actual caller FDE start.
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = {}
    pos = lo
    while (pos := data.find(b"\xe8", pos, hi - 4)) >= 0:
        call = pos + bias
        raw = data[pos:pos + 5]
        dst = direct(call, raw)
        pos += 1
        if dst not in TARGETS:
            continue
        start = starts[bisect.bisect_right(starts, call) - 1]
        end = start + frame_size(elf, index, start)
        instructions = list(decoder.disasm_lite(data[start - bias:end - bias], start))
        assert instructions[-1][0] + instructions[-1][1] == end
        assert (call, 5, "call", hex(dst)) in instructions
        print("caller", hex(start), hex(end), "site", hex(call), raw.hex(), "to", hex(dst))
        edges[call] = TARGETS.index(dst)
    check_edges(edges)
    # Redirect one of two calls, retaining four unique destinations.
    site = min(edges)
    changed = b"\xe8" + struct.pack("<i", TARGETS[1] - (site + 5))
    edges[site] = TARGETS.index(direct(site, changed))
    assert len(set(edges.values())) == 4
    try:
        check_edges(edges)
    except ValueError:
        print("rejected redirect", hex(site), changed.hex(), "despite four distinct destinations")
    else:
        raise AssertionError("redirect escaped detection")
    return ref


def compile_group(folder, ref, units, *, lib=False, sig=False, opt=3, checks="yes"):
    folder.mkdir()
    cmd = RUST + ["--target=x86_64-unknown-linux-gnu", "--crate-name=grouped",
                  "--crate-type=" + ("lib" if lib else "bin"), "--emit=obj",
                  f"-Copt-level={opt}", f"-Coverflow-checks={checks}", "-Cforce-unwind-tables=yes",
                  "-Csave-temps", "-Crelocation-model=pie", f"-Ccodegen-units={units}", "-Clto=thin"]
    if sig:
        cmd.append("-Cllvm-args=--addrsig")
    sp.run([*cmd, HERE / "probe.rs", "--out-dir", folder], check=True)
    objects = sorted(folder.glob("*.rcgu.o"))
    cgu = list(sorted(folder.glob("grouped.grouped.*.rcgu.o")))
    assert cgu and all(p.with_suffix(".thin-lto-after-pm.bc").exists() != lib for p in cgu)
    walk = {}
    roots = {}
    print("compile", *cmd, "crate objects", len(cgu))
    for path in objects:
        with path.open("rb") as stream:
            e = ELFFile(stream)
            flag = e.get_section_by_name(".llvm_addrsig")
            assert (flag is not None) == sig and (flag is None or flag.data() == b"")
            for s in e.iter_sections():
                if s.name.startswith(".text.walk"):
                    check_body(s.data(), ref)
                    assert e.get_section_by_name(".rela" + s.name) is None
                    walk[s.name[6:]] = path.name
                if s.name.startswith(".rela.text.view"):
                    r, = s.iter_relocations()
                    assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (5, 4, -4)
                    callee = e.get_section(s["sh_link"]).get_symbol(r["r_info_sym"]).name
                    roots[s.name[-5:]] = callee
            print("object", path.name, digest(path.read_bytes()))
    assert set(roots) == {f"view{i}" for i in range(4)} and set(roots.values()) == set(walk)
    print("prelink", sorted(roots.items()), "walk sections", len(walk))
    return objects, walk


def link(lld, objects, out, mode, count, ref, mask=None):
    args = [] if mode == "default" else ["--icf=" + mode]
    sp.run([lld, "-flavor", "gnu", "--gc-sections", "--eh-frame-hdr", "-pie",
            "--entry=view0", "-u", "view1", "-u", "view2", "-u", "view3",
            *args, *objects, "-o", out], check=True)
    with out.open("rb") as stream:
        e = ELFFile(stream)
        assert e["e_type"] == "ET_DYN" and e.get_section_by_name(".llvm_addrsig") is None
        section = e.get_section_by_name(".text")
        code = section.data()
        base = section["sh_addr"]
        index = frames(e)
        sym = {s.name: s["st_value"] for s in e.get_section_by_name(".symtab").iter_symbols()}
        calls = []
        for i, suffix in enumerate("abcd"):
            root = sym[f"view{i}"]
            assert frame_size(e, index, root) == 18
            call = root + 4
            dst = direct(call, code[call - base:call - base + 5])
            assert dst == sym["walk" + suffix] and frame_size(e, index, dst) == 102
            check_body(code[dst - base:dst - base + 102], ref)
            calls.append((hex(call), hex(dst)))
        assert len({b for _, b in calls}) == count == code.count(ref)
        assert len(index) == 4 + count
        if mask is not None:
            for i in range(4):
                for j in range(i):
                    marked = bool(mask & (1 << i) and mask & (1 << j))
                    assert (calls[i][1] == calls[j][1]) == marked
    sha = digest(out.read_bytes())
    print("link", mode, "distinct", count, "calls", *calls, "sha256", sha)
    return sha


def run(tmp):
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        ref = target(ELFFile(f), data)
    version = sp.check_output(RUST + ["-vV"], text=True)
    assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in version
    host = version.split("host: ")[1].splitlines()[0]
    sysroot = Path(sp.check_output(RUST + ["--print", "sysroot"], text=True).strip())
    lld = sysroot / "lib/rustlib" / host / "bin/rust-lld"
    print(version.strip())
    lld_version = sp.check_output([lld, "-flavor", "gnu", "--version"], text=True).strip()
    print(lld_version)
    assert "22.1.2" in lld_version
    base = extra = plateau = None
    for i, (units, count, options) in enumerate([
            (1, 1, {}), (2, 1, {}), (4, 2, {}), (5, 3, {}), (6, 4, {}), (8, 4, {}),
            (16, 4, {}), (32, 4, {}), (64, 4, {}), (256, 4, {}),
            (16, 4, {"sig": True}), (16, 4, {"opt": 2}), (16, 4, {"checks": "no"}),
            (1, 4, {"lib": True})]):
        objects, walk = compile_group(tmp / str(i), ref, units, **options)
        assert len(walk) == count
        if units == 16 and not options:
            base = objects, walk
        if options.get("sig"):
            extra = objects, walk
        hashes = {}
        for mode in ("default", "none", "safe", "all"):
            expected = 1 if mode == "all" or (options.get("sig") and mode == "safe") else count
            hashes[mode] = link(lld, objects, tmp / "linked", mode, expected, ref)
        if units >= 6:
            if plateau is None:
                plateau = hashes["default"]
            assert hashes["default"] == plateau
        assert hashes["default"] == hashes["none"]
        assert hashes["safe"] == hashes["all" if options.get("sig") else "none"]
    objects, walk = base
    extras, other = extra
    assert walk == other and len(set(walk.values())) == 4
    by_name = {p.name: p for p in extras}
    assert set(by_name) == {p.name for p in objects}
    for mask in range(16):
        selected = {walk["walk" + x] for i, x in enumerate("abcd") if mask & (1 << i)}
        mixed = [by_name[p.name] if p.name in selected else p for p in objects]
        print("addrsig subset", f"{mask:04b}")
        link(lld, mixed, tmp / "mixed", "safe", 4 - max(0, len(selected) - 1), ref, mask)
    # One bit at a time in the complete, relocation-free function.
    with (tmp / "mixed").open("rb") as stream:
        code = ELFFile(stream).get_section_by_name(".text").data()
        start = code.index(ref)
        compiled = code[start:start + 102]
    for i in range(816):
        changed = bytearray(compiled)
        changed[i // 8] ^= 1 << (i % 8)
        try:
            check_body(changed, ref)
        except ValueError:
            continue
        raise AssertionError(f"mutation {i} escaped detection")
    print("rejected 816/816 one-bit mutations, no masks")
    print("PASS 14 Rust builds, 72 static PIE links, 4 complete target FDEs, 7 rel32 sites")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=os.getenv("TMPDIR", "work")) as scratch:
        run(Path(scratch))
