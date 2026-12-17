"""RE-002 static comparison. Run from repository root, without -O."""
import hashlib
import io
import json
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
inventory = packet.parent / "RE-002-node115-vendor-inventory"
name = "base64-0.20.0"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
checksum = "0ea22880d78093b0cbe17c89f64a7d457941e65759157ec6cb31a31d652b05e5"
base = 0x4303530
sha = lambda data: hashlib.sha256(data).hexdigest()


def build(tmp):
    archive = Path(sys.argv[1]).read_bytes()
    assert sha(archive) == checksum == json.loads((inventory / "archive-checksums.json").read_text())[name]
    with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
        tf.extractall(tmp, filter="data")
    rust = ["rustc", "+1.95.0"]
    version = subprocess.check_output(rust + ["-Vv"], text=True)
    assert "host: x86_64-unknown-linux-gnu" in version and "59807616e1fa2540724bfbac14d7976d7e4a3860" in version
    print(version.strip(), checksum, sep="\n")
    rust += ["--edition=2021", "--target=x86_64-unknown-linux-gnu"]
    subprocess.run(rust + ["-Copt-level=2", "--cfg", 'feature="std"', "--crate-type=rlib",
                          "--crate-name=base64", "--cap-lints=allow", name + "/src/lib.rs",
                          "-o", "libbase64.rlib"], cwd=tmp, check=True)
    probe = rust + ["-O", "--extern", "base64=libbase64.rlib", str(packet / "probe.rs")]
    subprocess.run(probe + ["--crate-type=lib", "--emit=obj", "-o", "plain.o"], cwd=tmp, check=True)
    plain = ELFFile(io.BytesIO((tmp / "plain.o").read_bytes()))
    assert b"encoded_len" in plain.get_section_by_name(".strtab").data()
    print("plain owned", len(plain.get_section_by_name(".text.owned").data()), "encoded_len external")
    subprocess.run(probe + ["--crate-type=cdylib", "-Clto=thin", "-Csave-temps", "-Ccodegen-units=1"],
                   cwd=tmp, check=True)
    obj, = tmp.glob("probe.probe.*rcgu.o")
    return ELFFile(io.BytesIO(obj.read_bytes()))


def decode(body, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == len(body)
    jumps = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == X86_OP_IMM and i.operands[0].imm in ins for i in jumps)
    print(hex(start), len(body), sha(body), len(ins), "instructions", len(jumps), "internal jumps")
    return ins


def rip(i):
    op, = [o for o in i.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
    return i.address + i.size + op.mem.disp


def unwind(data, ins, start, calls):
    assert data[:3] == b"\xff\xff\x01" and data[3] < 128
    stream = io.BytesIO(data[4:4 + data[3]])

    def uleb():
        value = 0
        for shift in range(0, 35, 7):
            b = stream.read(1)[0]
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("oversized ULEB")

    rows = []
    while stream.tell() < data[3]:
        offset, size, pad, action = [uleb() for _ in range(4)]
        assert action == 0 and start + offset in ins
        assert not pad or start + pad in ins
        rows.append((offset, offset + size, pad))
    pads = []
    for call in calls:
        pc = call - start + ins[call].size - 1
        landing, = [p for lo, hi, p in rows if lo <= pc < hi]
        pads.append(start + landing if landing else 0)
    fast, tail, sliced, bounds, error = pads
    assert fast == sliced == bounds != error and error and fast
    assert ins[tail].mnemonic == "jmp" and ins[tail].operands[0].imm == fast
    assert ins[fast].op_str == ins[error].op_str in ("r14, rax", "r15, rax")
    return pads


def references(obj, section):
    for r in obj.get_section_by_name(".rela" + section).iter_relocations():
        symbol = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        yield r, symbol.name or obj.get_section(symbol["st_shndx"]).name


def compare(obj, raw, elf, tmp):
    dwarf = elf.get_dwarf_info()
    eh = dwarf.eh_frame_sec
    frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, True)

    def read(addr, size):
        off, = elf.address_offsets(addr, size)
        return raw[off:off + size]

    def frame(addr, entry, size):
        f = frames._parse_entry_at(entry - eh.address)
        assert (f["initial_location"], f["address_range"]) == (addr, size)
        return f

    f = frame(base, 0x1299264, 465)
    assert f.lsda_pointer == 0x3339f4
    target = decode(read(base, 465), base)
    source = decode(obj.get_section_by_name(".text.owned").data(), 0)
    rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
    refs = {}
    for r, symbol in references(obj, ".text.owned"):
        i, = [i for i in source.values() if i.address <= r["r_offset"] < i.address + i.size]
        refs[i.address] = symbol
    names = ["FastPortable", "from_utf8", "slice_index_fail", "panic_bounds_check", "unwrap_failed"]
    calls = [0x43035e4, 0x4303639, 0x4303673, 0x4303685, 0x43036c5]
    other = 0x26e2a80
    g = frame(other, 0x1131988, 430)
    assert g.lsda_pointer == 0x22fa88
    fixed = decode(read(other, 430), other)
    second = [0x26e2b19, 0x26e2b69, 0x26e2ba0, 0x26e2bb2, 0x26e2bf2]
    for a, b in zip(calls, second):
        assert fixed[b].mnemonic == "call" and rip(fixed[b]) == rip(target[a])
        print("shared slot", hex(b), fixed[b].bytes.hex(), hex(rip(fixed[b])))
    public = []
    for label, addr, dest in zip(names, calls, [0x1607710, 0x16815e0, 0x16817e0, 0x1680cbf, 0x1680c30]):
        site, = [s for s, sym in refs.items() if label in sym and source[s].mnemonic == "call"]
        public.append(site)
        assert target[addr].mnemonic == "call" and rel[rip(target[addr])] == dest
        print(label, hex(site), hex(addr), target[addr].bytes.hex(), hex(rip(target[addr])), hex(dest))
    for data, ins, start, sites in [(obj.get_section_by_name(".gcc_except_table.owned").data(), source, 0, public),
                                    (read(g.lsda_pointer, 38), fixed, other, second),
                                    (read(f.lsda_pointer, 38), target, base, calls)]:
        pads = unwind(data, ins, start, sites)
        print("LSDA", data.hex(), "pads", *map(hex, pads))
    # Redirect the unwrap cleanup to a different valid instruction and cleanup entry.
    bad = data.replace(bytes.fromhex("259d0300"), bytes.fromhex("25b30300"))
    assert bad != data
    try:
        unwind(bad, target, base, calls)
    except AssertionError:
        print("rejected redirected unwrap landing 0x43036cd -> 0x43036e3")
    else:
        raise ValueError("corrupt cleanup accepted")

    paths = {}
    for a, path in rel.items():
        if path in (0x4389f6, 0x439c57):
            length, line, col = struct.unpack("<QII", read(a + 8, 16))
            paths[a] = (read(path, length), line, col)
    assert len(paths) == 15 and len(set(paths.values())) == 12
    inv = json.loads((inventory / "inventory.json").read_text())
    record, = [x for x in inv["vendored"] if x["directory"] == name]
    assert record["source_files"] == ["src/encode.rs", "src/engine/fast_portable/mod.rs"]
    assert not any(x["directory"].startswith("base64") for x in inv["forks"])
    assert b"z_forks/base64" not in raw
    results = json.loads((inventory / "source-coordinate-results.json").read_text())
    row, = [x for x in results["comparisons"] if x["recorded_directory"] == name]
    assert row["coordinates"] == row["inside_line"] == len(set(paths.values()))
    facts = json.loads((packet.parent / "RE-002-build-provenance/provenance-115.json").read_text())
    fact, = [x for x in facts["facts"] if x["key"] == "crate.z_vendor_dir" and x["value"]["dir"] == name]
    prefix = f"z_vendor/{name}/".encode()
    assert raw.find(prefix) == int(fact["evidence"]["file_offset"], 16)
    assert raw.count(prefix) == fact["evidence"]["occurrences"] == 2
    print("prefix", hex(raw.find(prefix)), "2 paths, 15 records, 12 distinct")
    frame(0x1607710, 0xcbceac, 1376)
    engine = decode(read(0x1607710, 1376), 0x1607710)
    def locations(ins):
        return {rip(i): i.address for i in ins.values() if i.mnemonic == "lea" and
                any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands) and rip(i) in paths}

    wrapper = locations(target)
    inner = locations(engine)
    duplicate = locations(fixed)
    assert len(inner) == 9 and len(wrapper) == len(duplicate) == 3
    assert inner.keys() | wrapper.keys() | duplicate.keys() == paths.keys()
    for a, (path, line, col) in paths.items():
        suffix = "src/encode.rs" if a not in inner else "src/engine/fast_portable/mod.rs"
        assert path.endswith(f"z_vendor/{name}/{suffix}".encode())
        assert 1 <= col <= len((tmp / name / suffix).read_bytes().splitlines()[line - 1])
        print(hex((wrapper | inner | duplicate)[a]), hex(a), suffix, line, col)

    # Recover the three compiler-emitted panic records referenced by the same calls.
    for call, target_call in zip(public[2:], calls[2:]):
        lea = max(a for a in refs if a < call and source[a].mnemonic == "lea")
        section = refs[lea]
        (r, file_section), = references(obj, section)
        assert r["r_offset"] == 0 and r["r_info_type"] == 1
        length, line, col = struct.unpack("<QII", obj.get_section_by_name(section).data()[8:])
        offset = r["r_addend"]
        filename = obj.get_section_by_name(file_section).data()[offset:offset + length]
        addr = max(a for a in wrapper.values() if a < target_call)
        full, tl, tc = paths[rip(target[addr])]
        assert filename == b"base64-0.20.0/src/encode.rs" and full.endswith(filename)
        assert (line, col) == (tl, tc)
        other_call = second[calls.index(target_call)]
        twin = max(a for a in duplicate.values() if a < other_call)
        assert paths[rip(fixed[twin])] == (full, line, col)
        assert source[lea].reg_name(source[lea].operands[0].reg) == target[addr].op_str.split(",")[0] == fixed[twin].op_str.split(",")[0]
        print("compiled", hex(lea), filename.decode(), line, col, "=>", hex(addr), hex(twin))

    table = rip(target[0x43036ad])
    assert table == 0x6484100 and read(rip(target[0x43036a6]), 12) == b"Invalid UTF8"
    assert read(table + 8, 16) == struct.pack("<QQ", 40, 8)
    drop, debug = rel[table], rel[table + 24]
    frame(drop, 0xe8d4a0, 21)
    frame(debug, 0xe7f0bc, 221)
    fmt = decode(read(debug, 221), debug)
    for site, label in zip([0x41d503f, 0x41d505c, 0x41d5084], [b"FromUtf8Error", b"bytes", b"error"]):
        assert read(rip(fmt[site]), len(label)) == label
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    jump = next(md.disasm(read(drop + 14, 6), drop + 14))
    assert jump.mnemonic == "jmp" and rip(jump) == rip(target[0x43036f3]) == 0x64df4a0
    print("FromUtf8Error size=40 align=8", hex(table), hex(drop), hex(debug), "shared release", hex(rel[rip(jump)]))


raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(raw) == digest
print("RE-002 #115", digest, platform.python_version(), cs.__version__, elftools.__version__)
with tempfile.TemporaryDirectory(dir="work") as directory:
    tmp = Path(directory)
    compare(build(tmp), raw, ELFFile(io.BytesIO(raw)), tmp)
