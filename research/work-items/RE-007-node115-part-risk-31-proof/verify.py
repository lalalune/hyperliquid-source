"""Offline RE-007 proof. Compare fields independently, never rewrite text."""
import hashlib
import io
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
CRATE = ROOT / "src/node115-risk-indexmap-get-or-err"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOWS = {"3row": 0x3c068c0, "5asset": 0x3c06b50}
PEER = 0x3c06980


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(seq):
    item, = seq
    return item


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked",
                        "--release", "-j2", "--target-dir", out, "--quiet",
                        "--", "--emit=obj"], cwd=CRATE, check=True)
        return unique(Path(out).glob("release/deps/risk_get_or_err-*.o")).read_bytes()


def relocs(obj, sec):
    table = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(table["sh_link"])
    result = []
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        check(sym["st_value"] == 0, "symbol offset")
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        result.append((r["r_offset"], r["r_info_type"], name, r["r_addend"]))
    return sorted(result)


def disasm(addr):
    body = read(addr, sizes[addr])
    ins = list(md.disasm(body, addr))
    check(sum(i.size for i in ins) == len(body), "decode")
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts,
                  "branch boundary")
    return ins


def rip(i):
    return i.address + i.size + i.disp


def location_candidates(obj, name):
    loc = obj.get_section_by_name(name)
    ptr, length, line, col = struct.unpack("<QQII", loc.data())
    off, kind, path, add = unique(relocs(obj, loc))
    check((ptr, off, kind) == (0, 0, 1), "Location pointer")
    source = obj.get_section_by_name(path).data()[add:add+length]
    suffix = b"/indexmap-2.10.0/src/map.rs"
    check(source.endswith(suffix), "indexmap path")
    print("Location", suffix.decode(), line, col, "R_X86_64_64", path, add)
    matches = []
    for va, dest in relative.items():
        if not inside(".data.rel.ro", va, 24) or not inside(".rodata", dest, 1):
            continue
        length, l, c = struct.unpack("<QII", read(va+8, 16))
        if (l, c) == (line, col) and 0 < length < 512 and inside(".rodata", dest, length):
            if read(dest, length).endswith(b"/z_vendor/indexmap/src/map.rs"):
                matches.append(va)
    return sorted(matches)


def core_address(obj, name):
    sec = obj.get_section_by_name(name)
    data = sec.data()
    fields = relocs(obj, sec)
    skip = set()
    for off, kind, symbol, add in fields:
        check(kind in (2, 4, 9) and add == -4 and off+4 <= len(data), "core RELA")
        skip.update(range(off, off+4))
    def signature(buf):
        return bytes(x for i, x in enumerate(buf) if i not in skip)
    sig = signature(data)
    peers = [a for a, n in sizes.items() if n == len(data) and inside(".text", a, n)
             and all(a+n <= w or a >= w+sizes[w] for w in WINDOWS.values())]
    hit = unique(a for a in peers if signature(read(a, len(data))) == sig)
    print("core", hex(hit), "candidates", len(peers), "fixed", len(sig), "hex", data.hex())
    print("core RELA", fields)
    return hit


def compare(data, va, fields, dest, target):
    check(len(data) == len(target), "extent")
    cursor = 0
    for (off, kind, sym, add), addr in zip(fields, dest, strict=True):
        check(cursor <= off and off+4 <= len(data), "field bounds")
        check(data[cursor:off] == target[cursor:off], "fixed bytes")
        check(struct.pack("<i", addr + add - (va+off)) == target[off:off+4], "RELA value")
        cursor = off+4
    check(data[cursor:] == target[cursor:], "tail")


def rejected(reason, *args):
    try:
        compare(*args)
    except ValueError as err:
        check(str(err) == reason, "unexpected rejection")
        return
    raise ValueError("control accepted")


version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
check("host: x86_64-unknown-linux-gnu" in version, "host")
print(version.splitlines()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
check(hashlib.sha256(blob).hexdigest() == SHA, "target digest")
print("node115", SHA)
elf = ELFFile(io.BytesIO(blob))
sections = {s.name: s for s in elf.iter_sections()}


def inside(name, va, n):
    s = sections[name]
    return s["sh_addr"] <= va and va+n <= s["sh_addr"]+s.data_size


def read(va, n):
    for name in (".text", ".eh_frame", ".data.rel.ro", ".rodata"):
        if inside(name, va, n):
            s = sections[name]
            start = va-s["sh_addr"]+s["sh_offset"]
            return blob[start:start+n]
    raise ValueError("unmapped")


hdr = sections[".eh_frame_hdr"]
buf = hdr.data()
check(buf[:4] == bytes.fromhex("011b033b"), "header")
count, = struct.unpack_from("<I", buf, 8)
sizes = {}
for pc, fp in struct.iter_unpack("<ii", buf[12:12+8*count]):
    va = hdr["sh_addr"] + pc
    fde = hdr["sh_addr"] + fp
    length, cie, delta, size = struct.unpack("<IIiI", read(fde, 16))
    check(length >= 12 and cie and va == fde+8+delta, "FDE")
    sizes[va] = size
check([sizes[a] for a in (*WINDOWS.values(), PEER)] == [191, 184, 454], "extents")
relative = {a: b for a, t, b in struct.iter_unpack("<QQq", sections[".rela.dyn"].data()) if t == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
peer = disasm(PEER)
calls = [i.operands[0].imm for i in peer if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM]
hash_va = unique({a for a in calls if calls.count(a) == 2})
leas = {rip(i) for i in peer if i.mnemonic == "lea" and i.operands[1].mem.base == cs.x86.X86_REG_RIP}
for i in peer:
    if i.mnemonic == "call" or i.mnemonic == "lea" and rip(i) in leas:
        print("peer", hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
obj = ELFFile(io.BytesIO(build()))
again = ELFFile(io.BytesIO(build()))
progress = (ROOT / "docs/PROGRESS.md").read_text()
plans = []
for key, va in WINDOWS.items():
    sec = unique(s for s in obj.iter_sections() if s.name.startswith(".text._ZN15risk_get_or_err"+key+"17h"))
    data = sec.data()
    fields = relocs(obj, sec)
    other = again.get_section_by_name(sec.name)
    check(data == other.data() and fields == relocs(again, other), "two builds")
    check(len(data) == sizes[va] and [(k, a) for _, k, _, a in fields] ==
          [(4, -4), (4, -4), (2, -4), (9, -4)], "wrapper RELA")
    h, core, loc, panic = [f[2] for f in fields]
    check("4hash17h" in h and "12get_index_of17h" in core and panic.endswith("panic_bounds_check"), "roles")
    check(re.search(r"indexmap .*4hash17h.*`"+hex(hash_va)+r"\.\.", progress), "registered hash")
    panic_va = int(unique(re.findall(re.escape(panic)+r"\].*?`(0x[0-9a-f]+)\.\.", progress)), 16)
    got = unique(a for a, b in relative.items() if b == panic_va and inside(".got", a, 8))
    locations = location_candidates(obj, loc)
    location = unique(leas.intersection(locations))
    check(len(locations) == 5 and any(i.mnemonic == "call" and rip(i) == got for i in peer), "peer")
    index = core_address(obj, core)
    if key == "3row":
        check(index in calls, "shared row core")
    print(key, hex(va), "two builds equal", data.hex())
    print("RELA", fields)
    print("hash object/target sizes", obj.get_section_by_name(h).data_size, sizes[hash_va],
          "locations", list(map(hex, locations)), "panic", hex(panic_va))
    dest = [hash_va, index, location, got]
    print("placement", list(map(hex, dest)))
    plans.append((data, va, fields, dest, locations))

# First read of either wrapper's instructions occurs after both plans are fixed.
for j, (data, va, fields, dest, locations) in enumerate(plans):
    target = read(va, len(data))
    compare(data, va, fields, dest, target)
    print(hex(va), "raw differences", [n for n, (a,b) in enumerate(zip(data,target)) if a != b],
          "placed equal", len(data), "sha256", hashlib.sha256(target).hexdigest())
    ins = disasm(va)
    check([i.mnemonic for i in ins if i.mnemonic in ("jae", "ret")] == ["jae", "ret"], "bounds path")
    for i in ins:
        if i.mnemonic in ("call", "jae", "ret", "cmp") or "ptr [rdi + 1]" in i.op_str:
            print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
    for wrong in set(locations)-{dest[2]}:
        rejected("RELA value", data, va, fields, [*dest[:2], wrong, dest[3]], target)
    rejected("RELA value", data, va, fields, [dest[0], plans[1-j][3][1], *dest[2:]], target)
    # Corrupt only the addend in a disposable ET_REL input, then parse it again.
    sec = unique(s for s in obj.iter_sections() if s.name.startswith(
        ".text._ZN15risk_get_or_err" + list(WINDOWS)[j] + "17h"))
    table = obj.get_section_by_name(".rela" + sec.name)
    damaged = bytearray(obj.stream.getvalue())
    damaged[table["sh_offset"] + 16] ^= 1
    bad = ELFFile(io.BytesIO(damaged))
    corrupt = relocs(bad, bad.get_section_by_name(sec.name))
    check(corrupt[0][-1] == -3, "corruption")
    rejected("RELA value", data, va, corrupt, dest, target)
    rejected("extent", data, va, fields, dest, target[:-1])
    print("rejected four Location aliases, swapped core, corrupt RELA addend, truncated target")

# Focused inbound references, independent of the placement plan.
for caller, expected in [(0x567c830, WINDOWS["3row"]), (0x55cfe90, WINDOWS["5asset"])]:
    slot = unique(a for a, b in relative.items() if b == expected and inside(".got", a, 8))
    refs = [i for i in md.disasm(read(caller, sizes[caller]), caller)
            if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_MEM
            and i.operands[0].mem.base == cs.x86.X86_REG_RIP and rip(i) == slot]
    check(refs, "inbound GOT xref")
    for i in refs:
        print("xref", hex(caller), hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str,
              hex(slot), "->", hex(expected))
