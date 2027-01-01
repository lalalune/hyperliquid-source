"""Static #115 comparison. Run from checkout root with Python 3.12+."""
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VENDOR = Path("src/node115-consensus/vendor")
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(out):
    lock = HERE.parent / "RE-001-node115-secp-global-contexts/Cargo.lock"
    cache = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo")) / "registry/cache"
    for pkg in tomllib.loads(lock.read_text())["package"]:
        if pkg["name"] in ("libc", "tikv-jemallocator", "tikv-jemalloc-sys"):
            stem = pkg["name"] + "-" + pkg["version"]
            archive = next(sorted(cache.glob("*/" + stem + ".crate")))
            assert sha(archive.read_bytes()) == pkg["checksum"]
            with tarfile.open(archive) as t:
                t.extractall(out, filter="data")
            print(stem, pkg["checksum"])
    hashes = json.loads((HERE.parent / "RE-002-node115-vendor-inventory/archive-checksums.json").read_text())
    for stem in ("secp256k1-0.29.0", "secp256k1-sys-0.10.0"):
        base = VENDOR / stem
        files = sorted(x for x in sorted(base.rglob("*")) if x.is_file())
        digest = sha(b"".join(str(x.relative_to(base)).encode() + b"\0" +
                              hashlib.sha256(x.read_bytes()).digest() for x in files))
        print(stem, "retained", len(files), digest)
        if len(sys.argv) == 2:
            archive = Path(sys.argv[1]) / (stem + ".crate")
            assert sha(archive.read_bytes()) == hashes[stem]
            with tarfile.open(archive) as t:
                for x in files:
                    assert x.read_bytes() == t.extractfile(str(x.relative_to(VENDOR))).read()
                src = {m.name for m in t if m.isfile() and m.name.startswith(stem + "/src/")}
                assert src == {str(x.relative_to(VENDOR)) for x in files if base/"src" in x.parents}
            print("archive", hashes[stem], "all retained bytes and src set agree")
    subprocess.run(["bash", HERE/"build.sh", out], check=True)
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(out.glob("probe.*.rcgu.o"))
               if p.name.startswith(("probe.probe.", "probe.secp256k1.secp256k1."))]
    (obj, name), = [(o, s.name) for o in objects for s in o.iter_sections()
                    if s.name.startswith(".text.") and "17verification_only17h" in s.name]
    root, = [o for o in objects if o.get_section_by_name(".data.VERIFY")]
    assert rels(root, ".data.VERIFY") == [(0, 1, name[6:], 0)]
    return obj, name, data(root, ".data.VERIFY")


def data(o, name):
    return o.get_section_by_name(name).data()


def rels(o, name):
    section = o.get_section_by_name(".rela" + name)
    table = o.get_section(section["sh_link"])
    result = []
    for r in section.iter_relocations():
        s = table.get_symbol(r["r_info_sym"])
        sym = s.name or o.get_section(s["st_shndx"]).name
        assert s["st_value"] == 0
        result.append((r["r_offset"], r["r_info_type"], sym, r["r_addend"]))
    return result


def read(va, n):
    off, = image.address_offsets(va, n)
    return blob[off:off+n]


def registered(va, key):
    w = rows[va]
    assert key in w["label"]
    code = read(va, w["bytes"])
    assert sha(code) == w["target_body_sha256"]
    return code


def edge(pc):
    ins = next(MD.disasm(read(pc, 15), pc))
    mem, = [op.mem for op in ins.operands if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP]
    return pc + ins.size + mem.disp


def unique(raw):
    ro = image.get_section_by_name(".rodata")
    assert ro.data().count(raw) == 1
    return ro["sh_addr"] + ro.data().index(raw)


def exact(expected, actual):
    if expected != actual:
        raise ValueError("byte mismatch")


def reject(expected, actual, offset, label):
    bad = bytearray(actual)
    bad[offset] ^= 1
    try:
        exact(expected, bad)
    except ValueError:
        print("reject", label, "+", offset)
        return
    raise AssertionError(label)


def check_frame(obj, name, start, size):
    eh = data(obj, ".eh_frame")
    cie = image.get_section_by_name(".eh_frame")["sh_addr"]
    exact(eh[:24], read(cie, 24))
    (off, kind, _, add), = [r for r in rels(obj, ".eh_frame") if r[2] == name]
    assert (kind, add) == (2, 0)
    hdr = image.get_section_by_name(".eh_frame_hdr")
    h = hdr["sh_addr"]
    assert hdr.data()[:4] == bytes.fromhex("011b033b")
    fde, = [h+y for x, y in struct.iter_unpack("<ii", hdr.data()[12:]) if h+x == start]
    n, back, pc, length = struct.unpack("<IIiI", read(fde, 16))
    assert (fde+4-back, fde+8+pc, length) == (cie, start, size)
    m, ptr, zero, extent = struct.unpack_from("<IIII", eh, off-8)
    assert (ptr, zero, extent) == (off-4, 0, size)
    src = eh[off-8:off-4+m]
    dst = read(fde, n+4)
    assert n-m in (0, 4)
    exact(src[12:] + bytes(n-m), dst[12:])
    print("FDE", hex(fde), "PC32", off, "object", src.hex(), "node", dst.hex(), "extra nop", n-m)
    if n > m:
        reject(src[12:] + bytes(n-m), dst[12:], 6, "CFA offset")


def compare(obj, name, start, bindings, key):
    raw = data(obj, name)
    target = registered(start, key)
    print(name, hex(start), "object", raw.hex())
    print("node", target.hex())
    diff = [i for i, (x, y) in enumerate(zip(raw, target, strict=True)) if x != y]
    assert diff == rows[start]["raw_difference_offsets"]
    print("raw differences", len(diff), diff)
    ins = list(MD.disasm(raw, start))
    assert sum(i.size for i in ins) == len(raw)
    branches = [(i.address, i.operands[0].imm) for i in ins
                if i.mnemonic.startswith("j") and i.operands[0].type == X86_OP_IMM]
    assert all(dst in {i.address for i in ins} for _, dst in branches)
    print("local branches", [(hex(src), hex(dst)) for src, dst in branches])
    # Compare object spans and computed fields separately. Never edit either image.
    pos = 0
    fields = rels(obj, name)
    assert len(fields) == (9 if branches else 1)
    for off, typ, sym, add in fields:
        assert off >= pos and raw[off:off+4] == bytes(4) and add == -4
        exact(raw[pos:off], target[pos:off])
        addr = bindings[sym]
        assert typ == (2 if sym.startswith(".") else 9)
        field = struct.pack("<i", addr+add-start-off)
        exact(field, target[off:off+4])
        if sym.endswith("_preallocated_create"):
            reject(field, target[off:off+4], 1, "native create displacement")
        print(off, "PC32" if typ == 2 else "GOTPCREL", sym, add, hex(addr), field.hex())
        pos = off+4
    exact(raw[pos:], target[pos:])
    print("predicted", len(raw), "of", len(target))
    reject(raw[:1], target[:1], 0, "opcode")
    check_frame(obj, name, start, len(raw))


def verify(obj, name, template):
    registered(0x1536a90, "compact signature recovery")
    cell = edge(0x1536c9b)
    assert edge(0x1536f29) == cell and edge(0x1536c6a) == edge(0x1536f42) == cell+8
    assert read(cell, 16) == template == bytes(8) + struct.pack("<Q", 3)
    start = relative[cell]
    print("VERIFY", template.hex(), "R_X86_64_64 +0", hex(cell), "RELATIVE", hex(start))
    helpers = {
        "rustsecp256k1_v0_10_0_context_preallocated_size": 0x632b2f0,
        "rustsecp256k1_v0_10_0_context_preallocated_create": 0x632b380,
        "_rjem_malloc": 0x6355830, "_rjem_mallocx": 0x63577f0,
        "handle_alloc_error": 0x141e251, "unwrap_failed": 0x1680c30,
    }
    bindings = {}
    for _, kind, sym, _ in rels(obj, name):
        if kind == 9:
            (key, entry), = [(k, v) for k, v in helpers.items() if sym.endswith(k)]
            code = registered(entry, key)
            slot, = [va for va, value in relative.items() if value == entry]
            bindings[sym] = slot
            print(key, hex(entry), len(code), sha(code), "slot", hex(slot))
    assert len(bindings) == 6
    msg, table, loc = [s for _, t, s, _ in rels(obj, name) if t == 2]
    (vt_off, vt_kind, fmt, vt_add), = rels(obj, table)
    (loc_off, loc_kind, path, loc_add), = rels(obj, loc)
    assert (vt_off, vt_kind, vt_add, loc_off, loc_kind, loc_add) == (24, 1, 0, 0, 1, 0)
    assert "LayoutError" in fmt
    filename = data(obj, path)
    assert filename.endswith(b"/secp256k1-0.29.0/src/context.rs\0")
    source = unique(filename)
    assert source + filename.index(b"z_vendor/") == 0x44f9f7
    record = data(obj, loc)
    assert record == struct.pack("<QQII", 0, len(filename)-1, 204, 73)
    addr, = [a for a, v in relative.items() if v == source and read(a, 24) == record]
    bindings[loc] = addr
    vt = data(obj, table)
    assert vt == struct.pack("<QQQQ", 0, 0, 1, 0)
    bindings[table] = addr-len(vt)
    exact(vt, read(bindings[table], len(vt)))
    method = relative[bindings[table]+vt_off]
    print("path", hex(source), filename.decode().rstrip("\0"))
    print("Location", record.hex(), "ABS64 +0", hex(source), "vtable", vt.hex(), "ABS64 +24", hex(method))
    reject(record, read(addr, 24), 16, "source line")
    (lit,) = [s for _, t, s, _ in rels(obj, fmt) if t == 2]
    pair = data(obj, lit) + data(obj, msg)
    registered(0x5c4de90, "Error as core::fmt::Display")
    peer = b"signature failed verification"
    assert blob.count(pair) > 1
    bindings[lit] = unique(pair + peer)
    assert edge(0x5c4dead) == bindings[lit] + len(pair)
    bindings[msg] = bindings[lit] + len(data(obj, lit))
    print("literal pair", pair, "copies", blob.count(pair), "with Display peer 1")
    compare(obj, fmt, method, bindings, "LayoutError")
    compare(obj, name, start, bindings, "verification_only")
    # A plausible alternative binding from the other registered native context.
    size = next(s for s in bindings if s.endswith("_preallocated_size"))
    off, = [i for i, _, s, _ in rels(obj, name) if s == size]
    registered(0x63399c0, "context_preallocated_size")
    alt, = [a for a, v in relative.items() if v == 0x63399c0]
    wrong = struct.pack("<i", alt-4-start-off)
    actual = read(start+off, 4)
    assert wrong != actual
    print("reject v0_11 size slot", hex(alt), wrong.hex(), "vs", actual.hex())


if __name__ == "__main__":
    assert len(sys.argv) <= 2
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(blob) == SHA
    print("node #115", SHA, flush=True)
    image = ELFFile(io.BytesIO(blob))
    assert image["e_machine"] == "EM_X86_64"
    relative = {a: v for a, t, v in struct.iter_unpack("<QQq", data(image, ".rela.dyn")) if t == 8}
    rows = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]}
    with tempfile.TemporaryDirectory(dir="work") as out:
        verify(*build(Path(out)))
