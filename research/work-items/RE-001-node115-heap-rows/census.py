"""Static #115 RE-001 BinaryHeap comparison. No linking or target execution."""
import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

WINDOW_PREFIX = "node115-heap-rows-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

COMMON = "rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16"
UP = COMMON + " --crate-type rlib grow.rs"
BUILD = COMMON + " -Clto=thin -Clinker=true -Csave-temps --extern grow=libgrow.rlib probe.rs"
MEM, GROW = 0x64dfb50, 0x64e5c10
CASES = [
    (0x24b8bb0, 1255, "pop", 64, [0x29a6f18], [MEM]*3),
    (0x24b90a0, 1060, "pop", 40, [0x2d315c0, 0x2d3187b, 0x2d31894, 0x2d31a50,
                                0x2d31d0b, 0x2d31d24, 0x2d320a6, 0x2d326f6], [MEM]*2),
    (0x24b94d0, 517, "push", 64, [0x29a7aa2, 0x29a7ca4], [GROW, MEM, MEM]),
]


def build(bridge=True):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for name in ("grow.rs", "probe.rs"):
            (path/name).write_bytes((HERE/name).read_bytes())
        if bridge:
            subprocess.run(UP.split(), cwd=tmp, check=True)
        else:
            probe = path/"probe.rs"
            probe.write_text(probe.read_text().replace("use grow::Large;",
                             (path/"grow.rs").read_text().splitlines()[0]))
        cmd = BUILD if bridge else BUILD.replace("--extern grow=libgrow.rlib ", "")
        subprocess.run(cmd.split(), cwd=tmp, check=True)
        objects = {}
        for obj in path.glob("probe.probe.*.rcgu.o"):
            with obj.open("rb") as handle:
                for sym in ELFFile(handle).get_section_by_name(".symtab").iter_symbols():
                    if "binary_heap23BinaryHeap" in sym.name and sym["st_info"]["type"] == "STT_FUNC":
                        size = sym["st_size"]
                        check(size not in objects, "ambiguous heap method")
                        objects[size] = (sym.name, obj.read_bytes())
        return objects


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def rel32(raw, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def frame_at(data, pos):
    return data[pos:pos + 4 + struct.unpack_from("<I", data, pos)[0]]


def destination(raw, start, off, expected):
    address = rel32(raw, start, off)
    check(address == expected, "redirected operand")
    return address


def incoming(text, base, va, frames):
    # Check candidates against instruction boundaries from the caller FDE.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = []
    i = text.find(b"\xe8")
    while 0 <= i < len(text) - 4:
        if rel32(text, base, i+1) == va:
            site = base+i
            f, = [f for f in frames if f["start"] <= site < f["end"]]
            code = text[f["start"]-base:i+5]
            last = list(md.disasm(code, f["start"]))[-1]
            check(last.address == site and last.mnemonic == "call", "caller alignment")
            refs.append(dict(site=site, caller=f["start"], call_hex=last.bytes.hex()))
        i = text.find(b"\xe8", i+1)
    return refs


def twins(text, base, body, masks, frames):
    matches = []
    for f in frames:
        if f["end"] - f["start"] != len(body):
            continue
        at = f["start"]
        raw = text[at-base:at-base+len(body)]
        if compare(body, raw, masks)["relocation_qualified"]:
            matches.append(dict(start=at, slots=[rel32(raw, at, m["offset"]) for m in masks]))
    return matches


def analyze(data, objects):
    _, frames = eh_frame_records(data)
    node = ELFFile(BytesIO(data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]
    dyn = node.get_section_by_name(".dynsym")
    rela = node.get_section_by_name(".rela.dyn").data()
    refs = {a: (info, addend) for a, info, addend in struct.iter_unpack("<QQq", rela)
            if a in (GROW, MEM)}
    check(refs[GROW] == (8, 0x43bcd00), "grow binding")
    info, addend = refs[MEM]
    symbol = dyn.get_symbol(info >> 32)
    check((info & 0xffffffff, addend, symbol.name, symbol["st_shndx"]) ==
          (6, 0, "memcmp", "SHN_UNDEF"), "memcmp import")
    grow = text[0x43bcd00-base:0x43bcd64-base]
    check(grow[0x26:0x32] == bytes.fromhex("41b81000000041b940000000"), "grow layout")
    const = node.get_section_by_name(".rodata")
    offset = 0x452990 - const["sh_addr"]
    check(const.data()[offset:offset+16] == (2).to_bytes(16,"little"), "caller empty tag")
    blob, records = b"", []
    for va, size, method, stride, sites, slots in CASES:
        name, obj = objects[size]
        check(method + "17h" in name, "wrong method")
        body, record = qualify(data, text, base, frames, refs, va, size, name, obj, sites, slots)
        record.update(source_offset=len(blob), row_bytes=stride, method=method, object_sha256=sha(obj))
        blob += body
        records.append(record)
    return blob, records


def qualify(data, text, base, frames, refs, va, size, name, obj, sites, slots):
    elf = ELFFile(BytesIO(obj))
    syms = elf.get_section_by_name(".symtab")
    unwind = elf.get_section_by_name(".eh_frame").data()
    cfi = elf.get_section_by_name(".rela.eh_frame")
    fde, = [f for f in frames if f["start"] == va]
    check(fde["end"] == va + size and fde["lsda"] is None, "target extent/LSDA")
    callers = incoming(text, base, va, frames)
    raw = text[va-base:va-base+size]
    check([r["site"] for r in callers] == sites, "caller coverage")
    sym, = syms.get_symbol_by_name(name)
    idx = sym["st_shndx"]
    sec = elf.get_section(idx)
    body = sec.data()
    check(sec.name == ".text." + name and sym["st_info"]["type"] == "STT_FUNC"
          and sym["st_value"] == 0 and len(body) == sym["st_size"] == size, "full symbol")
    frame_ref, = [r for r in cfi.iter_relocations()
                  if syms.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
    check(frame_ref["r_info_type"] == 2 and frame_ref["r_addend"] == 0, "CFI relocation")
    src_frame = frame_at(unwind, frame_ref["r_offset"] - 8)
    dst_frame = frame_at(data, fde["fde"])
    check(frame_at(unwind, 0) == frame_at(data, fde["cie"])
          and src_frame[12:].rstrip(b"\0") == dst_frame[12:].rstrip(b"\0"), "CFI program")
    table, = [s for s in elf.iter_sections()
              if s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx]
    masks, edges = [], []
    for r, slot in zip(table.iter_relocations(), slots, strict=True):
        off, kind = r["r_offset"], r["r_info_type"]
        dest = destination(raw, va, off, slot)
        symbol = syms.get_symbol(r["r_info_sym"])
        check(r["r_addend"] == -4 and body[off:off+4] == bytes(4) and kind == 9,
              "GOT relocation")
        check(symbol.name == "memcmp" if slot == MEM else
              "RawVec" in symbol.name and "8grow_one17h" in symbol.name, "symbol")
        load = raw[off-3:off] == bytes.fromhex("4c8b3d")
        if load:
            check(slot == MEM and raw.count(bytes.fromhex("41ffd7")) == 1, "call r15")
        else:
            check(raw[off-2:off] == bytes.fromhex("ff15"), "indirect call")
        masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
        edges.append(dict(operand=va+off, symbol=symbol.name, slot=dest,
                          load_to_r15=load, rela_info_addend=refs[dest]))
    metrics = compare(body, raw, masks)
    check(metrics["relocation_qualified"], "non-relocation difference")
    # Corrupt the entry opcode, truncate the symbol and redirect a GOT call.
    changed = bytes([body[0] ^ 1]) + body[1:]
    check(not compare(changed, raw, masks)["relocation_qualified"], "opcode control")
    try:
        compare(body[:-1], raw, masks)
    except ValueError:
        pass
    else:
        raise ValueError("short symbol accepted")
    pos = next(m["offset"] for m in masks if m["kind"] == 9)
    bad = bytearray(raw)
    bad[pos] ^= 1
    check(compare(body, bad, masks)["relocation_qualified"], "masked control")
    try:
        destination(bad, va, pos, rel32(raw, va, pos))
    except ValueError:
        pass
    else:
        raise ValueError("accepted redirected call")
    copies = twins(text, base, body, masks, frames)
    check(any(c["start"] == va and c["slots"] == slots for c in copies), "self match")
    record = dict(**fde, name=name, callers=callers, masked_fde_matches=copies,
                  target_frame=dst_frame.hex(), object_frame=src_frame.hex(),
                  source_offset=0, source_body_sha256=sha(body),
                  target_body_sha256=sha(raw), relocations=masks, edges=edges,
                  redirected_operand=pos, **metrics)
    return body, record


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        if r["bytes"] != r["end"] - r["start"]:
            raise ValueError("source length mismatch")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=f"alloc BinaryHeap::{r['method']} ({r['row_bytes']}-byte rows)",
                            component="foundation", dependency="rust-alloc", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="sysroot-crate rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node #115 digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler")
    objects = build()
    check(objects == build(), "nondeterministic build")
    control = build(False)
    check(501 in control and "push17h" in control[501][0] and 517 not in control, "bridge control")
    blob, results = analyze(data, objects)
    doc = dict(target_sha256=DIGEST, commands=[UP, BUILD], compiler=version, builds=2,
               source_sha256={n:sha((HERE/n).read_bytes()) for n in ("grow.rs", "probe.rs")},
               control_sizes=sorted(control), records=results)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical builds")
    for r in results:
        print(len(r["callers"]), "direct callers", r["masked_fde_matches"])
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "relocations, non-relocation differences",
              r["non_relocation_difference_offsets"])
        print("opcode and short-body controls passed, masked redirect detected at", r["redirected_operand"])

    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        path = ROOT/"research/byte-windows/dep-rust-alloc-02.json"
        reg, shard = [json.loads(p.read_bytes()) for p in (root, path)]
        rows = reg["windows"][-len(CASES):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a,*_ in CASES],
              "unexpected registration")
        check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
        shard["windows"].extend(rows)
        del reg["windows"][-len(CASES):]
        for file, payload in ((root,reg),(path,shard)):
            file.write_text(json.dumps(payload, separators=(",", ":")) + "\n")
