"""Static #115 RE-001 FlatMap comparison. No linking or target execution."""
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

WINDOW_PREFIX = "node115-flat-values-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

COMMON = "rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16"
BUILD = COMMON + " -Clto=thin -Clinker=true -Csave-temps probe.rs"
CASES = [(0x22b3f00, 440)]
TREE = 0x238f9a0


def build(fused=True):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        source = (HERE/"probe.rs").read_text()
        if not fused:
            source = source.split("impl<K, V> std::iter::FusedIterator")[0]
        (path/"probe.rs").write_text(source)
        subprocess.run(BUILD.split(), cwd=tmp, check=True)
        found = {}
        for obj in path.glob("probe.probe.*.rcgu.o"):
            with obj.open("rb") as handle:
                for sym in ELFFile(handle).get_section_by_name(".symtab").iter_symbols():
                    if sym["st_info"]["type"] != "STT_FUNC" or "4next17h" not in sym.name:
                        continue
                    for tag in ("flatten..FlatMap", "btree..map..Iter"):
                        if tag in sym.name:
                            check(tag not in found, "ambiguous iterator method")
                            found[tag] = (sym.name, obj.read_bytes(), sym["st_size"])
        return found["flatten..FlatMap"], found["btree..map..Iter"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def rel32(raw, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def frame_at(data, pos):
    if pos < 0 or pos + 4 > len(data):
        raise ValueError("truncated frame")
    end = pos + 4 + struct.unpack_from("<I", data, pos)[0]
    if end > len(data):
        raise ValueError("truncated frame")
    return data[pos:end]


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
    va, size = CASES[0]
    (name, obj, extent), (tree_name, tree_obj, tree_size) = objects
    check(extent == size and tree_size == 523, "method sizes")
    helper = ELFFile(BytesIO(tree_obj))
    helper_sym, = helper.get_section_by_name(".symtab").get_symbol_by_name(tree_name)
    source_helper = helper.get_section(helper_sym["st_shndx"]).data()
    frame, = [f for f in frames if f["start"] == TREE]
    check(frame["end"] == 0x238fbcb, "tree extent")
    target_helper = text[TREE-base:frame["end"]-base]
    strides = bytes.fromhex("4869d07801000048c1e005")
    check(target_helper[0x1d1:0x1dc] == strides and strides in source_helper, "tree strides")
    sites = [0x22bca02, 0x22bcbf5]
    slots = [TREE, TREE]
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
        check(kind == 4 and symbol.name == tree_name and r["r_addend"] == -4
              and body[off:off+4] == bytes(4) and raw[off-1] == 0xe8, "tree call")
        masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
        edges.append(dict(operand=va+off, symbol=symbol.name, target=dest,
                          raw_call=raw[off-1:off+4].hex()))
    check([r["offset"] for r in masks] == [0x66, 0x109], "PLT32 sites")
    check(all(c["caller"] == 0x22bc9a0 for c in callers), "collector")
    metrics = compare(body, raw, masks)
    check(metrics["relocation_qualified"], "non-relocation difference")
    # Corrupt the entry opcode, truncate the symbol and redirect a tree call.
    changed = bytes([body[0] ^ 1]) + body[1:]
    check(not compare(changed, raw, masks)["relocation_qualified"], "opcode control")
    try:
        compare(body[:-1], raw, masks)
    except ValueError:
        pass
    else:
        raise ValueError("short symbol accepted")
    pos = next(m["offset"] for m in masks if m["kind"] == 4)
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
    parents = incoming(text, base, 0x22bc9a0, frames)
    check([(c["caller"], c["site"]) for c in parents] ==
          [(0x2e157c0, 0x2e18349), (0x2e210f0, 0x2e2121e)], "collector parents")
    check(text[0x2e179b0-base:0x2e179b7-base] == bytes.fromhex("488d1501a26303"),
          "mempool Location xref")
    check(data[0x644fbc0:0x644fbd0] == struct.pack("<QII",29,516,38)
          and data[0x44f69a:0x44f69a+29].endswith(b"node/src/consensus/mempool.rs"),
          "mempool Location")
    rela = node.get_section_by_name(".rela.dyn").data()
    check((0x6451bb8, 8, 0x44f69a) in struct.iter_unpack("<QQq", rela), "Location path")
    record.update(collector_parents=parents, object_sha256=sha(obj), tree=dict(target=frame,
                  object_bytes=tree_size, object_sha256=sha(source_helper),
                  target_sha256=sha(target_helper), strides_hex=strides.hex()))
    return body, [record]


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="core FlatMap::next copying 32-byte elements from hybrid map values",
                            component="consensus", dependency="rust-core", target="node115", start=r["start"], end=r["end"],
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
    control_size = control[0][2]
    check(control_size == 447, "non-fused control")
    blob, results = analyze(data, objects)
    doc = dict(target_sha256=DIGEST, command=BUILD, compiler=version, builds=2,
               source_sha256=sha((HERE/"probe.rs").read_bytes()), control_size=control_size,
               records=results)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical builds")
    for r in results:
        print(len(r["callers"]), "direct calls", r["masked_fde_matches"])
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "relocations, non-relocation differences",
              r["non_relocation_difference_offsets"])
        print("opcode and short-body controls passed, masked redirect detected at", r["redirected_operand"])

    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        path = ROOT/"research/byte-windows/dep-rust-core-02.json"
        reg, shard = [json.loads(p.read_bytes()) for p in (root, path)]
        rows = reg["windows"][-len(CASES):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a,*_ in CASES],
              "unexpected registration")
        check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
        shard["windows"].extend(rows)
        del reg["windows"][-len(CASES):]
        for file, payload in ((root,reg),(path,shard)):
            file.write_text(json.dumps(payload, separators=(",", ":")) + "\n")
