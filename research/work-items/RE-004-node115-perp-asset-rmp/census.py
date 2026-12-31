"""Node #115 RE-004. Compare two compiled Serialize methods with their complete ELF FDEs."""
import argparse
import hashlib
from io import BytesIO
import json
import os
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

WINDOW_PREFIX = "node115-re004-perp-asset-rmp-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
         "--target", TRIPLE, "--manifest-path", str(HERE.relative_to(ROOT) / "harness/Cargo.toml")]
FLAGS = "-C save-temps -Awarnings"
VEC, REF = 0x28dd3d0, 0x28dd760
SITES = {VEC: [0x227a62a, 0x227f7a6, 0x227f7c5, 0x22802f5],
         REF: [0x227a3da, 0x22802d6]}
CALLS = {
    VEC: {"write_str": 0x25e8bf0, "write_uint": 0x25e9f10,
          "write_id": 0x226f1e0, "do_reserve_and_handle": 0x231e050},
    REF: {"write_map_len": 0x25e7670, "write_array_len": 0x25e7940,
          "write_str": 0x25e8750, "write_uint": 0x25e9c70, "write_id": 0x226d020},
}
LITERALS = {"coin": 0x459ec0, "szDecimals": 0x5ff1ba, "oraclePx": 0x459be8,
            "marginTableId": 0x5ff1c4, "MarginTableId": 0x616a3f, "marginMode": 0x5ff1dd,
            "normal": 0x5fe8ed, "noCross": 0x5feb14, "strictIsolated": 0x5feb1b}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def frame(data, at):
    return data[at:at + 4 + struct.unpack_from("<I", data, at)[0]]


def dest(raw, va, pos):
    return va + pos + 4 + struct.unpack_from("<i", raw, pos)[0]


def incoming(text, base, frames):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result = {VEC: [], REF: []}
    for code in (b"\xe8", b"\xe9"):
        pos = text.find(code)
        while 0 <= pos < len(text) - 4:
            va = dest(text, base, pos + 1)
            if va in result:
                site = base + pos
                start, = [f["start"] for f in frames.values() if f["start"] <= site < f["end"]]
                ins = list(md.disasm(text[start-base:pos+5], start))[-1]
                check(ins.address == site and ins.mnemonic in ("call", "jmp"), "xref boundary")
                result[va].append(dict(site=site, caller=start, op=ins.mnemonic, raw=ins.bytes.hex()))
            pos = text.find(code, pos + 1)
    for va, rows in result.items():
        rows.sort(key=lambda r: r["site"])
        check([r["site"] for r in rows] == SITES[va], "missing xref")
    return result


def bindings(elf, idx, va, data, frames, sizes, raw):
    syms = elf.get_section_by_name(".symtab")
    table, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx]
    masks, edges = [], []
    for r in table.iter_relocations():
        pos, kind = r["r_offset"], r["r_info_type"]
        sym = syms.get_symbol(r["r_info_sym"])
        sec = None if sym["st_shndx"] == "SHN_UNDEF" else elf.get_section(sym["st_shndx"])
        label = sym.name or sec.name.removeprefix(".text.")
        check(r["r_addend"] == -4, "unexpected addend")
        if kind == 4:
            check(raw[pos-1] == 0xe8, "PLT32 opcode")
            name, = [key for key in CALLS[va] if key in label]
            addr = CALLS[va][name]
            size = sizes[label]
            edge = dict(name=name, object_size=size, target_size=frames[addr]["end"] - addr)
        else:
            check(kind == 2 and sec.name.startswith(".rodata"), "PC32 literal")
            value = sec.data()[sym["st_value"]:].decode()
            addr = LITERALS[value]
            check(data[addr:addr+len(value)] == value.encode(), "literal bytes")
            edge = dict(literal=value)
        check(dest(raw, va, pos) == addr, "redirected operand")
        edges.append(dict(**edge, offset=pos, destination=addr, symbol=label))
        masks.append(dict(offset=pos, width=4, kind=kind, addend=-4))
    check({e["name"] for e in edges if "name" in e} == set(CALLS[va]), "helper set")
    literals = set(LITERALS) - ({"coin", "szDecimals", "oraclePx"} if va == VEC else set())
    check({e["literal"] for e in edges if "literal" in e} == literals, "literal set")
    return masks, edges


def analyze(data, files):
    _, ranges = eh_frame_records(data)
    frames = {f["start"]: f for f in ranges}
    section = ELFFile(BytesIO(data)).get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]
    refs = incoming(text, base, frames)
    sizes, candidates = {}, {}
    for path in sorted(files):
        obj = ELFFile(BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sizes[sym.name] = sym["st_size"]
            if "perp_asset_rmp..Asset" in sym.name and "9serialize17h" in sym.name:
                va = {903: VEC, 563: REF}.get(sym["st_size"])
                if va:
                    check(va not in candidates, "ambiguous candidate")
                    candidates[va] = obj, sym
    blob, records = b"", []
    for va in (VEC, REF):
        obj, sym = candidates[va]
        f = frames[va]
        idx = sym["st_shndx"]
        body = obj.get_section(idx).data()
        check(sym["st_value"] == 0 and len(body) == sym["st_size"] == f["end"] - va
              and f["lsda"] is None, "extent or LSDA")
        raw = text[va-base:f["end"]-base]
        masks, edges = bindings(obj, idx, va, data, frames, sizes, raw)
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], "unmasked mismatch")
        placed = bytearray(body)
        for edge in edges:
            off = edge["offset"]
            check(body[off:off+4] == bytes(4), "nonzero RELA operand")
            struct.pack_into("<i", placed, off, edge["destination"] - 4 - (va + off))
        check(placed == raw, "address assignment")
        twins = [start for start, row in frames.items() if row["end"] - start == len(body)
                 and compare(body, text[start-base:start-base+len(body)], masks)["relocation_qualified"]]
        check(twins == [va], "masked twin")
        syms = obj.get_section_by_name(".symtab")
        ref, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
                if syms.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
        check(ref["r_info_type"] == 2 and ref["r_addend"] == 0, "CFI relocation")
        eh = obj.get_section_by_name(".eh_frame").data()
        src = frame(eh, ref["r_offset"] - 8)
        dst = frame(data, f["fde"])
        check(frame(eh, 0) == frame(data, f["cie"]) and
              src[:4] == dst[:4] and src[12:] == dst[12:], "CIE or CFA")
        check(not compare(bytes([body[0]^1])+body[1:], raw, masks)["relocation_qualified"], "opcode")
        try:
            compare(body[:-1], raw, masks)
        except ValueError:
            pass
        else:
            raise ValueError("truncation accepted")
        for kind in (2, 4):
            bad = bytearray(raw)
            bad[next(m["offset"] for m in masks if m["kind"] == kind)] ^= 1
            check(compare(body, bad, masks)["relocation_qualified"], "mask control")
            try:
                bindings(obj, idx, va, data, frames, sizes, bad)
            except ValueError as e:
                check(str(e) == "redirected operand", "control failed for wrong reason")
            else:
                raise ValueError("redirect accepted")
        records.append(dict(**f, name="Asset MessagePack " + ("inline" if va == VEC else "indirect"),
                            symbol=sym.name, file_offset=section["sh_offset"]+va-base, callers=refs[va],
                            placed_sha256=sha(placed), object_frame=src.hex(), target_frame=dst.hex(), masked_matches=twins,
                            source_offset=len(blob), source_body_sha256=sha(body), target_body_sha256=sha(raw),
                            relocations=masks, edges=edges, **metrics))
        blob += body
    return blob, records


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=f"{r['name']} serializer ({r['start']:#x})",
                            component="assets", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node digest")
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in compiler, "compiler")
    builds = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            subprocess.run(BUILD, cwd=ROOT, env=dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS=FLAGS),
                           check=True, stdout=subprocess.DEVNULL)
            deps = Path(tmp) / TRIPLE / "release/deps"
            builds.append(analyze(data, deps.glob("perp_asset_rmp-*.perp_asset_rmp.*rcgu.o")))
    check(builds[0] == builds[1], "inconsistent builds")
    body, rows = builds[0]
    doc = dict(target_sha256=DIGEST, compiler=compiler, build=BUILD, rustflags=FLAGS, builds=2,
               records=rows)
    for name, payload in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-004 #115", DIGEST, "two matching builds", sha(body))
    for r in rows:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "relocations, non-relocation differences",
              r["non_relocation_difference_offsets"])
        print("callees (compiled, target)", {e["name"]: (e["object_size"], e["target_size"])
                                               for e in r["edges"] if "name" in e})
        print("opcode, truncation, redirected call and redirected literal rejected")
