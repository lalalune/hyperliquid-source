"""RE-004 #3908. Pair index collect and both RawVec growth stages, ELF VAs."""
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

WINDOW_PREFIX = "node115-re004-pair-indices-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j5",
         "--target", TRIPLE, "--manifest-path", str(HERE.relative_to(ROOT) / "harness/Cargo.toml")]
FLAGS = "-C save-temps -Awarnings"
PAIR, RESERVE, GROW = 0x235feb0, 0x231e050, 0x231dc90
SITES = {PAIR: [0x2c536b2]}
LOCATION = 0x6440960
DYNAMIC = {
    LOCATION: 0x432b6f, 0x64df480: 0x6355830, 0x64df498: 0x141e264,
    0x64df4a0: 0x635de30, 0x64df620: 0x1680cbf, 0x64df580: 0x635a790,
    0x64df588: 0x635a7a0, 0x64df590: 0x63577f0,
}
# Expected compiler symbol roles, relocation types and link destinations.
ERROR = ("handle_error", 9, 0x64df498)
MALLOC = ("_rjem_malloc", 9, 0x64df480)
BOUNDS = [("anon.", 2, LOCATION), ("panic_bounds_check", 9, 0x64df620)]
EDGES = {
    PAIR: [MALLOC, ("do_reserve_and_handle", 4, RESERVE), *BOUNDS, *BOUNDS,
           ERROR, ("_rjem_sdallocx", 9, 0x64df4a0), ("_Unwind_Resume", 4, 0x63f0a50)],
    RESERVE: [ERROR, ("finish_grow", 4, GROW), ERROR],
    GROW: [("_rjem_rallocx", 9, 0x64df580), ("_rjem_realloc", 9, 0x64df588),
           ("_rjem_mallocx", 9, 0x64df590), MALLOC],
}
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
    result = {PAIR: []}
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


def unwind(obj, idx, data, f):
    syms = obj.get_section_by_name(".symtab")
    eh = obj.get_section_by_name(".eh_frame").data()
    rels = list(obj.get_section_by_name(".rela.eh_frame").iter_relocations())
    start, = [r for r in rels if syms.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
    offset = start["r_offset"] - 8
    cie = offset + 4 - struct.unpack_from("<I", eh, offset + 4)[0]
    src, dst = frame(eh, offset), frame(data, f["fde"])
    a, b = frame(eh, cie), frame(data, f["cie"])
    lsda = b""
    check(start["r_info_type"] == 2 and start["r_addend"] == 0, "start rel")
    if f["lsda"] is not None:
        ref, = [r for r in rels if r["r_offset"] == offset + 17]
        lsda_sec = obj.get_section(syms.get_symbol(ref["r_info_sym"])["st_shndx"])
        lsda = lsda_sec.data()
        check(ref["r_info_type"] == 2 and ref["r_addend"] == 0 and
              lsda_sec.name == ".gcc_except_table.pair_indices" and len(lsda) == 28 and
              lsda == data[f["lsda"]:f["lsda"]+len(lsda)], "LSDA")
        pers, = [r for r in rels if r["r_offset"] == cie + 19]
        check(syms.get_symbol(pers["r_info_sym"]).name == "DW.ref.rust_eh_personality"
              and a[:19]+a[23:] == b[:19]+b[23:], "personality reference")
        check(src[12:17] == dst[12:17], "augmentation")
        begin = 21
    else:
        check(a == b, "CIE")
        begin = 12
    check(src[begin:].rstrip(b"\0") == dst[begin:].rstrip(b"\0"), "CFI")
    return dict(object_cie=a.hex(), target_cie=b.hex(), object_frame=src.hex(),
                target_frame=dst.hex(), exception_table=lsda.hex())


def analyze(data, files):
    _, ranges = eh_frame_records(data)
    frames = {f["start"]: f for f in ranges}
    node = ELFFile(BytesIO(data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]
    refs = incoming(text, base, frames)
    dynamic = node.get_section_by_name(".rela.dyn").data()
    check({addr: (kind, value) for addr, kind, value in struct.iter_unpack("<QQq", dynamic)
           if addr in DYNAMIC} == {a: (8, v) for a, v in DYNAMIC.items()}, "GOT bindings")
    ro = node.get_section_by_name(".data.rel.ro")
    at = ro["sh_offset"] + LOCATION - ro["sh_addr"]
    check(struct.unpack_from("<QII", data, at+8) == (19, 590, 25)
          and data[0x432b6f:0x432b6f+19] == b"l1/src/spot_meta.rs", "bounds location")
    objects = {}
    for path in sorted(files):
        obj = ELFFile(BytesIO(path.read_bytes()))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                check(s.name not in objects, "duplicate definition")
                objects[s.name] = obj, s
    symbols = {PAIR: "pair_indices"}
    blob, records = b"", []
    for va, expected in EDGES.items():
        name = symbols[va]
        obj, sym = objects[name]
        f = frames[va]
        idx = sym["st_shndx"]
        body = obj.get_section(idx).data()
        check(sym["st_value"] == 0 and len(body) == sym["st_size"] == f["end"] - va,
              "whole function")
        check((f["lsda"] is not None) == (va == PAIR), "exception metadata")
        raw = text[va-base:f["end"]-base]
        table, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx]
        syms = obj.get_section_by_name(".symtab")
        placed, masks, edges = bytearray(body), [], []
        for rel, (role, kind, address) in zip(table.iter_relocations(), expected, strict=True):
            off = rel["r_offset"]
            label = syms.get_symbol(rel["r_info_sym"]).name
            check(role in label and rel["r_info_type"] == kind and rel["r_addend"] == -4
                  and body[off:off+4] == bytes(4), "relocation role")
            if address in EDGES:
                symbols[address] = label
            check(dest(raw, va, off) == address, "destination")
            struct.pack_into("<i", placed, off, address - 4 - (va + off))
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            edges.append(dict(offset=off, role=role, symbol=label, destination=address,
                              dynamic_addend=DYNAMIC.get(address)))
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"] and placed == raw, "unmasked or placed mismatch")
        check(not compare(bytes([body[0]^1])+body[1:], raw, masks)["relocation_qualified"], "opcode")
        try:
            compare(body[:-1], raw, masks)
        except ValueError:
            pass
        else:
            raise ValueError("short body accepted")
        for edge in edges:
            off = edge["offset"]
            bad = bytearray(raw)
            bad[off] ^= 1
            check(compare(body, bad, masks)["relocation_qualified"]
                  and dest(bad, va, off) != edge["destination"] and placed != bad, "redirection")
        matches = [row["start"] for row in ranges if row["end"] - row["start"] == len(body)
                   and compare(body, text[row["start"]-base:row["end"]-base], masks)["relocation_qualified"]]
        records.append(dict(**f, name=name, file_offset=section["sh_offset"]+va-base,
                            placed_sha256=sha(placed), masked_matches=matches, source_offset=len(blob),
                            source_body_sha256=sha(body), target_body_sha256=sha(raw),
                            relocations=masks, edges=edges, unwind=unwind(obj, idx, data, f), **metrics))
        if va == PAIR:
            records[-1]["callers"] = refs[va]
            check(matches == [va], "duplicate pair filter")
        blob += body
    return blob, records


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records[:1]):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=f"{r['name']} spot pair second-word index filter ({r['start']:#x})",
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
            builds.append(analyze(data, deps.glob("pair_index_bin-*.pair_index_l1-*.pair_index_l1.*rcgu.o")))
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
        print("masked full-FDE matches", len(r["masked_matches"]), "LSDA", r["lsda"])
        print("opcode, truncation and every redirected operand rejected")
