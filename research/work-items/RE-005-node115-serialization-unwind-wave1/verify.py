#!/usr/bin/env python3
"""RE-005: unwind records and exception tables of 48 node #115 serialization windows (Wave 1).

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  verify.py --check     compare the committed compiled unwind records with the target
  verify.py --rebuild   also recompile all 15 rustc harnesses and require identical records
  verify.py --write     --rebuild, then write records.json
  verify.py --self-test --check plus 6 negative corruption controls

Static only; the captured binary is parsed as data, never executed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = ROOT / "research/work-items"
TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PERSONALITY_OFF, LSDA_OFF = 19, 17
PERSONALITY_SLOT = 0x64EFA28
PC32 = 2
FLAGS = [
    "--edition=2021",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Csymbol-mangling-version=v0",
]
FORK_LIB = WI / "RE-005-node115-serialization-addr20-u64-decode/harness/bincode-fork/src/lib.rs"

SIZE_MODEL_PKTS = [
    "RE-005-node115-serialization-tree-encoders",
    "RE-005-node115-serialization-signed-deque-encoders",
    "RE-005-node115-serialization-block-record-writers",
    "RE-005-node115-serialization-size-frontier-wave1",
    "RE-005-node115-serialization-enum-size-encoders",
    "RE-005-node115-serialization-size-record-encoders",
    "RE-005-node115-serialization-address-set-encoders",
    "RE-005-node115-serialization-peer-row-encoders",
    "RE-005-node115-serialization-gossip-request-writer",
]

OBJ_PKTS = [
    ("RE-005-node115-serialization-addr20-signature-decode", FORK_LIB, "harness/records.rs", []),
    ("RE-005-node115-serialization-newtype-u8x32-decode", None, "harness/newtype.rs", []),
    ("RE-005-node115-serialization-composite-vec-encoders", FORK_LIB, "harness/encoders.rs", []),
    ("RE-005-node115-serialization-enum3-size-encode", None, "harness/enum3.rs",
     ["-Zinline-mir=no", "-Zmir-opt-level=0"]),
    ("RE-005-node115-serialization-addr20-u64-decode", None, "harness/pair.rs", []),
    ("RE-005-node115-serialization-u8x2048-usize-pair-decode", FORK_LIB, "harness/record.rs", []),
]

ALL_PKTS = set(SIZE_MODEL_PKTS) | {p[0] for p in OBJ_PKTS}

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

_U1 = runpy.run_path(str(WI / "RE-005-node115-bincode-fork-unwind-records/verify.py"))
Target = _U1["Target"]
Object = runpy.run_path(str(WI / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py"))["Object"]


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, what):
    if not ok:
        raise ValueError(what)


def i32(data, at):
    return struct.unpack_from("<i", data, at)[0]


def uleb(data, at):
    value = shift = 0
    while True:
        value |= (data[at] & 127) << shift
        at, shift = at + 1, shift + 7
        if not data[at - 1] & 128:
            return value, at


def cie_augmentation(cie_bytes):
    nul = cie_bytes.index(0, 9)
    return cie_bytes[9:nul].decode("ascii")


def parse_lsda(data, at):
    """Parse one DWARF .gcc_except_table record starting at file offset `at`."""
    pos = at
    lp_enc = data[pos]; pos += 1
    check(lp_enc == 0xFF, f"unexpected lp_enc {lp_enc:#x}")
    tt_enc = data[pos]; pos += 1
    if tt_enc != 0xFF:
        tt_off, pos = uleb(data, pos)
        return data[at:pos + tt_off]
    cs_enc = data[pos]; pos += 1
    check(cs_enc == 0x01, f"unexpected cs_enc {cs_enc:#x}")
    cs_len, pos = uleb(data, pos)
    cs_end = pos + cs_len
    p = pos
    while p < cs_end:
        _, p = uleb(data, p)
        _, p = uleb(data, p)
        _, p = uleb(data, p)
        act, p = uleb(data, p)
        check(act == 0, f"unexpected non-zero action {act} with tt_enc=0xff")
    return data[at:cs_end]


def extract_frame(obj, idx):
    """Extract CIE, FDE, and optional LSDA (.gcc_except_table.*) for function section `idx`."""
    eh, = [i for i in range(len(obj.sh)) if obj.section_name(i) == ".eh_frame"]
    data, rels = obj.section(eh), {r[0]: r for r in obj.rel[eh]}
    pos, cies, found = 0, {}, []
    while pos < len(data):
        length = struct.unpack_from("<I", data, pos)[0]
        if length == 0:
            break
        end = pos + 4 + length
        cid = struct.unpack_from("<I", data, pos + 4)[0]
        if cid == 0:
            cies[pos] = end
        else:
            _, kind, add, sym = rels[pos + 8]
            _, stype, shndx, value, _ = obj.syms[sym]
            check(kind == PC32, "pc_begin reloc kind")
            if shndx == idx:
                check(add + (0 if stype == 3 else value) == 0, "FDE starts at function")
                found.append((pos, end, pos + 4 - cid))
        pos = end
    (pos, end, cie_pos), = found
    cie_bytes = data[cie_pos:cies[cie_pos]]
    aug = cie_augmentation(cie_bytes)
    fde_range = i32(data, pos + 12)
    aug_len, prog_start = uleb(data, pos + 16)
    lsda_hex = None
    if "P" in aug:
        check(aug == "zPLR", f"unexpected CIE augmentation {aug}")
        _, kind, add, sym = rels[cie_pos + PERSONALITY_OFF]
        check((kind, add, obj.syms[sym][0]) == (PC32, 0, "DW.ref.rust_eh_personality"), "personality reloc")
        _, kind, add, sym = rels[pos + LSDA_OFF]
        _, stype, shndx, value, _ = obj.syms[sym]
        check(kind == PC32 and add + (0 if stype == 3 else value) == 0, "LSDA reloc")
        check(obj.section_name(shndx).startswith(".gcc_except_table.") and not obj.rel.get(shndx), "LSDA section")
        raw_lsda = obj.section(shndx)
        parsed = parse_lsda(raw_lsda, 0)
        pad = raw_lsda[len(parsed):]
        check(len(pad) < 4 and all(b == 0 for b in pad), f"non-zero LSDA trailing bytes {pad.hex()}")
        lsda_hex = parsed.hex()
        program = data[pos + LSDA_OFF + 4:end]
    else:
        check(aug == "zR" and aug_len == 0, f"unexpected CIE augmentation {aug} aug_len={aug_len}")
        program = data[prog_start:end]
    return dict(
        aug=aug,
        fde_range=fde_range,
        last_in_object=(end == len(data)),
        cie=cie_bytes.hex(),
        program=program.hex(),
        lsda=lsda_hex,
    )


def obj_functions(obj_paths):
    out = []
    for p in obj_paths:
        obj = Object(p.read_bytes())
        for name, kind, idx, value, size in obj.syms:
            if kind == 2 and idx and value == 0 and size == len(obj.section(idx)):
                out.append((obj, idx, name))
    return out


def compile_size_model(pkt_name):
    pdir = WI / pkt_name
    mod = runpy.run_path(str(pdir / "rebuild.py"))
    builds = []
    if "PROGRAMS" in mod:
        for prog, units in mod["PROGRAMS"].items():
            builds.append(("lib", prog, units))
    elif pkt_name == "RE-005-node115-serialization-size-frontier-wave1":
        seen = set()
        for row in mod["WINDOWS"]:
            prog, units = row[0], row[3]
            if (prog, units) not in seen:
                seen.add((prog, units))
                builds.append(("lib", prog, units))
    elif pkt_name == "RE-005-node115-serialization-enum-size-encoders":
        seen = set()
        for row in mod["WINDOWS"]:
            lib_name, prog, units = row[0], row[1], row[4]
            if (lib_name, prog, units) not in seen:
                seen.add((lib_name, prog, units))
                builds.append((lib_name, prog, units))
    elif pkt_name == "RE-005-node115-serialization-gossip-request-writer":
        builds.append(("lib", "request", 16))
    else:
        raise ValueError(f"unknown size_model packet {pkt_name}")

    funcs = []
    for lib_name, prog, units in builds:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            def run(*args):
                subprocess.run(["rustc", "+1.95.0", *FLAGS, *map(str, args)], check=True, capture_output=True, cwd=tmp)
            run("--crate-type=rlib", "--crate-name=size_model", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                "-o", tmp / "libsize_model.rlib", pdir / f"harness/{lib_name}.rs")
            run("--crate-type=bin", f"--crate-name={prog}", "-Clto=thin", f"-Ccodegen-units={units}", "-Csave-temps",
                "--extern", f"size_model={tmp}/libsize_model.rlib", "--out-dir", tmp, pdir / f"harness/{prog}.rs")
            funcs.extend(obj_functions(sorted(tmp.glob(f"{prog}.*.rcgu.o"))))
    return funcs


def compile_obj_pkt(pkt_name, fork_lib, src_rel, extra):
    pdir = WI / pkt_name
    env = dict(os.environ)
    if any(x.startswith("-Z") for x in extra):
        env["RUSTC_BOOTSTRAP"] = "1"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        def run(*args):
            subprocess.run(["rustc", "+1.95.0", *FLAGS, *map(str, args)], check=True, capture_output=True, cwd=tmp, env=env)
        flib = fork_lib if fork_lib is not None else (pdir / "harness/bincode-fork/src/lib.rs")
        run("--crate-type=rlib", "--crate-name=bincode_fork", "-Cembed-bitcode=yes",
            "-o", tmp / "libbincode_fork.rlib", flib)
        out_o = tmp / "unit.o"
        run(*extra, "--crate-type=rlib", "--emit=obj", "-Crelocation-model=pie",
            "--extern", f"bincode_fork={tmp}/libbincode_fork.rlib", "-o", out_o, pdir / src_rel)
        return obj_functions([out_o])


def mask_body(body, rel_offsets):
    m = bytearray(body)
    for off in rel_offsets:
        m[off:off + 4] = b"\x00\x00\x00\x00"
    return bytes(m)


def linked_program(row):
    """LLVM pads the last FDE of an object to 8 bytes; a linked FDE is padded to 4."""
    program = bytes.fromhex(row["program"])
    return program[:-4] if row["last_in_object"] and program.endswith(bytes(4)) else program


def target_windows():
    reg = [w for w in byte_progress.load_registry(ROOT)["windows"]
           if w.get("target") == "node115" and w.get("component") == "serialization"]
    return sorted((w for w in reg if Path(w["evidence"]).parent.name in ALL_PKTS), key=lambda w: w["start"])


def compile_records():
    tgt = Target((ROOT / TARGET).read_bytes())
    ws = target_windows()
    by_pkt = {}
    for w in ws:
        by_pkt.setdefault(Path(w["evidence"]).parent.name, []).append(w)

    jobs = []
    for pkt in SIZE_MODEL_PKTS:
        if pkt in by_pkt:
            jobs.append((pkt, lambda p=pkt: compile_size_model(p)))
    for pkt, flib, src_rel, extra in OBJ_PKTS:
        if pkt in by_pkt:
            jobs.append((pkt, lambda p=pkt, f=flib, s=src_rel, e=extra: compile_obj_pkt(p, f, s, e)))
    built = {}
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [(pkt, ex.submit(fn)) for pkt, fn in jobs]
        for pkt, fut in futs:
            built[pkt] = fut.result()

    rows = []
    for w in ws:
        pkt = Path(w["evidence"]).parent.name
        start, end = w["start"], w["end"]
        size = end - start
        tbody = tgt.body(start, size)
        hits = []
        for obj, idx, sym in built[pkt]:
            obody = obj.section(idx)
            if len(obody) != size:
                continue
            rel_offs = sorted(r[0] for r in obj.rel[idx])
            if mask_body(obody, rel_offs) == mask_body(tbody, rel_offs):
                hits.append((sym, extract_frame(obj, idx)))
        check(hits, f"no compiled match for {start:#x} in {pkt}")

        def norm_fr(fr):
            return (fr["aug"], fr["fde_range"], fr["cie"], linked_program(fr), fr["lsda"])

        first_fr = hits[0][1]
        check(all(norm_fr(h[1]) == norm_fr(first_fr) for h in hits),
              f"inconsistent unwind across candidates for {start:#x}")
        rows.append(dict(
            id=w["id"],
            start=hex(start),
            size=size,
            packet=pkt,
            **first_fr,
        ))
    return dict(
        target=dict(path=TARGET, sha256=SHA256),
        rustc="1.95.0 (59807616e 2026-04-14)",
        packets=len(built),
        windows=len(rows),
        rows=rows,
    )


def target_record(tgt, start):
    f = tgt.fdes[start]
    cie = tgt.cies[f["cie"]]
    aug = cie_augmentation(cie)
    if "P" not in aug:
        check(f["program"][0] == 0, f"unexpected zR aug_len {f['program'][0]} for {start:#x}")
        return dict(aug=aug, cie=cie, personality_slot=None, range=f["range"], program=f["program"][1:], lsda=None)
    eh = tgt.secs[".eh_frame"]
    cie_off = f["cie"] - eh["address"]
    pers_va = f["cie"] + PERSONALITY_OFF + i32(tgt.data, eh["offset"] + cie_off + PERSONALITY_OFF)
    fde_off = f["fde"] - eh["address"]
    lsda_va = f["fde"] + LSDA_OFF + i32(tgt.data, eh["offset"] + fde_off + LSDA_OFF)
    ex = tgt.secs[".gcc_except_table"]
    lsda_bytes = parse_lsda(tgt.data, ex["offset"] + (lsda_va - ex["address"]))
    fde_len = struct.unpack_from("<I", tgt.data, eh["offset"] + fde_off)[0]
    fde_end = eh["offset"] + fde_off + 4 + fde_len
    program = tgt.data[eh["offset"] + fde_off + LSDA_OFF + 4:fde_end]
    return dict(aug=aug, cie=cie, personality_slot=pers_va, range=f["range"], program=program, lsda=lsda_bytes)


def verify_records(rec, tgt=None):
    if tgt is None:
        tgt = Target((ROOT / TARGET).read_bytes())
    check(rec["target"] == dict(path=TARGET, sha256=SHA256), "target header mismatch")
    rows = rec["rows"]
    check(len(rows) == rec["windows"] and len({r["start"] for r in rows}) == len(rows), "window count/uniqueness")
    stats = dict(total=len(rows), code_bytes=0, fde_program_bytes=0, lsda_bytes=0,
                 zr=0, zplr=0, cfa_exact=0, lsda_exact=0)
    for row in rows:
        start = int(row["start"], 16)
        check(tgt.table.get(start) == tgt.fdes[start]["fde"], f".eh_frame_hdr entry for {row['start']}")
        t = target_record(tgt, start)
        check(row["fde_range"] == row["size"] == t["range"], f"fde_range mismatch for {row['start']}")
        check(row["aug"] == t["aug"], f"CIE aug mismatch for {row['start']}")
        our_cie = bytes.fromhex(row["cie"])
        if row["aug"] == "zR":
            stats["zr"] += 1
            check(our_cie == t["cie"], f"zR CIE mismatch for {row['start']}")
            check(row["lsda"] is None and t["lsda"] is None, f"unexpected LSDA for {row['start']}")
        else:
            stats["zplr"] += 1
            check(our_cie[:PERSONALITY_OFF] == t["cie"][:PERSONALITY_OFF]
                  and our_cie[PERSONALITY_OFF + 4:] == t["cie"][PERSONALITY_OFF + 4:],
                  f"zPLR CIE mismatch for {row['start']}")
            check(t["personality_slot"] == PERSONALITY_SLOT,
                  f"personality slot {t['personality_slot']:#x} != {PERSONALITY_SLOT:#x}")
            our_lsda = bytes.fromhex(row["lsda"])
            check(our_lsda == t["lsda"], f"LSDA mismatch for {row['start']}: {row['lsda']} vs {t['lsda'].hex()}")
            stats["lsda_exact"] += 1
            stats["lsda_bytes"] += len(our_lsda)
        our_prog = linked_program(row)
        check(our_prog == t["program"], f"CFA program mismatch for {row['start']}")
        stats["cfa_exact"] += 1
        stats["code_bytes"] += row["size"]
        stats["fde_program_bytes"] += len(our_prog)
    return stats


def run_controls(rec, tgt):
    """Six negative corruption controls; each must be rejected by verify_records."""
    zplr_i = next(i for i, r in enumerate(rec["rows"]) if r["aug"] == "zPLR")
    zr_i = next(i for i, r in enumerate(rec["rows"]) if r["aug"] == "zR")

    def mutate_hex(h, idx=0):
        b = bytearray(bytes.fromhex(h))
        b[idx] ^= 1
        return b.hex()

    cases = [
        ("flipped_cfa_byte", lambda r: r["rows"][zr_i].update(program=mutate_hex(r["rows"][zr_i]["program"], 0))),
        ("flipped_zr_cie_byte", lambda r: r["rows"][zr_i].update(cie=mutate_hex(r["rows"][zr_i]["cie"], 0))),
        ("flipped_zplr_cie_byte", lambda r: r["rows"][zplr_i].update(cie=mutate_hex(r["rows"][zplr_i]["cie"], 0))),
        ("flipped_lsda_byte", lambda r: r["rows"][zplr_i].update(lsda=mutate_hex(r["rows"][zplr_i]["lsda"], 2))),
        ("wrong_fde_range", lambda r: r["rows"][zr_i].update(fde_range=r["rows"][zr_i]["fde_range"] - 1)),
        ("wrong_aug", lambda r: r["rows"][zplr_i].update(aug="zR")),
    ]
    for name, fn in cases:
        bad = copy.deepcopy(rec)
        fn(bad)
        try:
            verify_records(bad, tgt)
        except ValueError:
            continue
        raise AssertionError(f"negative control not rejected: {name}")
    return len(cases)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if not any((args.check, args.rebuild, args.write, args.self_test)):
        args.check = True

    tgt = Target((ROOT / TARGET).read_bytes())
    if args.write:
        rec = compile_records()
        stats = verify_records(rec, tgt)
        (HERE / "records.json").write_text(json.dumps(rec, indent=1) + "\n")
        print("WROTE records.json:", json.dumps(stats))
        return

    committed = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
    stats = verify_records(committed, tgt)
    if args.rebuild:
        rebuilt = compile_records()
        check(rebuilt == committed, "rebuilt records differ from committed records.json")
    ctrl = run_controls(committed, tgt) if args.self_test else 0
    print(json.dumps(dict(stats, controls_rejected=ctrl, rebuilt=args.rebuild)))


if __name__ == "__main__":
    main()
