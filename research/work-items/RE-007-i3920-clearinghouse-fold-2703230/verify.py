#!/usr/bin/env python3
"""Offline verifier and deterministic dual-rebuild harness for RE-007-i3920-clearinghouse-fold-2703230.

Static binary parsing only; artifacts/node/115/hl-node is strictly read-only and never executed.
"""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
VOTE_PKT = ROOT / "research/work-items/RE-007-i3920-vote-number-text"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_GOTPCREL = 9
R_X86_64_GOTPCRELX = 41
R_X86_64_REX_GOTPCRELX = 42
GOT_REL_TYPES = (R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX)


class StaticElf64:
    """Minimal read-only ELF64 parser for node #115 static relocation inspection."""

    def __init__(self, data: bytes):
        self.data = data
        off, = struct.unpack_from("<Q", data, 40)
        n, = struct.unpack_from("<H", data, 60)
        nidx, = struct.unpack_from("<H", data, 62)
        sh = [struct.unpack_from("<IIQQQQIIQQ", data, off + 64 * i) for i in range(n)]
        st = lambda t, o: data[sh[t][4] + o : data.index(b"\0", sh[t][4] + o)].decode("utf-8", "replace")
        self.sections = [
            {
                "name": st(nidx, s[0]),
                "type": s[1],
                "addr": s[3],
                "offset": s[4],
                "size": s[5],
                "link": s[6],
                "info": s[7],
            }
            for s in sh
        ]
        self.dynsym = []
        for s in self.sections:
            if s["name"] == ".dynsym":
                for k in range(s["size"] // 24):
                    nm, info, _, shn, val, sz = struct.unpack_from("<IBBHQQ", data, s["offset"] + 24 * k)
                    self.dynsym.append((st(s["link"], nm), val, sz))
        self.reladyn = {}
        for s in self.sections:
            if s["name"] in (".rela.dyn", ".rela.plt"):
                for k in range(s["size"] // 24):
                    ro, rinfo, radd = struct.unpack_from("<QQq", data, s["offset"] + 24 * k)
                    rty = rinfo & 0xFFFFFFFF
                    sidx = rinfo >> 32
                    sname = self.dynsym[sidx][0] if sidx < len(self.dynsym) else ""
                    self.reladyn[ro] = {"type": rty, "symbol": sname, "addend": radd}

    def section_of(self, va: int) -> str:
        for s in self.sections:
            if s["addr"] and s["addr"] <= va < s["addr"] + s["size"]:
                return s["name"]
        return ""

    def read_va(self, va: int, size: int) -> bytes:
        for s in self.sections:
            if s["addr"] and s["addr"] <= va < s["addr"] + s["size"] and s["type"] != 8:
                o = s["offset"] + (va - s["addr"])
                return self.data[o : o + size]
        return b""


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_obj_symbol(obj_path: Path, sym_regex: str):
    raw = obj_path.read_bytes()
    off, = struct.unpack_from("<Q", raw, 40)
    n, = struct.unpack_from("<H", raw, 60)
    sh = [struct.unpack_from("<IIQQQQIIQQ", raw, off + 64 * i) for i in range(n)]
    st = lambda t, o: raw[sh[t][4] + o : raw.index(b"\0", sh[t][4] + o)].decode("utf-8", "replace")
    syms = []
    rela = {}
    for s in sh:
        if s[1] == 2:
            for k in range(s[5] // 24):
                nm, info, _, shn, val, sz = struct.unpack_from("<IBBHQQ", raw, s[4] + 24 * k)
                syms.append((st(s[6], nm), info & 15, shn, val, sz))
    for s in sh:
        if s[1] == 4:
            rela[s[7]] = [struct.unpack_from("<QQq", raw, s[4] + 24 * k) for k in range(s[5] // 24)]
    for nm, ty, shn, val, sz in syms:
        if ty == 2 and sz and re.search(sym_regex, nm):
            sec = sh[shn]
            body = raw[sec[4] + val : sec[4] + val + sz]
            rels = []
            for o, info, ad in sorted(rela.get(shn, [])):
                if val <= o < val + sz:
                    sidx = info >> 32
                    sname = syms[sidx][0] if sidx < len(syms) else ""
                    rels.append(
                        {
                            "offset": o - val,
                            "type": info & 0xFFFFFFFF,
                            "addend": ad,
                            "width": 4,
                            "symbol": sname,
                        }
                    )
            return {
                "object_name": obj_path.name,
                "object_bytes": raw,
                "symbol": nm,
                "shndx": shn,
                "section_offset": val,
                "body": body,
                "relocations": rels,
            }
    return None


def build_once(cfg: dict, tmp_dir: Path) -> dict:
    keep = tmp_dir / "objects"
    keep.mkdir(parents=True, exist_ok=True)
    link = tmp_dir / "keep.sh"
    link.write_text(
        "#!/bin/bash\n"
        'for a in "$@"; do case "$a" in @*) while IFS= read -r l; do l="${l//\\"/}"; '
        f'case "$l" in *.rcgu.o) cp "$l" "{keep}/";; esac; done < "${{a#@}}";; '
        f'*.rcgu.o) cp "$a" "{keep}/";; esac; done\n'
        'prev=""; for a in "$@"; do [ "$prev" = -o ] && : > "$a"; prev="$a"; done; exit 0\n',
        encoding="utf-8",
        newline="\n",
    )
    link.chmod(0o755)
    base_flags = [
        "rustc",
        "+1.95.0",
        "--target",
        cfg["target"],
        "--edition",
        cfg["edition"],
        *cfg["flags"],
        "--out-dir",
        str(tmp_dir),
        "-L",
        str(tmp_dir),
    ]
    for cr in cfg["crates"]:
        cmd = [*base_flags, "-C", f"codegen-units={cr['codegen_units']}", "--crate-name", cr["name"]]
        for dep in cr["extern"]:
            cmd += ["--extern", f"{dep}={tmp_dir}/lib{dep}.rlib"]
        if cr["kind"] == "rlib":
            cmd += ["--crate-type", "rlib", "-Cembed-bitcode=yes"]
        else:
            cmd += ["-C", f"lto={cr['lto']}", "-C", f"linker={link}"]
        cmd.append(str(HERE / cr["source"]))
        subprocess.run(cmd, check=True)
    case = cfg["cases"][0]
    for obj in sorted(keep.glob("*.o")):
        found = parse_obj_symbol(obj, case["symbol_regex"])
        if found is not None:
            return found
    raise RuntimeError(f"Symbol matching {case['symbol_regex']} not found in ThinLTO objects")


def classify_relocation(rel: dict, start_va: int, target_body: bytes, elf: StaticElf64, unwind_target) -> dict:
    off = rel["offset"]
    addend = rel["addend"]
    rty = rel["type"]
    disp, = struct.unpack_from("<i", target_body, off)
    dest = start_va + off - addend + disp
    sec = elf.section_of(dest)
    if not sec:
        raise ValueError(f"Relocation at +0x{off:x} resolves outside mapped sections: 0x{dest:x}")
    sym = rel["symbol"]
    rela = elf.reladyn.get(dest)
    detail = {}
    if rty in GOT_REL_TYPES:
        if sec not in (".got", ".got.plt"):
            raise ValueError(f"GOT relocation at +0x{off:x} points to {sec} (0x{dest:x}), expected .got")
        if rela is not None:
            detail["got_rela_type"] = rela["type"]
            if rela["symbol"]:
                detail["got_dynsym"] = rela["symbol"]
            if rela["addend"]:
                detail["got_target_va"] = f"0x{rela['addend']:x}"
                detail["got_target_section"] = elf.section_of(rela["addend"])
                if rela["addend"] in unwind_target.fdes:
                    detail["got_target_fde_start"] = True
        classification = "predicted" if (rela and rela["symbol"] and rela["symbol"] == sym) else "target_filled"
    elif rty == R_X86_64_PLT32:
        if sec not in (".text", ".plt", ".plt.sec"):
            raise ValueError(f"PLT32 relocation at +0x{off:x} points to {sec} (0x{dest:x}), expected .text/.plt")
        if sec == ".text":
            if dest not in unwind_target.fdes:
                raise ValueError(f"PLT32 target 0x{dest:x} at +0x{off:x} is not an FDE start in node #115")
            detail["fde_start"] = True
            detail["fde_size"] = unwind_target.frame(dest)["range"]
        classification = "predicted" if sym == "_Unwind_Resume" and sec in (".plt", ".plt.sec") else "target_filled"
    elif rty == R_X86_64_PC32:
        if sec not in (".rodata", ".data.rel.ro"):
            raise ValueError(f"PC32 relocation at +0x{off:x} points to {sec} (0x{dest:x}), expected .rodata/.data.rel.ro")
        if sec == ".rodata":
            raw_s = elf.read_va(dest, 48).split(b"\0", 1)[0]
            detail["rodata_prefix"] = raw_s.decode("utf-8", "replace")
        else:
            q0, q1, q2 = struct.unpack_from("<QQQ", elf.read_va(dest, 24))
            r0 = elf.reladyn.get(dest)
            if r0 and r0["addend"]:
                detail["relro_slot0_va"] = f"0x{r0['addend']:x}"
                detail["relro_slot0_section"] = elf.section_of(r0["addend"])
                if elf.section_of(r0["addend"]) == ".rodata":
                    s0 = elf.read_va(r0["addend"], 64).split(b"\0", 1)[0]
                    detail["relro_slot0_str"] = s0.decode("utf-8", "replace")
            elif q0:
                detail["relro_q0"] = f"0x{q0:x}"
        classification = "target_filled"
    else:
        raise ValueError(f"Unexpected relocation type {rty} at +0x{off:x}")
    return {
        "offset": off,
        "type": rty,
        "addend": addend,
        "width": 4,
        "symbol": sym,
        "target_va": f"0x{dest:x}",
        "target_section": sec,
        "resolution": classification,
        "target_detail": detail,
    }


def check_vote_number_text_unwinds(unwind_target) -> list:
    """Re-verify the two open dex-registry unwinds (0x25d5950, 0x50bb630) from RE-007-i3920-vote-number-text."""
    vote_cfg = json.loads((VOTE_PKT / "build.json").read_text(encoding="utf-8"))
    sys.path.insert(0, str(VOTE_PKT))
    import check as vote_check  # noqa: E402

    out = []
    with tempfile.TemporaryDirectory() as td:
        b = vote_check.Build(vote_cfg, Path(td))
        for c in vote_cfg["cases"]:
            va = int(c["address"], 0)
            _, y = b.find(c["symbol"])
            matched = None
            for obj_path in sorted((Path(td) / "objects").glob("*.o")):
                ob = uc.Object(obj_path.read_bytes())
                for names, shndx, off, sz in ob.functions():
                    if y[0] in names:
                        cf = ob.frame(shndx, off)
                        tf = unwind_target.frame(va)
                        diffs = uc.differences(cf, tf)
                        cause = uc.cause(cf, tf) if diffs else "equal"
                        fde_b, lsda_b = ur.frame_sizes(tf)
                        rec = {
                            "address": f"0x{va:x}",
                            "size": sz,
                            "result": cause,
                            "diffs": diffs,
                            "record": ur.frame_digest(cf),
                            "target_record": ur.frame_digest(tf),
                            "fde_bytes": fde_b,
                            "lsda_bytes": lsda_b,
                            "harness": "research/work-items/RE-007-i3920-vote-number-text",
                            "symbol": y[0],
                            "cie_equal": cf["cie"] == tf["cie"],
                            "lsda_equal": cf["lsda"] == tf["lsda"],
                            "cfa_stripped_equal": cf["cfa"].rstrip(b"\x00") == tf["cfa"].rstrip(b"\x00"),
                            "cfa_padding_diff_bytes": len(cf["cfa"]) - len(tf["cfa"]),
                        }
                        ur.validate_unwind_record(
                            {
                                "result": rec["result"],
                                "record": rec["record"],
                                "fde_bytes": rec["fde_bytes"],
                                "lsda_bytes": rec["lsda_bytes"],
                                "evidence": "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/records.json",
                                "harness": rec["harness"],
                                "symbol": rec["symbol"],
                            },
                            va,
                            unwind_target,
                        )
                        matched = rec
                        break
                if matched:
                    break
            if not matched:
                raise RuntimeError(f"Failed to locate unwind for vote-number-text 0x{va:x}")
            out.append(matched)
    return out


def verify_manifest(manifest_path: Path = HERE / "MANIFEST.sha256"):
    lines = manifest_path.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise ValueError("Empty MANIFEST.sha256")
    listed = set()
    for line in lines:
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise ValueError(f"Malformed manifest line: {line!r}")
        want, rel = parts
        p = HERE / rel
        if not p.is_file():
            raise ValueError(f"Missing manifest file: {rel}")
        got = sha256_bytes(p.read_bytes())
        if got != want:
            raise ValueError(f"Digest mismatch for {rel}: got {got}, want {want}")
        listed.add(rel)
    actual = set()
    for p in sorted(HERE.rglob("*")):
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts:
            actual.add(p.relative_to(HERE).as_posix())
    missing = sorted(actual - listed)
    if missing:
        raise ValueError(f"Packet files unlisted in MANIFEST.sha256: {missing}")


def build_and_compare(cfg: dict, elf: StaticElf64, unwind_target) -> tuple:
    with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as td_b:
        res_a = build_once(cfg, Path(td_a))
        res_b = build_once(cfg, Path(td_b))
    if res_a["body"] != res_b["body"]:
        raise RuntimeError("Non-deterministic rebuild: pass A body != pass B body")
    if res_a["relocations"] != res_b["relocations"]:
        raise RuntimeError("Non-deterministic rebuild: pass A relocations != pass B relocations")
    if res_a["object_bytes"] != res_b["object_bytes"]:
        # Verify frame equality across both passes even if object metadata differs
        ob_a = uc.Object(res_a["object_bytes"]).frame(res_a["shndx"], res_a["section_offset"])
        ob_b = uc.Object(res_b["object_bytes"]).frame(res_b["shndx"], res_b["section_offset"])
        if ur.frame_digest(ob_a) != ur.frame_digest(ob_b):
            raise RuntimeError("Non-deterministic rebuild: pass A unwind != pass B unwind")

    case = cfg["cases"][0]
    start_va = int(case["address"], 0)
    end_va = int(case["end"], 0)
    want_size = end_va - start_va
    body = res_a["body"]
    if len(body) != want_size:
        raise RuntimeError(f"Extent mismatch: rebuilt {len(body)} B != target {want_size} B")

    target_body = elf.read_va(start_va, want_size)
    bp_rels = [{"offset": r["offset"], "type": r["type"], "addend": r["addend"], "width": r["width"]} for r in res_a["relocations"]]
    cmp_res = bp.compare(body, target_body, bp_rels)
    if cmp_res["non_relocation_difference_offsets"]:
        raise RuntimeError(f"Non-relocation diffs: {cmp_res['non_relocation_difference_offsets']}")

    verified_rels = [classify_relocation(r, start_va, target_body, elf, unwind_target) for r in res_a["relocations"]]
    tf = unwind_target.frame(start_va)
    cf = uc.Object(res_a["object_bytes"]).frame(res_a["shndx"], res_a["section_offset"])
    u_diffs = uc.differences(cf, tf)
    u_cause = uc.cause(cf, tf) if u_diffs else "equal"
    fde_b, lsda_b = ur.frame_sizes(tf)
    if u_cause != "equal":
        raise RuntimeError(f"Unwind parity failed for 0x{start_va:x}: result={u_cause} diffs={u_diffs}")
    u_rec = {
        "result": u_cause,
        "diffs": u_diffs,
        "record": ur.frame_digest(cf),
        "target_record": ur.frame_digest(tf),
        "fde_bytes": fde_b,
        "lsda_bytes": lsda_b,
        "call_sites": len(tf["sites"]),
        "cie_equal": cf["cie"] == tf["cie"],
        "cfa_equal": cf["cfa"] == tf["cfa"],
        "lsda_equal": cf["lsda"] == tf["lsda"],
    }
    ur.validate_unwind_record(
        {
            "result": u_rec["result"],
            "record": u_rec["record"],
            "fde_bytes": u_rec["fde_bytes"],
            "lsda_bytes": u_rec["lsda_bytes"],
            "evidence": "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/records.json",
            "harness": "research/work-items/RE-007-i3920-clearinghouse-fold-2703230",
            "symbol": res_a["symbol"],
        },
        start_va,
        unwind_target,
    )

    vote_unwinds = check_vote_number_text_unwinds(unwind_target)
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    pred_count = sum(1 for r in verified_rels if r["resolution"] == "predicted")
    fill_count = sum(1 for r in verified_rels if r["resolution"] == "target_filled")

    record = {
        "schema_version": 1,
        "work_item": "RE-007-i3920-clearinghouse-fold-2703230",
        "tracking_issue": 3920,
        "component": "dex-registry",
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "rustc_version": rustc_ver,
        "dual_clean_offline_rebuild_identical": True,
        "records": [
            {
                "id": case["id"],
                "address": case["address"],
                "start": int(case["address"], 0),
                "end": int(case["end"], 0),
                "length": want_size,
                "offset": 0,
                "source_offset": 0,
                "source_body_sha256": sha256_bytes(body),
                "symbol": res_a["symbol"],
                "rebuilt_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(target_body),
                "relocation_count": len(verified_rels),
                "predicted_relocations": pred_count,
                "target_filled_relocations": fill_count,
                "non_relocation_differences": 0,
                "relocations": verified_rels,
                "unwind": u_rec,
            }
        ],
        "vote_number_text_unwinds": vote_unwinds,
    }
    return body, record


def run_check(elf: StaticElf64, unwind_target):
    rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes()
    r0 = rec["records"][0]
    start_va = int(r0["address"], 0)
    end_va = r0["end"]
    length = end_va - start_va
    if len(bodies) != length:
        raise ValueError(f"bodies.bin size {len(bodies)} != {length}")
    if sha256_bytes(bodies) != r0["rebuilt_sha256"]:
        raise ValueError("bodies.bin sha256 mismatch vs records.json")
    target_body = elf.read_va(start_va, length)
    if sha256_bytes(target_body) != r0["target_body_sha256"]:
        raise ValueError("target_body_sha256 mismatch vs node #115")
    bp_rels = [{"offset": r["offset"], "type": r["type"], "addend": r["addend"], "width": r["width"]} for r in r0["relocations"]]
    cmp_res = bp.compare(bodies, target_body, bp_rels)
    if cmp_res["non_relocation_difference_offsets"]:
        raise ValueError(f"Non-relocation diffs: {cmp_res['non_relocation_difference_offsets']}")
    for r in r0["relocations"]:
        chk = classify_relocation(r, start_va, target_body, elf, unwind_target)
        if chk["target_va"] != r["target_va"] or chk["target_section"] != r["target_section"] or chk["resolution"] != r["resolution"]:
            raise ValueError(f"Relocation verification drift at +0x{r['offset']:x}")
    ur.validate_unwind_record(
        {
            "result": r0["unwind"]["result"],
            "record": r0["unwind"]["record"],
            "fde_bytes": r0["unwind"]["fde_bytes"],
            "lsda_bytes": r0["unwind"]["lsda_bytes"],
            "evidence": "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/records.json",
            "harness": "research/work-items/RE-007-i3920-clearinghouse-fold-2703230",
            "symbol": r0["symbol"],
        },
        start_va,
        unwind_target,
    )
    for vu in rec["vote_number_text_unwinds"]:
        ur.validate_unwind_record(
            {
                "result": vu["result"],
                "record": vu["record"],
                "fde_bytes": vu["fde_bytes"],
                "lsda_bytes": vu["lsda_bytes"],
                "evidence": "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/records.json",
                "harness": vu["harness"],
                "symbol": vu["symbol"],
            },
            int(vu["address"], 0),
            unwind_target,
        )
    if (HERE / "MANIFEST.sha256").is_file():
        verify_manifest()
    print(
        f"CHECK OK: 0x{start_va:x} ({length} B, 0 non-reloc diffs, {len(r0['relocations'])} relocs "
        f"[{r0['predicted_relocations']} predicted, {r0['target_filled_relocations']} target-filled], "
        f"unwind={r0['unwind']['result']} {r0['unwind']['record']} FDE={r0['unwind']['fde_bytes']}B LSDA={r0['unwind']['lsda_bytes']}B) "
        f"+ 2 vote-number-text unwinds validated."
    )


def run_self_test(elf: StaticElf64, unwind_target):
    rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes()
    r0 = rec["records"][0]
    start_va = int(r0["address"], 0)
    length = r0["length"]
    target_body = elf.read_va(start_va, length)
    bp_rels = [{"offset": r["offset"], "type": r["type"], "addend": r["addend"], "width": r["width"]} for r in r0["relocations"]]

    # Control 1: flip 1 non-relocation byte -> must report non-zero diff
    bad_body = bytearray(bodies)
    bad_body[0] ^= 0xFF
    c1 = bp.compare(bytes(bad_body), target_body, bp_rels)
    assert c1["non_relocation_difference_offsets"] == [0], f"Control 1 failed: {c1}"

    # Control 2: truncated body -> must raise ValueError
    try:
        bp.compare(bodies[:-1], target_body, bp_rels)
        raise AssertionError("Control 2 failed: truncated body accepted")
    except ValueError:
        pass

    # Control 3: shifted relocation offset -> must produce non-relocation diffs
    bad_rels = [dict(r) for r in bp_rels]
    bad_rels[0]["offset"] += 1
    c3 = bp.compare(bodies, target_body, bad_rels)
    assert len(c3["non_relocation_difference_offsets"]) > 0, "Control 3 failed: shifted reloc accepted"

    # Control 4: corrupted relocation target displacement pointing outside mapped sections -> must raise
    bad_tgt = bytearray(target_body)
    struct.pack_into("<i", bad_tgt, r0["relocations"][0]["offset"], 0x3FFFFFFF)
    try:
        classify_relocation(r0["relocations"][0], start_va, bytes(bad_tgt), elf, unwind_target)
        raise AssertionError("Control 4 failed: out-of-range reloc target accepted")
    except ValueError:
        pass

    # Control 5: corrupted unwind digest claiming equal -> must fail validate_unwind_record
    try:
        ur.validate_unwind_record(
            {
                "result": "equal",
                "record": "0000000000000000",
                "fde_bytes": r0["unwind"]["fde_bytes"],
                "lsda_bytes": r0["unwind"]["lsda_bytes"],
                "evidence": "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/records.json",
            },
            start_va,
            unwind_target,
        )
        raise AssertionError("Control 5 failed: fake equal unwind digest accepted")
    except ValueError:
        pass

    # Control 6: corrupted vote unwind claiming equal with padding digest -> must fail
    v0 = rec["vote_number_text_unwinds"][0]
    try:
        ur.validate_unwind_record(
            {
                "result": "equal",
                "record": v0["record"],
                "fde_bytes": v0["fde_bytes"],
                "lsda_bytes": v0["lsda_bytes"],
                "evidence": "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/records.json",
            },
            int(v0["address"], 0),
            unwind_target,
        )
        raise AssertionError("Control 6 failed: padding digest falsely accepted as equal")
    except ValueError:
        pass

    # Control 7: corrupted manifest digest -> must fail verify_manifest
    with tempfile.TemporaryDirectory() as td:
        bad_m = Path(td) / "MANIFEST.sha256"
        orig = (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        bad_m.write_text("\n".join(["0" * 64 + "  " + orig[0].split("  ", 1)[1]] + orig[1:]) + "\n", encoding="utf-8")
        try:
            verify_manifest(bad_m)
            raise AssertionError("Control 7 failed: corrupted manifest accepted")
        except ValueError:
            pass

    print("SELF-TEST OK: all 7 negative corruption controls rejected as expected.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Rebuild twice offline and write bodies.bin, records.json, offline.log")
    ap.add_argument("--rebuild", action="store_true", help="Rebuild twice offline and verify against committed artifacts")
    ap.add_argument("--check", action="store_true", help="Verify committed artifacts against read-only node #115")
    ap.add_argument("--self-test", action="store_true", help="Run negative corruption controls")
    args = ap.parse_args()
    if not any((args.write, args.rebuild, args.check, args.self_test)):
        args.check = True

    node_bytes = NODE.read_bytes()
    if sha256_bytes(node_bytes) != TARGET_SHA256:
        raise RuntimeError("Node #115 binary SHA-256 mismatch")
    elf = StaticElf64(node_bytes)
    unwind_target = uc.load_target()
    cfg = json.loads((HERE / "build.json").read_text(encoding="utf-8"))

    if args.write:
        body, rec = build_and_compare(cfg, elf, unwind_target)
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "records.json").write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8", newline="\n")
        r0 = rec["records"][0]
        vlines = [
            f"vote-unwind {vu['address']}: result={vu['result']} record={vu['record']} target={vu['target_record']} "
            f"fde={vu['fde_bytes']}B lsda={vu['lsda_bytes']}B cie_eq={vu['cie_equal']} lsda_eq={vu['lsda_equal']} "
            f"cfa_stripped_eq={vu['cfa_stripped_equal']} pad_diff={vu['cfa_padding_diff_bytes']}B"
            for vu in rec["vote_number_text_unwinds"]
        ]
        log_txt = "\n".join(
            [
                f"rustc: {rec['rustc_version']}",
                f"target: {rec['target_binary']} sha256={rec['target_sha256']}",
                f"dual_clean_offline_rebuild: pass_a == pass_b == {r0['rebuilt_sha256']} ({r0['length']} B)",
                f"target_body: {r0['address']}..{r0['end']:#x} sha256={r0['target_body_sha256']} ({r0['length']} B)",
                f"comparison: 0 non-relocation byte diffs across {r0['length']} B ({r0['relocation_count']} relocs: "
                f"{r0['predicted_relocations']} predicted, {r0['target_filled_relocations']} target-filled)",
                f"unwind 0x2703230: result={r0['unwind']['result']} record={r0['unwind']['record']} "
                f"fde={r0['unwind']['fde_bytes']}B lsda={r0['unwind']['lsda_bytes']}B sites={r0['unwind']['call_sites']} "
                f"cie_eq={r0['unwind']['cie_equal']} cfa_eq={r0['unwind']['cfa_equal']} lsda_eq={r0['unwind']['lsda_equal']}",
                *vlines,
            ]
        ) + "\n"
        (HERE / "offline.log").write_text(log_txt, encoding="utf-8", newline="\n")
        print("WRITE OK:", r0["rebuilt_sha256"])

    if args.rebuild:
        body, rec = build_and_compare(cfg, elf, unwind_target)
        committed_body = (HERE / "bodies.bin").read_bytes()
        committed_rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        if body != committed_body:
            raise RuntimeError("Rebuilt body differs from committed bodies.bin")
        if rec != committed_rec:
            raise RuntimeError("Rebuilt record differs from committed records.json")
        print(f"REBUILD OK: dual clean offline rebuilds match committed bodies.bin ({len(body)} B) and records.json.")

    if args.check:
        run_check(elf, unwind_target)

    if args.self_test:
        run_self_test(elf, unwind_target)


if __name__ == "__main__":
    main()
