#!/usr/bin/env python3
"""Offline verifier and deterministic dual-rebuild harness for RE-011-i3918-evm-wire-pretty-2334200.

Targets (Node #115, strictly read-only, never executed):
  - 0x2334200..0x2335b88 (6,536 B): TransactionWire pretty JSON serializer (caller 0x2336270)
  - 0x2336d60..0x2337053 (  755 B): SignedAuthorizationWire pretty JSON serializer (caller 0x25b9220)
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
VENDOR = ROOT / "src/node-runtime/vendor"
HARNESS = HERE / "harness"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SPECS = [
    {
        "id": "node115-evm-wire-pretty-2334200",
        "name": "TransactionWire pretty JSON",
        "start": 0x2334200,
        "end": 0x2335B88,
        "length": 6536,
        "body_offset": 0,
        "sym_needle": "TransactionWire",
        "caller_va": 0x2336270,
        "jump_table_rel_offset": 0x29,
        "jump_table_va": 0x5EA790,
        "jump_table_arms": [0x40, 0x3BC, 0x1FC, 0x2DC, 0x11C],
        "expected_literals": {
            0x4C4: b"Eip7702",
            0x567: b"chainId",
            0x5D0: b"nonce",
            0x639: b"gas",
            0x6AE: b"maxFeePerGas",
            0x6F6: b"to",
            0x71D: b"value",
            0x790: b"Eip1559",
            0x833: b"chainId",
            0x89C: b"nonce",
            0x905: b"gas",
            0x97A: b"maxFeePerGas",
            0x9D3: b"value",
            0xA1B: b"input",
            0xA57: b"Eip4844",
            0xAFA: b"chainId",
            0xB66: b"nonce",
            0xBD2: b"gas",
            0xC47: b"maxFeePerGas",
            0xC8F: b"to",
            0xCB6: b"value",
            0xD01: b"blobVersionedHashes",
            0xD4B: b"input",
            0xDBC: b"Legacy",
            0xE6A: b"chainId",
            0xED4: b"nonce",
            0xF3D: b"gasPrice",
            0xFAF: b"gas",
            0xFF7: b"value",
            0x1022: b"input",
            0x109E: b"Eip2930",
            0x1141: b"chainId",
            0x11AA: b"nonce",
            0x1213: b"gasPrice",
            0x1285: b"gas",
            0x12C1: b"value",
            0x12FF: b"internal error: entered unreachable code",
        },
    },
    {
        "id": "node115-evm-auth-pretty-2336d60",
        "name": "SignedAuthorizationWire pretty JSON",
        "start": 0x2336D60,
        "end": 0x2337053,
        "length": 755,
        "body_offset": 6536,
        "sym_needle": "SignedAuthorizationWire",
        "caller_va": 0x25B9220,
        "jump_table_rel_offset": None,
        "jump_table_va": None,
        "jump_table_arms": None,
        "expected_literals": {
            0x54: b"chainId",
            0xB9: b"address",
            0x11F: b"nonce",
            0x189: b"yParity",
            0x1B0: b"r",
            0x1D3: b"s",
            0x237: b"internal error: entered unreachable code",
        },
    },
]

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


def verify_caller_edge(elf: StaticElf64, unwind_target, caller_va: int, callee_va: int) -> list:
    cf = unwind_target.frame(caller_va)
    csize = cf["range"]
    code = elf.read_va(caller_va, csize)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    hits = []
    for ins in md.disasm(code, caller_va):
        if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
            try:
                if int(ins.op_str, 16) == callee_va:
                    hits.append(f"0x{ins.address:x}")
            except ValueError:
                pass
    if not hits:
        raise ValueError(f"Caller 0x{caller_va:x} does not directly call/jump to 0x{callee_va:x}")
    return hits


def build_once(tmp_dir: Path) -> dict:
    h = tmp_dir / "harness"
    shutil.copytree(HARNESS, h)
    tdir = tmp_dir / "target"
    env = dict(
        os.environ,
        CARGO_INCREMENTAL="0",
        CARGO_TARGET_DIR=str(tdir),
        RUSTFLAGS=f"-A warnings --remap-path-prefix={tmp_dir}=/build",
    )
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "--config",
            'source.crates-io.replace-with="vendored"',
            "--config",
            f'source.vendored.directory="{VENDOR}"',
            "rustc",
            "--quiet",
            "--release",
            "--offline",
            "--locked",
            "-j4",
            "--manifest-path",
            str(h / "Cargo.toml"),
            "--target-dir",
            str(tdir),
            "--",
            "-Csave-temps",
            "-Ccodegen-units=2",
        ],
        cwd=h,
        env=env,
        check=True,
    )
    found = {}
    for op in sorted((tdir / "release/deps").glob("*evm_json_pretty_22eb100-*.rcgu.o")):
        raw = op.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(raw))
        symtab = elf.get_section_by_name(".symtab")
        if symtab is None:
            continue
        rela_by_sec = {
            s["sh_info"]: sorted(s.iter_relocations(), key=lambda x: x["r_offset"])
            for s in elf.iter_sections()
            if s["sh_type"] == "SHT_RELA"
        }
        for sym in symtab.iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            nm = sym.name
            shn = sym["st_shndx"]
            if not isinstance(shn, int):
                continue
            val = sym["st_value"]
            sz = sym["st_size"]
            for spec in SPECS:
                if spec["sym_needle"] in nm and "Serialize" in nm and sz == spec["length"]:
                    body = elf.get_section(shn).data()[val : val + sz]
                    rels = []
                    jt_obj_arms = None
                    obj_lits = {}
                    for r in rela_by_sec.get(shn, []):
                        if val <= r["r_offset"] < val + sz:
                            ref = symtab.get_symbol(r["r_info_sym"])
                            rname = ref.name or elf.get_section(ref["st_shndx"]).name
                            off_fn = r["r_offset"] - val
                            rels.append(
                                {
                                    "offset": off_fn,
                                    "type": r["r_info_type"],
                                    "addend": r["r_addend"],
                                    "width": 4,
                                    "symbol": rname,
                                }
                            )
                            if spec["jump_table_rel_offset"] is not None and off_fn == spec["jump_table_rel_offset"]:
                                jshn = ref["st_shndx"]
                                jval = ref["st_value"]
                                arms = []
                                for jr in rela_by_sec.get(jshn, []):
                                    if jval <= jr["r_offset"] < jval + 20:
                                        jref = symtab.get_symbol(jr["r_info_sym"])
                                        # R_X86_64_PC32 relative to table base: label = st_value + addend - (slot_offset)
                                        arms.append(jref["st_value"] + jr["r_addend"] - (jr["r_offset"] - jval))
                                jt_obj_arms = arms
                            elif off_fn in spec["expected_literals"] and isinstance(ref["st_shndx"], int):
                                want_lit = spec["expected_literals"][off_fn]
                                osec = elf.get_section(ref["st_shndx"]).data()
                                obj_lits[off_fn] = osec[ref["st_value"] : ref["st_value"] + len(want_lit)]
                    found[spec["id"]] = {
                        "object_name": op.name,
                        "object_bytes": raw,
                        "symbol": nm,
                        "shndx": shn,
                        "section_offset": val,
                        "body": body,
                        "relocations": rels,
                        "jt_obj_arms": jt_obj_arms,
                        "obj_lits": obj_lits,
                    }
    for spec in SPECS:
        if spec["id"] not in found:
            raise RuntimeError(f"Failed to locate compiled function for {spec['id']} ({spec['length']} B)")
    return found


def classify_relocation(rel: dict, spec: dict, target_body: bytes, elf: StaticElf64, unwind_target, obj_lits=None, jt_obj_arms=None) -> dict:
    start_va = spec["start"]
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
            if spec["jump_table_rel_offset"] is not None and off == spec["jump_table_rel_offset"]:
                if dest != spec["jump_table_va"]:
                    raise ValueError(f"Jump table VA mismatch: 0x{dest:x} != 0x{spec['jump_table_va']:x}")
                t_ents = struct.unpack_from("<5i", elf.read_va(dest, 20), 0)
                t_arms = [dest + x - start_va for x in t_ents]
                if t_arms != spec["jump_table_arms"]:
                    raise ValueError(f"Jump table arms mismatch: {[hex(a) for a in t_arms]} != {[hex(a) for a in spec['jump_table_arms']]}")
                if jt_obj_arms is not None and jt_obj_arms != t_arms:
                    raise ValueError(f"Object jump table arms {[hex(a) for a in jt_obj_arms]} != target {[hex(a) for a in t_arms]}")
                detail["jump_table_arms"] = [f"0x{a:x}" for a in t_arms]
            elif off in spec["expected_literals"]:
                want_lit = spec["expected_literals"][off]
                got_lit = elf.read_va(dest, len(want_lit))
                if got_lit != want_lit:
                    raise ValueError(f"Literal mismatch at +0x{off:x} (0x{dest:x}): got {got_lit!r}, want {want_lit!r}")
                if obj_lits is not None and off in obj_lits and obj_lits[off] != want_lit:
                    raise ValueError(f"Object literal mismatch at +0x{off:x}: got {obj_lits[off]!r}, want {want_lit!r}")
                detail["rodata_literal"] = want_lit.decode("utf-8")
            else:
                raise ValueError(f"Unexpected .rodata relocation at +0x{off:x} -> 0x{dest:x}")
        else:
            r0 = elf.reladyn.get(dest)
            if not (r0 and r0["addend"]):
                raise ValueError(f".data.rel.ro target 0x{dest:x} at +0x{off:x} has no relocation entry")
            detail["relro_slot0_va"] = f"0x{r0['addend']:x}"
            detail["relro_slot0_section"] = elf.section_of(r0["addend"])
            if elf.section_of(r0["addend"]) == ".rodata":
                s0 = elf.read_va(r0["addend"], 80).split(b"\0", 1)[0]
                detail["relro_slot0_str"] = s0.decode("utf-8", "replace")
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


def norm_rels(rels: list) -> list:
    return [
        {
            "offset": r["offset"],
            "type": r["type"],
            "addend": r["addend"],
            "width": r["width"],
            "symbol": re.sub(r"\.llvm\.\d+$", "", r["symbol"]),
        }
        for r in rels
    ]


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
    actual = {
        p.relative_to(HERE).as_posix()
        for p in sorted(HERE.rglob("*"))
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    }
    missing = sorted(actual - listed)
    if missing:
        raise ValueError(f"Packet files unlisted in MANIFEST.sha256: {missing}")


def build_and_compare(elf: StaticElf64, unwind_target) -> tuple:
    tmp_root = "/tmp" if Path("/tmp").is_dir() else None
    with tempfile.TemporaryDirectory(dir=tmp_root) as td_a, tempfile.TemporaryDirectory(dir=tmp_root) as td_b:
        found_a = build_once(Path(td_a))
        found_b = build_once(Path(td_b))

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    concat_bodies = bytearray()
    out_records = []

    for spec in SPECS:
        sid = spec["id"]
        ra, rb = found_a[sid], found_b[sid]
        if ra["body"] != rb["body"]:
            raise RuntimeError(f"Non-deterministic rebuild for {sid}: pass A body != pass B body")
        if norm_rels(ra["relocations"]) != norm_rels(rb["relocations"]):
            raise RuntimeError(f"Non-deterministic rebuild for {sid}: pass A relocations != pass B relocations")
        fa = uc.Object(ra["object_bytes"]).frame(ra["shndx"], ra["section_offset"])
        fb = uc.Object(rb["object_bytes"]).frame(rb["shndx"], rb["section_offset"])
        if ur.frame_digest(fa) != ur.frame_digest(fb):
            raise RuntimeError(f"Non-deterministic rebuild for {sid}: pass A unwind != pass B unwind")

        body = ra["body"]
        assert len(body) == spec["length"]
        assert len(concat_bodies) == spec["body_offset"]
        concat_bodies.extend(body)

        target_body = elf.read_va(spec["start"], spec["length"])
        bp_rels = [{"offset": r["offset"], "type": r["type"], "addend": r["addend"], "width": r["width"]} for r in ra["relocations"]]
        cmp_res = bp.compare(body, target_body, bp_rels)
        if cmp_res["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Non-relocation diffs for {sid}: {cmp_res['non_relocation_difference_offsets']}")
        if not all(body[r["offset"] : r["offset"] + r["width"]] == b"\x00\x00\x00\x00" for r in bp_rels):
            raise RuntimeError(f"Expected unlinked 00000000 placeholders in all relocation slots for {sid}")

        verified_rels = [
            classify_relocation(r, spec, target_body, elf, unwind_target, ra["obj_lits"], ra["jt_obj_arms"])
            for r in ra["relocations"]
        ]
        caller_sites = verify_caller_edge(elf, unwind_target, spec["caller_va"], spec["start"])
        tf = unwind_target.frame(spec["start"])
        u_diffs = uc.differences(fa, tf)
        u_cause = uc.cause(fa, tf) if u_diffs else "equal"
        fde_b, lsda_b = ur.frame_sizes(tf)
        if u_cause != "equal":
            raise RuntimeError(f"Unwind parity failed for {sid}: result={u_cause} diffs={u_diffs}")
        u_rec = {
            "result": u_cause,
            "diffs": u_diffs,
            "record": ur.frame_digest(fa),
            "target_record": ur.frame_digest(tf),
            "fde_bytes": fde_b,
            "lsda_bytes": lsda_b,
            "call_sites": len(tf["sites"] or []),
            "cie_equal": fa["cie"] == tf["cie"],
            "cfa_equal": fa["cfa"] == tf["cfa"],
            "lsda_equal": fa["lsda"] == tf["lsda"],
        }
        ur.validate_unwind_record(
            {
                "result": u_rec["result"],
                "record": u_rec["record"],
                "fde_bytes": u_rec["fde_bytes"],
                "lsda_bytes": u_rec["lsda_bytes"],
                "evidence": "research/work-items/RE-011-i3918-evm-wire-pretty-2334200/records.json",
                "harness": "research/work-items/RE-011-i3918-evm-wire-pretty-2334200",
                "symbol": ra["symbol"],
            },
            spec["start"],
            unwind_target,
        )

        raw_eq = sum(1 for a, b in zip(body, target_body) if a == b)
        rel_bytes = sum(r["width"] for r in verified_rels)
        pred_count = sum(1 for r in verified_rels if r["resolution"] == "predicted")
        fill_count = sum(1 for r in verified_rels if r["resolution"] == "target_filled")
        insn_cnt = sum(1 for _ in md.disasm(target_body, spec["start"]))

        rec_entry = {
            "id": sid,
            "name": spec["name"],
            "address": f"0x{spec['start']:x}",
            "start": spec["start"],
            "end": spec["end"],
            "length": spec["length"],
            "offset": spec["body_offset"],
            "source_offset": spec["body_offset"],
            "source_body_sha256": sha256_bytes(body),
            "symbol": ra["symbol"],
            "caller_va": f"0x{spec['caller_va']:x}",
            "caller_sites": caller_sites,
            "rebuilt_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(target_body),
            "capstone_instructions": insn_cnt,
            "raw_equal_bytes": raw_eq,
            "relocation_bytes": rel_bytes,
            "non_relocation_bytes": spec["length"] - rel_bytes,
            "non_relocation_differences": 0,
            "relocation_count": len(verified_rels),
            "predicted_relocations": pred_count,
            "target_filled_relocations": fill_count,
            "relocations": verified_rels,
            "unwind": u_rec,
        }
        if spec["jump_table_va"] is not None:
            rec_entry["jump_table"] = {
                "va": f"0x{spec['jump_table_va']:x}",
                "relocation_offset": f"0x{spec['jump_table_rel_offset']:x}",
                "arms_relative": [f"0x{a:x}" for a in spec["jump_table_arms"]],
                "arms_va": [f"0x{spec['start'] + a:x}" for a in spec["jump_table_arms"]],
            }
        out_records.append(rec_entry)

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    record = {
        "schema_version": 1,
        "work_item": "RE-011-i3918-evm-wire-pretty-2334200",
        "tracking_issues": [3918],
        "component": "evm",
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "rustc_version": rustc_ver,
        "dual_clean_offline_rebuild_identical": True,
        "bodies_sha256": sha256_bytes(bytes(concat_bodies)),
        "records": out_records,
    }
    return bytes(concat_bodies), record


def run_check(elf: StaticElf64, unwind_target):
    rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes()
    want_total = sum(s["length"] for s in SPECS)
    if len(bodies) != want_total:
        raise ValueError(f"bodies.bin size {len(bodies)} != {want_total}")
    if sha256_bytes(bodies) != rec["bodies_sha256"]:
        raise ValueError("bodies.bin sha256 mismatch vs records.json")
    for spec, r0 in zip(SPECS, rec["records"]):
        body = bodies[spec["body_offset"] : spec["body_offset"] + spec["length"]]
        if sha256_bytes(body) != r0["rebuilt_sha256"]:
            raise ValueError(f"body slice sha256 mismatch for {spec['id']}")
        target_body = elf.read_va(spec["start"], spec["length"])
        if sha256_bytes(target_body) != r0["target_body_sha256"]:
            raise ValueError(f"target_body_sha256 mismatch for {spec['id']}")
        bp_rels = [{"offset": r["offset"], "type": r["type"], "addend": r["addend"], "width": r["width"]} for r in r0["relocations"]]
        cmp_res = bp.compare(body, target_body, bp_rels)
        if cmp_res["non_relocation_difference_offsets"]:
            raise ValueError(f"Non-relocation diffs for {spec['id']}: {cmp_res['non_relocation_difference_offsets']}")
        if not all(body[r["offset"] : r["offset"] + r["width"]] == b"\x00\x00\x00\x00" for r in bp_rels):
            raise ValueError(f"Relocation slots in bodies.bin are not unlinked 00000000 placeholders for {spec['id']}")
        for r in r0["relocations"]:
            chk = classify_relocation(r, spec, target_body, elf, unwind_target)
            if chk["target_va"] != r["target_va"] or chk["target_section"] != r["target_section"] or chk["resolution"] != r["resolution"]:
                raise ValueError(f"Relocation drift in {spec['id']} at +0x{r['offset']:x}")
        verify_caller_edge(elf, unwind_target, spec["caller_va"], spec["start"])
        ur.validate_unwind_record(
            {
                "result": r0["unwind"]["result"],
                "record": r0["unwind"]["record"],
                "fde_bytes": r0["unwind"]["fde_bytes"],
                "lsda_bytes": r0["unwind"]["lsda_bytes"],
                "evidence": "research/work-items/RE-011-i3918-evm-wire-pretty-2334200/records.json",
                "harness": "research/work-items/RE-011-i3918-evm-wire-pretty-2334200",
                "symbol": r0["symbol"],
            },
            spec["start"],
            unwind_target,
        )
    if (HERE / "MANIFEST.sha256").is_file():
        verify_manifest()
    for r0 in rec["records"]:
        print(
            f"CHECK OK: {r0['address']} ({r0['length']} B, 0 non-reloc diffs "
            f"[{r0['non_relocation_bytes']}/{r0['non_relocation_bytes']} equal, {r0['raw_equal_bytes']}/{r0['length']} raw-equal], "
            f"{r0['relocation_count']} relocs [{r0['predicted_relocations']} predicted, {r0['target_filled_relocations']} target-filled], "
            f"unwind={r0['unwind']['result']} {r0['unwind']['record']} FDE={r0['unwind']['fde_bytes']}B LSDA={r0['unwind']['lsda_bytes']}B)."
        )


def run_self_test(elf: StaticElf64, unwind_target):
    rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes()

    # Controls 1 & 2: flip 1 non-relocation byte on 0x2334200 and 0x2336d60
    for idx, (spec, r0) in enumerate(zip(SPECS, rec["records"]), 1):
        body = bodies[spec["body_offset"] : spec["body_offset"] + spec["length"]]
        target_body = elf.read_va(spec["start"], spec["length"])
        bp_rels = [{"offset": r["offset"], "type": r["type"], "addend": r["addend"], "width": r["width"]} for r in r0["relocations"]]
        bad = bytearray(body)
        bad[0] ^= 0xFF
        c = bp.compare(bytes(bad), target_body, bp_rels)
        assert c["non_relocation_difference_offsets"] == [0], f"Control {idx} failed: {c}"

    s0, r0 = SPECS[0], rec["records"][0]
    b0 = bodies[s0["body_offset"] : s0["body_offset"] + s0["length"]]
    t0 = elf.read_va(s0["start"], s0["length"])
    bp0 = [{"offset": r["offset"], "type": r["type"], "addend": r["addend"], "width": r["width"]} for r in r0["relocations"]]

    # Control 3: truncated body
    try:
        bp.compare(b0[:-1], t0, bp0)
        raise AssertionError("Control 3 failed")
    except ValueError:
        pass

    # Control 4: shifted relocation offset
    bad_rels = [dict(r) for r in bp0]
    bad_rels[0]["offset"] += 1
    c4 = bp.compare(b0, t0, bad_rels)
    assert len(c4["non_relocation_difference_offsets"]) > 0, "Control 4 failed"

    # Control 5: corrupted literal key (Legacy -> LegacX)
    bad_spec = dict(s0, expected_literals=dict(s0["expected_literals"]))
    bad_spec["expected_literals"][0xDBC] = b"LegacX"
    lit_rel = next(r for r in r0["relocations"] if r["offset"] == 0xDBC)
    try:
        classify_relocation(lit_rel, bad_spec, t0, elf, unwind_target)
        raise AssertionError("Control 5 failed")
    except ValueError:
        pass

    # Control 6: corrupted jump table arm
    bad_jt_spec = dict(s0, jump_table_arms=[0x41, 0x3BC, 0x1FC, 0x2DC, 0x11C])
    jt_rel = next(r for r in r0["relocations"] if r["offset"] == s0["jump_table_rel_offset"])
    try:
        classify_relocation(jt_rel, bad_jt_spec, t0, elf, unwind_target)
        raise AssertionError("Control 6 failed")
    except ValueError:
        pass

    # Control 7: out-of-range relocation target VA
    bad_tgt = bytearray(t0)
    struct.pack_into("<i", bad_tgt, r0["relocations"][0]["offset"], 0x3FFFFFFF)
    try:
        classify_relocation(r0["relocations"][0], s0, bytes(bad_tgt), elf, unwind_target)
        raise AssertionError("Control 7 failed")
    except ValueError:
        pass

    # Control 8: fake equal unwind digest
    try:
        ur.validate_unwind_record(
            {
                "result": "equal",
                "record": "0000000000000000",
                "fde_bytes": r0["unwind"]["fde_bytes"],
                "lsda_bytes": r0["unwind"]["lsda_bytes"],
                "evidence": "research/work-items/RE-011-i3918-evm-wire-pretty-2334200/records.json",
            },
            s0["start"],
            unwind_target,
        )
        raise AssertionError("Control 8 failed")
    except ValueError:
        pass

    # Control 9: corrupted manifest digest
    with tempfile.TemporaryDirectory(dir="/tmp" if Path("/tmp").is_dir() else None) as td:
        bad_m = Path(td) / "MANIFEST.sha256"
        orig = (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        bad_m.write_text("\n".join(["0" * 64 + "  " + orig[0].split("  ", 1)[1]] + orig[1:]) + "\n", encoding="utf-8")
        try:
            verify_manifest(bad_m)
            raise AssertionError("Control 9 failed")
        except ValueError:
            pass

    print("SELF-TEST OK: all 9 negative corruption controls rejected as expected.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if not any((args.write, args.rebuild, args.check, args.self_test)):
        args.check = True

    node_bytes = NODE.read_bytes()
    if sha256_bytes(node_bytes) != TARGET_SHA256:
        raise RuntimeError("Node #115 binary SHA-256 mismatch")
    elf = StaticElf64(node_bytes)
    unwind_target = uc.load_target()

    if args.write:
        bodies, rec = build_and_compare(elf, unwind_target)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8", newline="\n")
        lines = [
            f"rustc: {rec['rustc_version']}",
            f"target: {rec['target_binary']} sha256={rec['target_sha256']}",
            f"dual_clean_offline_rebuild: pass_a == pass_b == {rec['bodies_sha256']} ({len(bodies)} B total)",
        ]
        for r0 in rec["records"]:
            lines.append(
                f"{r0['address']}..{r0['end']} ({r0['length']} B, {r0['capstone_instructions']} insns, caller {r0['caller_va']} @ {r0['caller_sites']}): "
                f"0 non-reloc diffs ({r0['non_relocation_bytes']}/{r0['non_relocation_bytes']} equal, "
                f"{r0['raw_equal_bytes']}/{r0['length']} raw-equal, {r0['relocation_bytes']} reloc B across {r0['relocation_count']} fields: "
                f"{r0['predicted_relocations']} predicted, {r0['target_filled_relocations']} target-filled), "
                f"unwind={r0['unwind']['result']} {r0['unwind']['record']} fde={r0['unwind']['fde_bytes']}B lsda={r0['unwind']['lsda_bytes']}B"
            )
        (HERE / "offline.log").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        print("WRITE OK:", rec["bodies_sha256"])

    if args.rebuild:
        bodies, rec = build_and_compare(elf, unwind_target)
        committed_bodies = (HERE / "bodies.bin").read_bytes()
        committed_rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        if bodies != committed_bodies:
            raise RuntimeError("Rebuilt bodies.bin differs from committed bodies.bin")

        def strip_anon(d):
            c = json.loads(json.dumps(d))
            for r0 in c["records"]:
                for rel in r0["relocations"]:
                    rel["symbol"] = re.sub(r"\.llvm\.\d+$", "", rel["symbol"])
            return c

        if strip_anon(rec) != strip_anon(committed_rec):
            raise RuntimeError("Rebuilt records.json differs from committed records.json")
        print(f"REBUILD OK: dual clean offline rebuilds match committed bodies.bin ({len(bodies)} B) and records.json.")

    if args.check:
        run_check(elf, unwind_target)

    if args.self_test:
        run_self_test(elf, unwind_target)


if __name__ == "__main__":
    main()
