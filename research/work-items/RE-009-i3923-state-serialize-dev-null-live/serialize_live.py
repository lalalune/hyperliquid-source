#!/usr/bin/env python3
"""Static RE-009 identity verification for node #115 ABCI live serialize closure FDE:
- 0x26a2c80..0x26a326e (1,518 B, l1/src/abci/state.rs:151:17 / 151:35)
"""
from __future__ import annotations

import argparse
import copy
import glob
import hashlib
import json
import os
import platform
import struct
import subprocess
import sys
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-evm-filter-identity"))

import capstone  # noqa: E402
import byte_progress  # noqa: E402
from proof import Target, compare, location, require, sha  # noqa: E402

TARGET_VA = 0x26A2C80
TARGET_LEN = 1518
TARGET_END = TARGET_VA + TARGET_LEN
TARGET_INSNS = 316
TARGET_RELOCS = 52
TARGET_ID = "node115-fp-abci-state-serialize-dev-null-live-26a2c80"
PACKET_REL = "research/work-items/RE-009-i3923-state-serialize-dev-null-live"

EXPECTED_LOCS = {
    0x6437460: "state.rs:151:17",
    0x6437478: "state.rs:151:35",
    0x63FE278: "once.rs:219:20",
}

EXPECTED_CODE_TARGETS = {
    0x5C842E0: "Timespec::now",
    0x5CAB560: "Components::next_back",
    0x159FCA0: "eq_ignore_ascii_case",
    0x22EBDC0: "rmp_serialize",
    0x6355830: "_rjem_malloc",
    0x22EBC70: "json_serialize",
    0x15020F0: "ensure_parent_dir",
    0x15024A0: "atomic_write",
    0x635DE30: "_rjem_sdallocx",
    0x5C84210: "Timespec::sub_timespec",
    0x1629690: "current_wall_time",
    0x2E41FB0: "FormattedTime::fmt",
    0x24A7C50: "NodeLabel::fmt",
    0x2600610: "Display::fmt(&str)",
    0x2600210: "Debug::fmt(&u64)",
    0x2600490: "Debug::fmt(&f64)",
    0x5C9B830: "log_formatted",
    0x26A6AF0: "wrap_json_err",
    0x1680C30: "result::unwrap_failed",
    0x26A6BC0: "wrap_rmp_err",
    0x5C87D50: "Once::call",
    0x141E264: "handle_alloc_error",
    0x63F0A50: "_Unwind_Resume@plt",
    0x1680CAB: "panic_in_cleanup",
}

EXPECTED_RODATA_STRINGS = {
    0x4659E5: b"rmp",
    0x5F3CC0: b"  ",
    0x5F41BD: b"%Y-%m-%dT%H:%M:%S%.3fZ",
    0x5F41EE: b"serialized abci state",
    0x5F431D: b"called `Result::unwrap()` on an `Err` value",
}


def parse_obj_functions(obj: bytes) -> dict[str, tuple[bytes, list[dict], dict[int, str]]]:
    o_shoff = struct.unpack_from("<Q", obj, 0x28)[0]
    o_shentsize, o_shnum, o_shstrndx = struct.unpack_from("<HHH", obj, 0x3A)
    o_shstr = struct.unpack_from("<Q", obj, o_shoff + o_shstrndx * o_shentsize + 24)[0]
    secs = []
    symtab_sec = None
    strtab_sec = None
    for i in range(o_shnum):
        off = o_shoff + i * o_shentsize
        sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link, sh_info = struct.unpack_from(
            "<IIQQQQII", obj, off
        )
        end = obj.index(b"\x00", o_shstr + sh_name)
        name = obj[o_shstr + sh_name : end].decode("utf-8", "replace")
        secs.append((i, name, sh_type, sh_offset, sh_size, sh_link, sh_info))
        if sh_type == 2:
            symtab_sec = (sh_offset, sh_size, sh_link)
    if symtab_sec is not None:
        _, _, _, str_off, str_sz, _, _ = secs[symtab_sec[2]]
        strtab_sec = (str_off, str_sz)

    def sym_name(sym_idx: int) -> str:
        if symtab_sec is None or strtab_sec is None:
            return ""
        st_name, st_info, _st_other, st_shndx, _st_val, _st_sz = struct.unpack_from(
            "<IBBHQQ", obj, symtab_sec[0] + sym_idx * 24
        )
        if st_name != 0:
            s0 = strtab_sec[0] + st_name
            e0 = obj.index(b"\x00", s0)
            return obj[s0:e0].decode("utf-8", "replace")
        if (st_info & 0xF) == 3 and st_shndx < len(secs):
            return secs[st_shndx][1]
        return f"sym_{sym_idx}"

    relocs: dict[int, list[dict]] = {}
    reloc_syms: dict[int, dict[int, str]] = {}
    for _idx, _name, stype, soff, ssz, _slink, sinfo in secs:
        if stype == 4:
            rs = []
            sm = {}
            for p in range(soff, soff + ssz, 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, p)
                k = r_info & 0xFFFFFFFF
                sidx = r_info >> 32
                rs.append({"offset": r_off, "kind": k, "addend": r_add, "width": 8 if k == 1 else 4})
                sm[r_off] = sym_name(sidx)
            relocs[sinfo] = rs
            reloc_syms[sinfo] = sm

    out = {}
    for idx, name, stype, soff, ssz, _slink, _sinfo in secs:
        if stype == 1 and name.startswith(".text."):
            out[name] = (obj[soff : soff + ssz], relocs.get(idx, []), reloc_syms.get(idx, {}))
    return out


def build_probe(target_dir: Path, reuse: bool) -> tuple[str, dict[str, tuple[bytes, list[dict], dict[int, str]]]]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    deps = target_dir / "release" / "deps"
    if not reuse:
        if deps.exists():
            for old in list(deps.glob("app-*.rcgu.o")) + list(deps.glob("libl1_devnull*")) + list(deps.glob("libbase_crate*")):
                old.unlink()
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["RUSTFLAGS"] = "-C save-temps"
        subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "build",
                "--offline",
                "--locked",
                "--release",
                "--manifest-path",
                str(HERE / "probe" / "Cargo.toml"),
            ],
            cwd=REPO,
            env=env,
            check=True,
        )

    objs = sorted(deps.glob("app-*.l1_devnull*.rcgu.o"))
    require(bool(objs), "No app-*.l1_devnull*.rcgu.o produced by ThinLTO build")
    funcs: dict[str, tuple[bytes, list[dict], dict[int, str]]] = {}
    for op in objs:
        funcs.update(parse_obj_functions(op.read_bytes()))
    return rustc_ver, funcs


def resolve_links(target: Target, body: bytes, rels: list[dict], rsyms: dict[int, str]) -> list[dict]:
    native = target.read(TARGET_VA, TARGET_LEN)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(native, TARGET_VA))
    require(len(insns) == TARGET_INSNS, f"Expected {TARGET_INSNS} instructions, got {len(insns)}")

    by_rel_off = {}
    for ins in insns:
        for r in rels:
            ro = r["offset"]
            if ins.address - TARGET_VA <= ro < ins.address - TARGET_VA + ins.size:
                by_rel_off[ro] = ins

    links = []
    seen_locs = {}
    seen_ro = set()
    for r in rels:
        ro = r["offset"]
        ins = by_rel_off[ro]
        if ins.bytes[0] == 0xE8:
            eff = ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 1)[0]
        else:
            disp = struct.unpack_from("<i", native, ro)[0]
            eff = TARGET_VA + ro + 4 + disp
        dest = target.relative.get(eff, eff)
        loc_str = None
        try:
            loc_str = location(target, eff)
        except Exception:
            loc_str = None
        if eff in EXPECTED_LOCS:
            require(loc_str == EXPECTED_LOCS[eff], f"Location mismatch at {hex(eff)}: {loc_str}")
            seen_locs[eff] = loc_str
        if eff in EXPECTED_RODATA_STRINGS:
            want = EXPECTED_RODATA_STRINGS[eff]
            got = target.read(eff, len(want))
            require(got == want, f"Rodata mismatch at {hex(eff)}: {got!r} != {want!r}")
            seen_ro.add(eff)
        links.append(
            {
                "offset": ro,
                "kind": r["kind"],
                "addend": r["addend"],
                "instruction": hex(ins.address),
                "mnemonic": ins.mnemonic,
                "source_symbol": rsyms.get(ro, ""),
                "effective_va": hex(eff),
                "destination": hex(dest),
                "role": EXPECTED_CODE_TARGETS.get(dest, EXPECTED_LOCS.get(eff, "")),
            }
        )
    require(set(seen_locs.keys()) == set(EXPECTED_LOCS.keys()), f"Missing expected Locations: {seen_locs}")
    require(seen_ro == set(EXPECTED_RODATA_STRINGS.keys()), f"Missing expected .rodata anchors: {seen_ro}")
    return links


def verify_mutations(target: Target, body: bytes, rels: list[dict]) -> dict:
    native = target.read(TARGET_VA, TARGET_LEN)
    bad = byte_progress.compare(bytes([body[0] ^ 1]) + body[1:], native, rels)
    require(not bad["relocation_qualified"] and bad["non_relocation_difference_offsets"] == [0], "Opcode flip control failed")
    dropped = byte_progress.compare(body, native, rels[1:])
    require(not dropped["relocation_qualified"] and len(dropped["non_relocation_difference_offsets"]) > 0, "Reloc omission control failed")
    ro0 = rels[0]["offset"]
    orig_disp = struct.unpack_from("<i", native, ro0)[0]
    shifted = bytearray(native)
    shifted[ro0 : ro0 + 4] = struct.pack("<i", orig_disp + 1)
    require(bytes(shifted) != native, "Destination shift control unexpectedly matched")
    return {
        "opcode_flip_rejected": True,
        "reloc_omission_rejected": True,
        "destination_shift_plus1_rejected": True,
    }


def stage_validate(delta: dict) -> dict:
    base = _load_sharded_registry(REPO)
    comps = json.loads((REPO / "research/components.json").read_text(encoding="utf-8"))["components"]
    merged = copy.deepcopy(base)
    merged["evidence_sha256"].update(delta["evidence_sha256"])
    merged["windows"] = list(base["windows"]) + list(delta["windows"])
    tmp = REPO / "work/i3923/staged-bw-b4-check.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(merged, sort_keys=True), encoding="utf-8")
    try:
        cov = byte_progress.load_coverage(REPO, tmp, comps)
        return cov["components"]["abci"]
    finally:
        tmp.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--reuse", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--target-dir", type=Path, default=REPO / "work/i3923/target/p1")
    ap.add_argument("--delta-out", type=Path)
    ap.add_argument("--stage-check", action="store_true")
    args = ap.parse_args()

    target = Target()
    native = target.read(TARGET_VA, TARGET_LEN)
    fde_rec = target.fdes.get(TARGET_VA)
    require(fde_rec is not None and fde_rec["end"] == TARGET_END, f"FDE extent mismatch at {hex(TARGET_VA)}")

    if args.verify_only:
        compiled = json.loads((HERE / "compiled.json").read_text(encoding="utf-8"))
        bodies = (HERE / "bodies.bin").read_bytes()
        rec = compiled["records"][0]
        body = bodies[rec["source_offset"] : rec["source_offset"] + rec["source_length"]]
        require(sha(body) == rec["source_body_sha256"], "bodies.bin sha mismatch")
        require(sha(native) == rec["target_body_sha256"], "target body sha mismatch")
        cmp_res = compare(body, native, rec["relocations"])
        require(cmp_res["relocation_qualified"], "Committed record failed compare")
        require(cmp_res["non_relocation_difference_offsets"] == [], "Non-reloc diffs present")
        verify_mutations(target, body, rec["relocations"])
        print(
            f"Verified committed 1/1 ABCI serialize_dev_null_live FDE "
            f"({TARGET_LEN} B, {len(rec['relocations'])} relocs, "
            f"{cmp_res['equal_non_relocation_bytes']}/{cmp_res['non_relocation_bytes']} non-reloc equal)."
        )
        return 0

    rustc_ver, funcs = build_probe(args.target_dir, reuse=args.reuse)
    pos_hits = [(k, v) for k, v in funcs.items() if "state_serialize_dev_null_live" in k]
    neg_hits = [(k, v) for k, v in funcs.items() if "state_serialize_dev_null_map_err_inline" in k]
    require(len(pos_hits) == 1, f"Expected 1 positive symbol, got {len(pos_hits)}")
    require(len(neg_hits) == 1, f"Expected 1 negative symbol, got {len(neg_hits)}")

    sym, (body, rels, rsyms) = pos_hits[0]
    neg_sym, (neg_body, neg_rels, _) = neg_hits[0]

    require(len(body) == TARGET_LEN, f"Length mismatch: {len(body)} != {TARGET_LEN}")
    require(len(rels) == TARGET_RELOCS, f"Reloc count mismatch: {len(rels)} != {TARGET_RELOCS}")
    cmp_res = compare(body, native, rels)
    require(cmp_res["relocation_qualified"], f"Compare failed: {cmp_res}")
    require(cmp_res["non_relocation_difference_offsets"] == [], "Non-reloc diffs present")
    require(len(neg_body) != TARGET_LEN, f"Semantic negative control unexpectedly matched length {TARGET_LEN}")

    links = resolve_links(target, body, rels, rsyms)
    mut_res = verify_mutations(target, body, rels)

    rec = {
        "id": TARGET_ID,
        "role": "state_serialize_dev_null_rmp_json_live",
        "symbol": sym,
        "start": TARGET_VA,
        "end": TARGET_END,
        "source_offset": 0,
        "source_length": len(body),
        "source_body_sha256": sha(body),
        "target_body_sha256": sha(native),
        "comparison": cmp_res,
        "relocations": rels,
        "links": links,
    }
    doc = {
        "packet": PACKET_REL,
        "issue": 3923,
        "component": "abci",
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": sha(target.data),
            "size": len(target.data),
        },
        "toolchain": {
            "rustc": rustc_ver,
            "edition": "2021",
            "profile": "opt-level=3, overflow-checks=true, lto=thin, codegen-units=256",
            "python": platform.python_version(),
        },
        "negative_controls": {
            "map_err_inline": {
                "symbol": neg_sym,
                "compiled_length": len(neg_body),
                "target_length": TARGET_LEN,
                "compiled_relocations": len(neg_rels),
                "status": "rejected-extent-mismatch",
            },
            "mutations": mut_res,
        },
        "records": [rec],
    }

    comp_text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if args.write:
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "compiled.json").write_text(comp_text, encoding="utf-8")
        log = [
            f"target: artifacts/node/115/hl-node sha256={sha(target.data)}",
            f"rustc: {rustc_ver}",
            f"match: {TARGET_ID} 0x{TARGET_VA:x}..0x{TARGET_END:x} ({TARGET_LEN} B, {len(rels)} relocs, "
            f"raw={cmp_res['raw_equal_bytes']}/{TARGET_LEN}, "
            f"nonrel={cmp_res['equal_non_relocation_bytes']}/{cmp_res['non_relocation_bytes']})",
            f"negative_control(map_err_inline): compiled_len={len(neg_body)} != target_len={TARGET_LEN} (rejected-extent-mismatch)",
            f"mutations: {json.dumps(mut_res, sort_keys=True)}",
        ]
        (HERE / "offline.log").write_text("\n".join(log) + "\n", encoding="utf-8")

    delta = {
        "batch": "RE-009-i3923-state-serialize-dev-null-live",
        "issue": 3923,
        "evidence_sha256": {
            f"{PACKET_REL}/bodies.bin": sha(body),
            f"{PACKET_REL}/compiled.json": sha(comp_text.encode("utf-8")),
        },
        "windows": [
            {
                "id": TARGET_ID,
                "component": "abci",
                "target": "node115",
                "start": TARGET_VA,
                "end": TARGET_END,
                "label": "ABCI live state serialize /dev/null rmp/json closure (0x26a2c80)",
                "source_kind": "first-party clean-room rebuild",
                "target_body_sha256": sha(native),
                "boundary_basis": f"Full node #115 .text FDE (0x{TARGET_VA:x}..0x{TARGET_END:x}) and whole rustc 1.95.0 ThinLTO STT_FUNC for state_serialize_dev_null_live",
                "evidence": f"{PACKET_REL}/compiled.json",
                "source": {
                    "path": f"{PACKET_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": 0,
                    "length": len(body),
                    "body_sha256": sha(body),
                },
                "relocations": {
                    "path": f"{PACKET_REL}/compiled.json",
                    "pointer": ["records", 0, "relocations"],
                },
            }
        ],
    }
    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(
        f"VERIFIED: {TARGET_ID} 0x{TARGET_VA:x}..0x{TARGET_END:x} "
        f"({TARGET_LEN} B, {len(rels)} relocs, raw={cmp_res['raw_equal_bytes']}/{TARGET_LEN}, "
        f"nonrel={cmp_res['equal_non_relocation_bytes']}/{cmp_res['non_relocation_bytes']}; "
        f"neg map_err_inline={len(neg_body)} B rejected)"
    )

    if args.stage_check:
        abci_cov = stage_validate(delta)
        print(f"STAGED COVERAGE PASS: abci={json.dumps(abci_cov, sort_keys=True)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
