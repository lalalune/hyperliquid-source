#!/usr/bin/env python3
"""Static and rebuild verification for RE-011-i3918-evm-host-sload-2993bd0.

Matches Node #115 `revm_interpreter::instructions::host::sload` at:
- 0x2993bd0..0x2993fe2 (1,042 B, component: evm, instruction table entry 0x64421a0)
- 0x2993ff0..0x2994402 (1,042 B, component: evm, instruction table entry 0x64414b0)

Never executes captured Node #115 code.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE115 = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_NAME = "re11_evm_host_sload_2993bd0"
REL_BODIES = "research/work-items/RE-011-i3918-evm-host-sload-2993bd0/bodies.bin"
REL_RECORDS = "research/work-items/RE-011-i3918-evm-host-sload-2993bd0/records.json"

TARGETS = [
    {
        "id": "node115-i3918-evm-host-sload-2993bd0",
        "label": "revm_interpreter::instructions::host::sload<EthInterpreter, Context<Db1>> (0x2993bd0)",
        "start": 0x2993BD0,
        "end": 0x2993FE2,
        "length": 1042,
        "table_slot": "0x64421a0",
        "sload_got": "0x64e6d98",
        "sload_callee": "0x433bcf0",
        "sym_filter": "Infallible",
    },
    {
        "id": "node115-i3918-evm-host-sload-2993ff0",
        "label": "revm_interpreter::instructions::host::sload<EthInterpreter, Context<Db2>> (0x2993ff0)",
        "start": 0x2993FF0,
        "end": 0x2994402,
        "length": 1042,
        "table_slot": "0x64414b0",
        "sload_got": "0x64e6d90",
        "sload_callee": "0x4e33680",
        "sym_filter": "5Never",
    },
]

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def _load_elf_text_and_frames(data: bytes) -> tuple[dict, bytes, int, dict[int, int]]:
    helper = runpy.run_path(
        str(ROOT / "research/work-items/RE-002-i3929-serde-content-visitor-census/census.py")
    )
    _text, _locs, _extra, frames = helper["load_node115_elf"](data)
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    tva = toff = tsz = None
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", data, off)[0]
        name = data[shstr_off + name_off : data.index(b"\x00", shstr_off + name_off)]
        if name == b".text":
            tva, toff, tsz = struct.unpack_from("<QQQ", data, off + 16)
            break
    require(tva is not None, ".text section not found")
    return helper, data[toff : toff + tsz], tva, frames


def _compile_sload_objects(helper: dict, target_dir: Path, extra_features: list[str] | None = None) -> list[tuple[str, bytes, list[dict]]]:
    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "--release",
        "--offline",
        "--locked",
        "--quiet",
        "--bin",
        BIN_NAME,
    ]
    if extra_features:
        cmd.extend(["--features", ",".join(extra_features)])
    cmd.extend(["--", "-C", "save-temps"])
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=str(target_dir),
        RUSTC_BOOTSTRAP="1",
        RUSTC_WRAPPER=str(HERE / "sg.sh"),
    )
    env.pop("RUSTFLAGS", None)
    subprocess.run(cmd, cwd=HERE, env=env, check=True)
    found: list[tuple[str, bytes, list[dict]]] = []
    for obj in sorted((target_dir / "release/deps").glob(f"{BIN_NAME}-*.o")):
        raw = obj.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        for names, body, rels in helper["object_functions_xindex"](raw):
            if any("4host5sload" in n for n in names):
                rel_dicts = [
                    {"offset": o, "kind": rt, "type": rt, "width": 4, "addend": a}
                    for o, rt, a in rels
                ]
                found.append((names[0], body, rel_dicts))
    return found


def _build_and_extract(helper: dict, text: bytes, tva: int) -> tuple[bytes, dict]:
    tmp_base = Path(tempfile.mkdtemp(prefix="re11_sload_verify_"))
    try:
        t1 = tmp_base / "build1"
        t2 = tmp_base / "build2"
        t_ctl = tmp_base / "build_ctl"
        f1 = _compile_sload_objects(helper, t1)
        f2 = _compile_sload_objects(helper, t2)

        def pick(items: list[tuple[str, bytes, list[dict]]], filt: str) -> tuple[str, bytes, list[dict]]:
            cands = [x for x in items if filt in x[0]]
            require(len(cands) == 1, f"expected 1 symbol matching {filt}, got {len(cands)}")
            return cands[0]

        bodies = bytearray()
        windows = []
        for spec in TARGETS:
            sym1, body1, rels1 = pick(f1, spec["sym_filter"])
            sym2, body2, rels2 = pick(f2, spec["sym_filter"])
            require(body1 == body2, f"non-deterministic body for {spec["id"]}")
            require(rels1 == rels2, f"non-deterministic relocs for {spec["id"]}")
            require(len(body1) == spec["length"], f"unexpected length {len(body1)} != {spec["length"]}")
            tgt = text[spec["start"] - tva : spec["end"] - tva]
            cmp_res = byte_progress.compare(body1, tgt, rels1)
            require(cmp_res["relocation_qualified"], f"not reloc-qualified: {cmp_res}")
            require(len(cmp_res["non_relocation_difference_offsets"]) == 0, f"non-reloc diffs: {cmp_res}")
            require(len(rels1) == 4, f"expected 4 relocs, got {len(rels1)}")
            off = len(bodies)
            bodies.extend(body1)
            windows.append(
                {
                    "id": spec["id"],
                    "target": "node115",
                    "component": "evm",
                    "dependency": None,
                    "label": spec["label"],
                    "start": spec["start"],
                    "end": spec["end"],
                    "length": spec["length"],
                    "symbol": sym1,
                    "table_slot": spec["table_slot"],
                    "sload_got": spec["sload_got"],
                    "sload_callee": spec["sload_callee"],
                    "target_body_sha256": hashlib.sha256(tgt).hexdigest(),
                    "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                    "relocation_bytes": cmp_res["relocation_bytes"],
                    "non_relocation_differences": 0,
                    "source": {
                        "path": REL_BODIES,
                        "encoding": "binary",
                        "offset": off,
                        "length": len(body1),
                        "body_sha256": hashlib.sha256(body1).hexdigest(),
                    },
                    "relocations": rels1,
                }
            )

        # Source negative control: default 32-byte LocalContext shifts journal off +0x270
        f_ctl = _compile_sload_objects(helper, t_ctl, extra_features=["control_default_local"])
        require(len(f_ctl) == 1, f"expected 1 control symbol, got {len(f_ctl)}")
        _csym, cbody, crels = f_ctl[0]
        for spec in TARGETS:
            tgt = text[spec["start"] - tva : spec["end"] - tva]
            if len(cbody) == len(tgt):
                cres = byte_progress.compare(cbody, tgt, crels)
                require(
                    not cres["relocation_qualified"],
                    f"source negative control unexpectedly matched {spec["id"]}",
                )

        doc = {
            "packet": "RE-011-i3918-evm-host-sload-2993bd0",
            "target": "node115",
            "target_sha256": TARGET_SHA256,
            "toolchain": "rustc 1.95.0 (59807616e)",
            "profile": "release (opt-level=3, overflow-checks=true, lto=thin, -Zshare-generics=yes on up+bin)",
            "bodies_sha256": hashlib.sha256(bytes(bodies)).hexdigest(),
            "windows_total": len(windows),
            "bytes_total": sum(w["length"] for w in windows),
            "raw_equal_bytes_total": sum(w["raw_equal_bytes"] for w in windows),
            "source_negative_control": {
                "feature": "control_default_local",
                "length": len(cbody),
                "rejected_against_all_targets": True,
            },
            "windows": windows,
        }
        return bytes(bodies), doc
    finally:
        shutil.rmtree(tmp_base, ignore_errors=True)


def verify_static(text: bytes, tva: int, frames: dict[int, int]) -> None:
    bodies = (HERE / "bodies.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    require(doc["target_sha256"] == TARGET_SHA256, "target_sha256 mismatch")
    require(hashlib.sha256(bodies).hexdigest() == doc["bodies_sha256"], "bodies_sha256 mismatch")
    require(doc["windows_total"] == len(TARGETS), "windows_total mismatch")

    mutations_tested = 0
    for w, spec in zip(doc["windows"], TARGETS):
        require(w["start"] == spec["start"] and w["end"] == spec["end"], f"range mismatch: {w["id"]}")
        require(frames.get(spec["start"]) == spec["end"], f"FDE boundary mismatch for {hex(spec["start"])}")
        src = bodies[w["source"]["offset"] : w["source"]["offset"] + w["source"]["length"]]
        require(hashlib.sha256(src).hexdigest() == w["source"]["body_sha256"], "source sha mismatch")
        tgt = text[spec["start"] - tva : spec["end"] - tva]
        require(hashlib.sha256(tgt).hexdigest() == w["target_body_sha256"], "target sha mismatch")
        rels = w["relocations"]
        require(len(rels) == 4, f"expected 4 relocs, got {len(rels)}")
        for r in rels:
            require(isinstance(r["kind"], int) and r["width"] == 4, f"bad reloc schema: {r}")

        res = byte_progress.compare(src, tgt, rels)
        require(res["relocation_qualified"], f"compare failed: {res}")
        require(len(res["non_relocation_difference_offsets"]) == 0, f"non-reloc diffs: {res}")
        require(res["raw_equal_bytes"] == 1026, f"raw_equal_bytes={res["raw_equal_bytes"]} != 1026")

        # Byte-mutation controls (6 per window = 12 total)
        rel_offsets = {o for r in rels for o in range(r["offset"], r["offset"] + r["width"])}
        non_rel = [i for i in range(len(src)) if i not in rel_offsets]
        for idx in (non_rel[0], non_rel[len(non_rel) // 2], non_rel[-1]):
            mut = bytearray(src)
            mut[idx] ^= 0xFF
            mres = byte_progress.compare(bytes(mut), tgt, rels)
            require(not mres["relocation_qualified"], f"mutation at {idx} was not rejected")
            mutations_tested += 1
        # Truncation, extension, shifted reloc offset
        for bad_src, bad_rels in (
            (src[:-1], rels),
            (src + b"\x90", rels),
            (src, [{**rels[0], "offset": rels[0]["offset"] + 1}, *rels[1:]]),
        ):
            rejected = False
            try:
                mres = byte_progress.compare(bad_src, tgt, bad_rels)
                rejected = not mres["relocation_qualified"]
            except ValueError:
                rejected = True
            require(rejected, f"structural mutation not rejected for {w["id"]}")
            mutations_tested += 1

        print(
            f"MATCH {w["id"]}: {hex(w["start"])}..{hex(w["end"])} "
            f"({w["length"]} B, {res["raw_equal_bytes"]}/{w["length"]} raw-equal, "
            f"{len(rels)} relocs, 0 non-reloc diffs)"
        )
    print(
        f"PASS: 2/2 windows verified ({doc["bytes_total"]} B, "
        f"{doc["raw_equal_bytes_total"]}/{doc["bytes_total"]} raw-equal, "
        f"{mutations_tested} byte-mutation controls rejected)"
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Deterministic double-build and write bodies.bin + records.json")
    ap.add_argument("--rebuild", action="store_true", help="Deterministic double-build and verify exact match with committed bodies.bin")
    args = ap.parse_args()

    require(NODE115.is_file(), f"Missing target binary: {NODE115}")
    data = NODE115.read_bytes()
    require(hashlib.sha256(data).hexdigest() == TARGET_SHA256, "Node #115 SHA-256 mismatch")
    helper, text, tva, frames = _load_elf_text_and_frames(data)

    if args.write or args.rebuild:
        bodies, doc = _build_and_extract(helper, text, tva)
        if args.write:
            (HERE / "bodies.bin").write_bytes(bodies)
            (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
            print(f"WROTE bodies.bin ({len(bodies)} B, sha256={doc["bodies_sha256"]}) and records.json")
        else:
            require(bodies == (HERE / "bodies.bin").read_bytes(), "rebuilt bodies.bin differs from committed bodies.bin")
            print("REBUILD OK: deterministic double-build bit-identical to committed bodies.bin")

    verify_static(text, tva, frames)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
