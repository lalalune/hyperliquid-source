#!/usr/bin/env python3
"""Static and rebuild verification for RE-011-i3918-evm-instruction-table-closure.

Closes the final 3 uncovered entries across both 256-entry HyperEVM instruction
tables in Node #115 (512 / 512 = 100.00% coverage of tables 0x6441f00 & 0x6441210):
- 0x2991290..0x2991cbb (2,603 B, component: evm, Table 2 op=0xff slot 0x6441a08)
- 0x2991cc0..0x29926eb (2,603 B, component: evm, Table 1 op=0xff slot 0x64426f8)
- 0x2995350..0x29956b5 (  869 B, component: evm, Table 2 op=0x40 slot 0x6441410)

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
REL_BODIES = "research/work-items/RE-011-i3918-evm-instruction-table-closure/bodies.bin"

TARGETS = [
    {
        "id": "node115-i3918-evm-host-selfdestruct-2991290",
        "label": "revm_interpreter::instructions::host::selfdestruct<EthInterpreter, Context<Db2>> (0x2991290)",
        "bin": "re11_evm_selfdestruct_2991290",
        "pkg": "re11_evm_selfdestruct_2991290",
        "fn_substr": "4host12selfdestruct",
        "sym_filter": "Infallible",
        "start": 0x2991290,
        "end": 0x2991CBB,
        "length": 2603,
        "expected_relocs": 23,
        "expected_raw_equal": 2511,
        "table_slot": "0x6441a08",
        "opcode": "0xff (SELFDESTRUCT, Table 2)",
    },
    {
        "id": "node115-i3918-evm-host-selfdestruct-2991cc0",
        "label": "revm_interpreter::instructions::host::selfdestruct<EthInterpreter, Context<Db1>> (0x2991cc0)",
        "bin": "re11_evm_selfdestruct_2991290",
        "pkg": "re11_evm_selfdestruct_2991290",
        "fn_substr": "4host12selfdestruct",
        "sym_filter": "5Never",
        "start": 0x2991CC0,
        "end": 0x29926EB,
        "length": 2603,
        "expected_relocs": 23,
        "expected_raw_equal": 2511,
        "table_slot": "0x64426f8",
        "opcode": "0xff (SELFDESTRUCT, Table 1)",
    },
    {
        "id": "node115-i3918-evm-host-blockhash-2995350",
        "label": "revm_interpreter::instructions::host::blockhash<EthInterpreter, Context<&mut CacheDB<&Store>>> (0x2995350)",
        "bin": "re11_evm_blockhash_2995350",
        "pkg": "re11_evm_blockhash_2995350",
        "fn_substr": "4host9blockhash",
        "sym_filter": "CacheDB",
        "start": 0x2995350,
        "end": 0x29956B5,
        "length": 869,
        "expected_relocs": 3,
        "expected_raw_equal": 857,
        "table_slot": "0x6441410",
        "opcode": "0x40 (BLOCKHASH, Table 2)",
    },
]

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def _strict_object_pairs_219_0004(pairs):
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


def _compile_bin_objects(
    helper: dict,
    target_dir: Path,
    pkg: str,
    bin_name: str,
    fn_substr: str,
    extra_features: list[str] | None = None,
) -> list[tuple[str, bytes, list[dict]]]:
    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "--release",
        "--offline",
        "--locked",
        "--quiet",
        "-p",
        pkg,
        "--bin",
        bin_name,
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
    for obj in sorted((target_dir / "release/deps").glob(f"{bin_name}-*.o")):
        raw = obj.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        for names, body, rels in helper["object_functions_xindex"](raw):
            if any(fn_substr in n for n in names):
                rel_dicts = [
                    {"offset": o, "kind": rt, "type": rt, "width": 4, "addend": a}
                    for o, rt, a in rels
                ]
                found.append((names[0], body, rel_dicts))
    return found


def _build_and_extract(helper: dict, text: bytes, tva: int) -> tuple[bytes, dict]:
    tmp_base = Path(tempfile.mkdtemp(prefix="re11_instr_closure_verify_"))
    try:
        t1 = tmp_base / "build1"
        t2 = tmp_base / "build2"
        t_ctl = tmp_base / "build_ctl"

        sd1 = _compile_bin_objects(
            helper, t1, "re11_evm_selfdestruct_2991290", "re11_evm_selfdestruct_2991290", "4host12selfdestruct"
        )
        sd2 = _compile_bin_objects(
            helper, t2, "re11_evm_selfdestruct_2991290", "re11_evm_selfdestruct_2991290", "4host12selfdestruct"
        )
        bh1 = _compile_bin_objects(
            helper, t1, "re11_evm_blockhash_2995350", "re11_evm_blockhash_2995350", "4host9blockhash"
        )
        bh2 = _compile_bin_objects(
            helper, t2, "re11_evm_blockhash_2995350", "re11_evm_blockhash_2995350", "4host9blockhash"
        )

        by_bin_1 = {"re11_evm_selfdestruct_2991290": sd1, "re11_evm_blockhash_2995350": bh1}
        by_bin_2 = {"re11_evm_selfdestruct_2991290": sd2, "re11_evm_blockhash_2995350": bh2}

        def pick(items: list[tuple[str, bytes, list[dict]]], filt: str) -> tuple[str, bytes, list[dict]]:
            cands = [x for x in items if filt in x[0]]
            require(len(cands) == 1, f"expected 1 symbol matching {filt}, got {len(cands)}: {[x[0] for x in items]}")
            return cands[0]

        bodies = bytearray()
        windows = []
        for spec in TARGETS:
            sym1, body1, rels1 = pick(by_bin_1[spec["bin"]], spec["sym_filter"])
            sym2, body2, rels2 = pick(by_bin_2[spec["bin"]], spec["sym_filter"])
            require(body1 == body2, f"non-deterministic body for {spec['id']}")
            require(rels1 == rels2, f"non-deterministic relocs for {spec['id']}")
            require(len(body1) == spec["length"], f"unexpected length {len(body1)} != {spec['length']} for {spec['id']}")
            tgt = text[spec["start"] - tva : spec["end"] - tva]
            cmp_res = byte_progress.compare(body1, tgt, rels1)
            require(cmp_res["relocation_qualified"], f"not reloc-qualified for {spec['id']}: {cmp_res}")
            require(len(cmp_res["non_relocation_difference_offsets"]) == 0, f"non-reloc diffs: {cmp_res}")
            require(len(rels1) == spec["expected_relocs"], f"expected {spec['expected_relocs']} relocs, got {len(rels1)}")
            require(
                cmp_res["raw_equal_bytes"] == spec["expected_raw_equal"],
                f"raw_equal_bytes={cmp_res['raw_equal_bytes']} != {spec['expected_raw_equal']} for {spec['id']}",
            )
            off = len(bodies)
            bodies.extend(body1)
            windows.append(
                {
                    "id": spec["id"],
                    "target": "node115",
                    "component": "evm",
                    "dependency": "vendored-crates",
                    "label": spec["label"],
                    "start": spec["start"],
                    "end": spec["end"],
                    "length": spec["length"],
                    "symbol": sym1,
                    "table_slot": spec["table_slot"],
                    "opcode": spec["opcode"],
                    "target_body_sha256": hashlib.sha256(tgt).hexdigest(),
                    "source_body_sha256": hashlib.sha256(body1).hexdigest(),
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

        # Source negative controls:
        # 1) selfdestruct with default 32-byte LocalContext shifts journal off +0x270
        # 2) blockhash with owned CacheDB shifts journal.database off +0x398
        sd_ctl = _compile_bin_objects(
            helper,
            t_ctl,
            "re11_evm_selfdestruct_2991290",
            "re11_evm_selfdestruct_2991290",
            "4host12selfdestruct",
            extra_features=["control_default_local"],
        )
        bh_ctl = _compile_bin_objects(
            helper,
            t_ctl,
            "re11_evm_blockhash_2995350",
            "re11_evm_blockhash_2995350",
            "4host9blockhash",
            extra_features=["control_default_local"],
        )
        require(len(sd_ctl) == 1, f"expected 1 sd control symbol, got {len(sd_ctl)}")
        require(len(bh_ctl) == 1, f"expected 1 bh control symbol, got {len(bh_ctl)}")
        controls_summary = []
        for ctl_name, (_csym, cbody, crels) in (("selfdestruct_default_local", sd_ctl[0]), ("blockhash_owned_cachedb", bh_ctl[0])):
            for spec in TARGETS:
                tgt = text[spec["start"] - tva : spec["end"] - tva]
                if len(cbody) == len(tgt):
                    cres = byte_progress.compare(cbody, tgt, crels)
                    require(
                        not cres["relocation_qualified"],
                        f"source negative control {ctl_name} unexpectedly matched {spec['id']}",
                    )
            controls_summary.append({"control": ctl_name, "length": len(cbody), "rejected_against_all_targets": True})

        doc = {
            "packet": "RE-011-i3918-evm-instruction-table-closure",
            "target": "node115",
            "target_sha256": TARGET_SHA256,
            "toolchain": "rustc 1.95.0 (59807616e)",
            "profile": "release (opt-level=3, overflow-checks=true, lto=thin, -Zshare-generics=yes on up+bin, up_sd codegen-units=1)",
            "bodies_sha256": hashlib.sha256(bytes(bodies)).hexdigest(),
            "windows_total": len(windows),
            "bytes_total": sum(w["length"] for w in windows),
            "raw_equal_bytes_total": sum(w["raw_equal_bytes"] for w in windows),
            "source_negative_controls": controls_summary,
            "windows": windows,
        }
        return bytes(bodies), doc
    finally:
        shutil.rmtree(tmp_base, ignore_errors=True)


def verify_static(text: bytes, tva: int, frames: dict[int, int]) -> None:
    bodies = (HERE / "bodies.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
    require(doc["target_sha256"] == TARGET_SHA256, "target_sha256 mismatch")
    require(hashlib.sha256(bodies).hexdigest() == doc["bodies_sha256"], "bodies_sha256 mismatch")
    require(doc["windows_total"] == len(TARGETS), "windows_total mismatch")

    mutations_tested = 0
    for w, spec in zip(doc["windows"], TARGETS):
        require(w["start"] == spec["start"] and w["end"] == spec["end"], f"range mismatch: {w['id']}")
        require(frames.get(spec["start"]) == spec["end"], f"FDE boundary mismatch for {hex(spec['start'])}")
        src = bodies[w["source"]["offset"] : w["source"]["offset"] + w["source"]["length"]]
        require(hashlib.sha256(src).hexdigest() == w["source"]["body_sha256"], "source sha mismatch")
        tgt = text[spec["start"] - tva : spec["end"] - tva]
        require(hashlib.sha256(tgt).hexdigest() == w["target_body_sha256"], "target sha mismatch")
        rels = w["relocations"]
        require(len(rels) == spec["expected_relocs"], f"expected {spec['expected_relocs']} relocs, got {len(rels)}")
        for r in rels:
            require(isinstance(r["kind"], int) and isinstance(r["type"], int) and r["width"] == 4, f"bad reloc schema: {r}")

        res = byte_progress.compare(src, tgt, rels)
        require(res["relocation_qualified"], f"compare failed for {w['id']}: {res}")
        require(len(res["non_relocation_difference_offsets"]) == 0, f"non-reloc diffs: {res}")
        require(
            res["raw_equal_bytes"] == spec["expected_raw_equal"],
            f"raw_equal_bytes={res['raw_equal_bytes']} != {spec['expected_raw_equal']}",
        )

        # Byte-mutation controls (6 per window = 18 total)
        rel_offsets = {o for r in rels for o in range(r["offset"], r["offset"] + r["width"])}
        non_rel = [i for i in range(len(src)) if i not in rel_offsets]
        for idx in (non_rel[0], non_rel[len(non_rel) // 2], non_rel[-1]):
            mut = bytearray(src)
            mut[idx] ^= 0xFF
            mres = byte_progress.compare(bytes(mut), tgt, rels)
            require(not mres["relocation_qualified"], f"mutation at {idx} was not rejected")
            mutations_tested += 1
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
            require(rejected, f"structural mutation not rejected for {w['id']}")
            mutations_tested += 1

        print(
            f"MATCH {w['id']}: {hex(w['start'])}..{hex(w['end'])} "
            f"({w['length']} B, {res['raw_equal_bytes']}/{w['length']} raw-equal, "
            f"{len(rels)} relocs, 0 non-reloc diffs)"
        )
    print(
        f"PASS: 3/3 windows verified ({doc['bytes_total']} B, "
        f"{doc['raw_equal_bytes_total']}/{doc['bytes_total']} raw-equal, "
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
            print(f"WROTE bodies.bin ({len(bodies)} B, sha256={doc['bodies_sha256']}) and records.json")
        else:
            require(bodies == (HERE / "bodies.bin").read_bytes(), "rebuilt bodies.bin differs from committed bodies.bin")
            print("REBUILD OK: deterministic double-build bit-identical to committed bodies.bin")

    verify_static(text, tva, frames)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
