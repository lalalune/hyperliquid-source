#!/usr/bin/env python3
"""Pure-stdlib offline verifier for RE-012-node115-agy-transport-evmrpc-b1."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SPECS = [
    {
        "id": "node115-agy-consensus-connection-reader-drop-2aa96b0",
        "label": "Consensus network connection reader future drop_in_place (0x2aa96b0)",
        "component": "consensus",
        "start": 0x2AA96B0,
        "end": 0x2AA9A02,
        "obj": "frames_normal.o",
        "neg_obj": "frames_wrong.o",
        "sym_substr": "drop_in_place$LT$frames..network",
    },
    {
        "id": "node115-agy-consensus-external-reader-drop-2aac510",
        "label": "Consensus external-tx connection reader future drop_in_place (0x2aac510)",
        "component": "consensus",
        "start": 0x2AAC510,
        "end": 0x2AAC7CA,
        "obj": "frames_normal.o",
        "neg_obj": "frames_wrong.o",
        "sym_substr": "drop_in_place$LT$frames..external",
    },
    {
        "id": "node115-agy-evmrpc-method-response-copy-16bff00",
        "label": "EVM RPC MethodResponse JSON copy helper (0x16bff00)",
        "component": "evm-rpc",
        "start": 0x16BFF00,
        "end": 0x16BFF9E,
        "obj": "response_normal.o",
        "neg_obj": "response_unhinted.o",
        "sym_substr": "copy_json",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_target_segments(path: Path) -> tuple[bytes, list[tuple[int, int, int]]]:
    data = path.read_bytes()
    if sha256_bytes(data) != TARGET_SHA:
        raise RuntimeError(f"Target digest mismatch for {path}")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    segs: list[tuple[int, int, int]] = []
    for i in range(e_phnum):
        p_type, _flags, p_off, p_va, _pa, p_filesz, _msz, _align = struct.unpack_from(
            "<IIQQQQQQ", data, e_phoff + i * e_phentsize
        )
        if p_type == 1:
            segs.append((p_va, p_filesz, p_off))
    return data, segs


def read_va(data: bytes, segs: list[tuple[int, int, int]], va: int, size: int) -> bytes:
    for v, fs, off in segs:
        if v <= va and va + size <= v + fs:
            return data[off + (va - v) : off + (va - v) + size]
    raise KeyError(f"VA {hex(va)}..{hex(va + size)} not in PT_LOAD")


def extract_symbol_and_relocs(obj_path: Path, sym_substr: str) -> tuple[str, bytes, list[dict]]:
    data = obj_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    symtab_idx = next(i for i, s in enumerate(secs) if s[1] == 2)
    str_sec = secs[secs[symtab_idx][6]]
    strtab = data[str_sec[4] : str_sec[4] + str_sec[5]]

    def sname(o: int) -> str:
        end = strtab.find(b"\0", o)
        return strtab[o:end].decode("utf-8", errors="replace")

    relas_by_sec: dict[int, list[tuple[int, int, int, int]]] = {}
    for s in secs:
        if s[1] == 4:  # SHT_RELA
            rlist = []
            for ro in range(s[4], s[4] + s[5], s[9]):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, ro)
                rlist.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
            relas_by_sec[s[7]] = rlist

    st_off, st_sz, st_ent = secs[symtab_idx][4], secs[symtab_idx][5], secs[symtab_idx][9]
    matches = []
    for so in range(st_off, st_off + st_sz, st_ent):
        st_name, _info, _other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, so)
        if st_size == 0 or st_shndx == 0 or st_shndx >= len(secs):
            continue
        sec = secs[st_shndx]
        if (sec[2] & 4) == 0:
            continue
        name = sname(st_name)
        if sym_substr in name:
            code = data[sec[4] + st_value : sec[4] + st_value + st_size]
            rels = []
            for r_off, r_type, _r_sym, r_add in relas_by_sec.get(st_shndx, []):
                if st_value <= r_off < st_value + st_size:
                    width = 8 if r_type == 1 else 4
                    rels.append(
                        {
                            "offset": r_off - st_value,
                            "width": width,
                            "kind": r_type,
                            "addend": r_add,
                        }
                    )
            rels.sort(key=lambda r: (r["offset"], r["kind"]))
            matches.append((name, code, rels))
    if len(matches) != 1:
        raise RuntimeError(f"Expected 1 symbol matching {sym_substr!r} in {obj_path}, got {len(matches)}")
    return matches[0]


def compare_body(target: bytes, compiled: bytes, rels: list[dict]) -> dict:
    if len(target) != len(compiled):
        return {
            "length_equal": False,
            "target_len": len(target),
            "compiled_len": len(compiled),
            "relocation_qualified": False,
            "non_relocation_diffs": [-1],
        }
    mask = bytearray(len(compiled))
    for r in rels:
        off, w = r["offset"], r["width"]
        if off < 0 or off + w > len(compiled):
            raise RuntimeError(f"Out-of-bounds relocation {r}")
        for i in range(off, off + w):
            mask[i] = 1
    raw_eq = sum(1 for a, b in zip(target, compiled) if a == b)
    diffs = [i for i, (a, b, m) in enumerate(zip(target, compiled, mask)) if m == 0 and a != b]
    reloc_bytes = sum(mask)
    non_reloc_bytes = len(compiled) - reloc_bytes
    return {
        "length_equal": True,
        "bytes": len(compiled),
        "raw_equal_bytes": raw_eq,
        "relocation_bytes": reloc_bytes,
        "non_relocation_bytes": non_reloc_bytes,
        "equal_non_relocation_bytes": non_reloc_bytes - len(diffs),
        "non_relocation_diffs": diffs,
        "relocation_qualified": len(diffs) == 0,
    }


def run_build(out_dir: Path) -> None:
    subprocess.run(["sh", str(PACKET / "build.sh"), str(out_dir)], check=True, cwd=ROOT)


def run_controls(target: bytes, compiled: bytes, rels: list[dict], neg_compiled: bytes, neg_rels: list[dict]) -> dict:
    # 1. Single-byte corruption at first non-relocation offset
    mask = bytearray(len(compiled))
    for r in rels:
        for i in range(r["offset"], r["offset"] + r["width"]):
            mask[i] = 1
    first_nr = next(i for i, m in enumerate(mask) if m == 0)
    corrupted = bytearray(compiled)
    corrupted[first_nr] ^= 0xFF
    c_flip = compare_body(target, bytes(corrupted), rels)
    if not (not c_flip["relocation_qualified"]):
        raise AssertionError("Byte flip control failed to reject")

    # 2. Truncated extent
    c_trunc = compare_body(target, compiled[:-1], [r for r in rels if r["offset"] + r["width"] <= len(compiled) - 1])
    if not (not c_trunc["relocation_qualified"]):
        raise AssertionError("Truncation control failed to reject")

    # 3. Omitted relocation (first relocation where compiled != target)
    omit_idx = next(
        idx for idx, r in enumerate(rels)
        if compiled[r["offset"] : r["offset"] + r["width"]] != target[r["offset"] : r["offset"] + r["width"]]
    )
    c_omit = compare_body(target, compiled, [r for i, r in enumerate(rels) if i != omit_idx])
    if not (not c_omit["relocation_qualified"]):
        raise AssertionError("Omitted relocation control failed to reject")

    # 4. Shifted relocation
    shifted = [dict(r) for r in rels]
    w = shifted[omit_idx]["width"]
    shifted[omit_idx]["offset"] = (shifted[omit_idx]["offset"] + w) % (len(compiled) - w)
    c_shift = compare_body(target, compiled, shifted)
    if not (not c_shift["relocation_qualified"]):
        raise AssertionError("Shifted relocation control failed to reject")

    # 5. Negative source variant build
    c_neg = compare_body(target, neg_compiled, neg_rels)
    if not (not c_neg["relocation_qualified"]):
        raise AssertionError("Negative source variant failed to reject")

    return {
        "byte_flip_offset": first_nr,
        "byte_flip_rejected": not c_flip["relocation_qualified"],
        "truncation_rejected": not c_trunc["relocation_qualified"],
        "omitted_reloc_index": omit_idx,
        "omitted_reloc_rejected": not c_omit["relocation_qualified"],
        "shifted_reloc_rejected": not c_shift["relocation_qualified"],
        "negative_variant_rejected": not c_neg["relocation_qualified"],
        "negative_variant_len": len(neg_compiled),
        "negative_variant_diffs": len(c_neg["non_relocation_diffs"]),
    }


def build_and_collect(target_data: bytes, segs: list[tuple[int, int, int]]) -> tuple[bytes, dict]:
    with tempfile.TemporaryDirectory(prefix="agy_b1_a_") as d1, tempfile.TemporaryDirectory(prefix="agy_b1_b_") as d2:
        p1, p2 = Path(d1), Path(d2)
        run_build(p1)
        run_build(p2)
        for fname in ("frames_normal.o", "frames_wrong.o", "response_normal.o", "response_unhinted.o"):
            if (p1 / fname).read_bytes() != (p2 / fname).read_bytes():
                raise RuntimeError(f"Non-deterministic build for {fname}")

        bodies = bytearray()
        records = []
        for spec in SPECS:
            start, end = spec["start"], spec["end"]
            size = end - start
            t_bytes = read_va(target_data, segs, start, size)
            sym, code, rels = extract_symbol_and_relocs(p1 / spec["obj"], spec["sym_substr"])
            _nsym, ncode, nrels = extract_symbol_and_relocs(p1 / spec["neg_obj"], spec["sym_substr"])
            cmp_res = compare_body(t_bytes, code, rels)
            if not cmp_res["relocation_qualified"]:
                raise RuntimeError(f"Comparison failed for {spec['id']}: {cmp_res}")
            ctrl = run_controls(t_bytes, code, rels, ncode, nrels)
            offset = len(bodies)
            bodies.extend(code)
            records.append(
                {
                    "id": spec["id"],
                    "label": spec["label"],
                    "component": spec["component"],
                    "start": start,
                    "end": end,
                    "start_hex": hex(start),
                    "end_hex": hex(end),
                    "size": size,
                    "symbol": sym,
                    "source_offset": offset,
                    "body_length": len(code),
                    "source_body_sha256": sha256_bytes(code),
                    "target_body_sha256": sha256_bytes(t_bytes),
                    "relocation_count": len(rels),
                    "relocations": rels,
                    "comparison": cmp_res,
                    "controls": ctrl,
                }
            )
    payload = {
        "schema_version": 1,
        "packet": PACKET.name,
        "target": "node115",
        "target_sha256": TARGET_SHA,
        "rustc_version": subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        "deterministic_double_build": True,
        "bodies_sha256": sha256_bytes(bytes(bodies)),
        "records": records,
    }
    return bytes(bodies), payload


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "--check"
    target_data, segs = load_target_segments(TARGET_BIN)
    bodies, payload = build_and_collect(target_data, segs)
    bodies_path = PACKET / "bodies.bin"
    records_path = PACKET / "records.json"

    if mode == "--write":
        bodies_path.write_bytes(bodies)
        records_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"WROTE {bodies_path} ({len(bodies)} B, sha256={payload['bodies_sha256']})")
        for rec in payload["records"]:
            c = rec["comparison"]
            print(
                f"  {rec['start_hex']} ({rec['size']} B) raw={c['raw_equal_bytes']}/{c['bytes']} "
                f"relocs={rec['relocation_count']} nonrel_diffs=0 controls=PASS"
            )
        return 0
    if mode == "--check":
        if bodies_path.read_bytes() != bodies:
            raise RuntimeError("Rebuilt bodies.bin differs from committed bodies.bin")
        saved = json.loads(records_path.read_text(encoding="utf-8"))
        if saved != payload:
            raise RuntimeError("Rebuilt records.json differs from committed records.json")
        print(f"PASS {PACKET.name}: {len(payload['records'])} windows, {len(bodies)} B, 0 non-reloc diffs, all controls rejected")
        return 0
    raise SystemExit(f"Unknown mode {mode!r}; expected --check or --write")


if __name__ == "__main__":
    raise SystemExit(main())
