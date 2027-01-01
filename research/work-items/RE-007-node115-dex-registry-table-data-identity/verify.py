#!/usr/bin/env python3
"""RE-007 (issue #3920): .rodata and .data.rel.ro table data identity for dex-registry on node #115.

Rebuilds harness/ offline with rustc 1.95.0 (empty CARGO_HOME, 0 crates.io registry entries),
locates every harness table through its code reader (symbol table + capstone RIP-relative lea
operands, never searching for node bytes), and verifies byte-for-byte / relocation-qualified
identity against artifacts/node/115/hl-node (read as data, never executed).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
HARNESS = HERE / "harness"
RECORDS_PATH = HERE / "records.json"
RODATA_BIN = HERE / "ours-rodata.bin"
RELRO_BIN = HERE / "ours-relro-raw.bin"

EXPECTED_NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_NODE_SIZE = 105896032
R_X86_64_RELATIVE = 8

RODATA_SPECS = [
    {
        "name": "MAX_PERPS",
        "node_va": 0x4575A0,
        "bytes": 32,
        "reader_substr": "read_max_perps",
        "description": "[usize; 4] = [15, 100, 100, 150] HIP-3 perp cap per chain (read by 0x447d760)",
    },
    {
        "name": "DEFAULT_TIME",
        "node_va": 0x7BD538,
        "bytes": 12,
        "reader_substr": "read_default_time",
        "description": "Time12([0x1a, 0x40, 0xf6, 0, ...]) default oracle timestamp (read by 0x446bf60)",
    },
]

RELRO_SPECS = [
    {"name": "DexKind", "reader": "decode_dex_kind", "entries": 2, "node_copies": [0x644CBB0, 0x648A408, 0x64A9C20]},
    {"name": "DisabledState", "reader": "decode_disabled_state", "entries": 3, "node_copies": [0x644CBE8, 0x648A5B8, 0x64A9C70]},
    {"name": "Hip3Star", "reader": "decode_hip3_star", "entries": 4, "node_copies": [0x644D2A0, 0x648A708, 0x64A9E90]},
    {"name": "PerpDeployAction", "reader": "decode_perp_deploy_action", "entries": 18, "node_copies": [0x643EF28, 0x64687C8, 0x64A2FD8]},
    {"name": "RegisterPerpAsset", "reader": "decode_register_perp_asset", "entries": 5, "node_copies": [0x643FAA8, 0x64927C8, 0x64A7898]},
    {"name": "RegisterPerpAsset2", "reader": "decode_register_perp_asset2", "entries": 5, "node_copies": [0x643FB38, 0x6492878, 0x64A7928]},
    {"name": "OutcomeFieldType", "reader": "decode_outcome_field_type", "entries": 7, "node_copies": [0x6432C68, 0x648B458, 0x64AA080]},
    {"name": "OutcomeTemplateAction", "reader": "decode_outcome_template_action", "entries": 5, "node_copies": [0x643AE90, 0x6476260, 0x649C398]},
    {"name": "OutcomeDeployAction", "reader": "decode_outcome_deploy_action", "entries": 13, "node_copies": [0x643FE38, 0x648B0C8, 0x64A0FC0]},
    {"name": "OutcomeEntryKind", "reader": "decode_outcome_entry_kind", "entries": 3, "node_copies": [0x643FF78, 0x648B1B8, 0x64A10F0]},
    {"name": "OutcomeTokenOp", "reader": "decode_outcome_token_op", "entries": 4, "node_copies": [0x643FA38]},
    {"name": "DexTransfer", "reader": "decode_dex_transfer", "entries": 3, "node_copies": [0x64402E8, 0x6492DD8, 0x64A7D68]},
    {"name": "VenueActivate", "reader": "decode_venue_activate", "entries": 2, "node_copies": [0x6437430, 0x64B7E48]},
]

LOCATION_SPECS = [
    {"node_va": 0x6483E08, "file": "l1/src/dex_registry/perp_dex.rs", "line": 29, "col": 29},
    {"node_va": 0x6483E20, "file": "l1/src/dex_registry/perp_dex.rs", "line": 34, "col": 33},
    {"node_va": 0x648B990, "file": "l1/src/dex_registry/clearinghouses.rs", "line": 11, "col": 29},
    {"node_va": 0x648B9A8, "file": "l1/src/dex_registry/clearinghouses.rs", "line": 17, "col": 33},
]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            self.segs = [
                (s["p_vaddr"], s["p_offset"], s["p_filesz"])
                for s in elf.iter_segments()
                if s["p_type"] == "PT_LOAD"
            ]
            rela = elf.get_section_by_name(".rela.dyn")
            rela_bytes = self.data[rela["sh_offset"] : rela["sh_offset"] + rela["sh_size"]]
            symtab = elf.get_section_by_name(".symtab")
            self.syms = (
                []
                if symtab is None
                else [
                    (s.name, s["st_value"], s["st_size"])
                    for s in symtab.iter_symbols()
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0
                ]
            )
        self.relative = {
            r_off: r_add
            for r_off, r_info, r_add in struct.iter_unpack("<QQq", rela_bytes)
            if (r_info & 0xFFFFFFFF) == R_X86_64_RELATIVE
        }

    def read(self, va: int, n: int) -> bytes:
        for v, o, sz in self.segs:
            if v <= va and va + n <= v + sz:
                return self.data[o + va - v : o + va - v + n]
        raise ValueError(f"VA out of range: {va:#x} ({n} B)")


def lea_and_calls(img: Image, start: int, size: int) -> tuple[list[int], list[int]]:
    out = subprocess.check_output(
        [
            "objdump",
            "-d",
            "-M",
            "intel",
            f"--start-address={start:#x}",
            f"--stop-address={start + size:#x}",
            str(img.path),
        ],
        text=True,
    )
    leas = []
    calls = []
    for line in out.splitlines():
        if "\tlea " in line or "lea    " in line:
            m = re.search(r"\[rip\+[^\]]+\]\s*#\s*([0-9a-f]+)", line)
            if m:
                leas.append(int(m.group(1), 16))
        elif "\tcall " in line or "call   " in line or "\tjmp " in line or "jmp    " in line:
            m = re.search(r"\b(?:call|jmp)\s+([0-9a-f]+)\s+<", line)
            if m:
                calls.append(int(m.group(1), 16))
    return leas, calls


def lea_targets(img: Image, start: int, size: int) -> list[int]:
    return lea_and_calls(img, start, size)[0]


def reachable_leas(img: Image, root_va: int, max_depth: int = 3) -> list[int]:
    by_va = {va: (name, va, sz) for name, va, sz in img.syms}
    seen = {root_va}
    frontier = [root_va]
    all_leas = []
    for _ in range(max_depth + 1):
        nxt = []
        for va in frontier:
            if va not in by_va:
                continue
            _, s, sz = by_va[va]
            leas, calls = lea_and_calls(img, s, sz)
            all_leas.extend(leas)
            for c in calls:
                if c not in seen and c in by_va:
                    seen.add(c)
                    nxt.append(c)
        frontier = nxt
    return sorted(set(all_leas))


def read_str_table(img: Image, va: int, n: int) -> tuple[bytes, list[dict]]:
    raw = img.read(va, n * 16)
    rows = []
    for i in range(n):
        ptr_word, ln = struct.unpack_from("<QQ", raw, 16 * i)
        tgt = img.relative.get(va + 16 * i)
        text = img.read(tgt, ln).decode("utf-8") if tgt is not None and ln else ""
        rows.append({"ptr_word": ptr_word, "relative": tgt, "len": ln, "text": text})
    return raw, rows


def build_harness() -> tuple[Path, str, tempfile.TemporaryDirectory]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    lock_txt = (HARNESS / "Cargo.lock").read_text(encoding="utf-8")
    if "registry+" in lock_txt:
        raise AssertionError("harness/Cargo.lock must have zero crates.io registry+ entries")
    td = tempfile.TemporaryDirectory()
    with tempfile.TemporaryDirectory() as td_home:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = td.name
        env["CARGO_HOME"] = td_home
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "8")
        subprocess.check_call(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
            cwd=HARNESS,
            env=env,
        )
    return Path(td.name) / "release" / "dexreg_table_data_harness", rustc_ver, td


def extract_and_compare(node: Image, ours: Image, rustc_ver: str) -> tuple[dict, bytes, bytes]:
    if len(node.data) != EXPECTED_NODE_SIZE or sha256_bytes(node.data) != EXPECTED_NODE_SHA256:
        raise AssertionError("node #115 binary digest mismatch")

    ro_buf = bytearray()
    ro_records = []
    for sp in RODATA_SPECS:
        fns = [s for s in ours.syms if sp["reader_substr"] in s[0]]
        if len(fns) != 1:
            raise AssertionError(f"Expected 1 reader fn for {sp['name']}, got {fns}")
        cands = sorted(set(lea_targets(ours, fns[0][1], fns[0][2])))
        if len(cands) != 1:
            raise AssertionError(f"Expected 1 lea target in {sp['reader_substr']}, got {[hex(c) for c in cands]}")
        ours_va = cands[0]
        nb = node.read(sp["node_va"], sp["bytes"])
        ob = ours.read(ours_va, sp["bytes"])
        if nb != ob:
            raise AssertionError(f".rodata mismatch on {sp['name']}: node={nb.hex()} ours={ob.hex()}")
        off = len(ro_buf)
        ro_buf.extend(ob)
        ro_records.append({
            "name": sp["name"],
            "description": sp["description"],
            "node_va": sp["node_va"],
            "ours_va": ours_va,
            "ours_reader_symbol": fns[0][0],
            "bytes": sp["bytes"],
            "ours_offset": off,
            "raw_equal_bytes": sp["bytes"],
            "sha256": sha256_bytes(nb),
        })

    relro_buf = bytearray()
    relro_records = []
    total_copies = 0
    total_copy_bytes = 0
    total_unique_bytes = 0
    for sp in RELRO_SPECS:
        name = sp["name"]
        n = sp["entries"]
        # Locate table via reachability (<=3 direct-call hops) from this type's dedicated decode_<type> reader
        rseg = f"{len(sp['reader'])}{sp['reader']}"
        roots = [s for s in ours.syms if rseg in s[0]]
        if len(roots) != 1:
            raise AssertionError(f"Expected 1 reader root for {name}, got {roots}")
        leas = reachable_leas(ours, roots[0][1], max_depth=6)
        cands = [
            t for t in leas
            if all(ours.relative.get(t + 16 * i) is not None for i in range(n))
        ]
        # Exclude tables where entry [n] is STILL part of a longer table? No, adjacent tables in .data.rel.ro can also have RELATIVE entries;
        # require valid non-diagnostic identifier entries (no "struct ...", no "variant index ...", no spaces)
        valid = []
        for t in cands:
            try:
                raw_t, rows_t = read_str_table(ours, t, n)
            except Exception:
                continue
            if all(
                r["ptr_word"] == 0
                and 1 <= r["len"] <= 64
                and r["text"].replace("_", "").isalnum()
                for r in rows_t
            ):
                valid.append((t, raw_t, rows_t))
        if not valid:
            raise AssertionError(f"Could not locate harness .data.rel.ro table for {name} (cands={[hex(c) for c in cands]})")
        # If multiple copies exist in harness, assert all have identical raw bytes & texts
        ours_va, ours_raw, ours_rows = valid[0]
        ours_texts = [r["text"] for r in ours_rows]
        ours_lens = [r["len"] for r in ours_rows]
        for t2, r2, rows2 in valid[1:]:
            if r2 != ours_raw or [x["text"] for x in rows2] != ours_texts:
                raise AssertionError(f"Multiple divergent harness tables for {name}: {ours_texts} vs {[x['text'] for x in rows2]}")

        copy_recs = []
        for nva in sp["node_copies"]:
            nraw, nrows = read_str_table(node, nva, n)
            if nraw != ours_raw:
                raise AssertionError(f"Raw .data.rel.ro table bytes differ for {name} @ {nva:#x}")
            if [r["text"] for r in nrows] != ours_texts or [r["len"] for r in nrows] != ours_lens:
                raise AssertionError(f"Table texts differ for {name} @ {nva:#x}: {[r['text'] for r in nrows]} vs {ours_texts}")
            if not all(r["ptr_word"] == 0 and r["relative"] is not None for r in nrows):
                raise AssertionError(f"Missing RELATIVE relocation in {name} @ {nva:#x}")
            copy_recs.append({
                "node_va": nva,
                "bytes": n * 16,
                "relative_entries": n,
                "non_reloc_equal_bytes": n * 8,
                "raw_table_sha256": sha256_bytes(nraw),
            })
            total_copies += 1
            total_copy_bytes += n * 16

        off = len(relro_buf)
        relro_buf.extend(ours_raw)
        total_unique_bytes += n * 16
        relro_records.append({
            "name": name,
            "entries": n,
            "bytes_per_copy": n * 16,
            "ours_va": ours_va,
            "ours_offset": off,
            "ours_raw_sha256": sha256_bytes(ours_raw),
            "texts": ours_texts,
            "node_copies": copy_recs,
        })

    loc_records = []
    for sp in LOCATION_SPECS:
        va = sp["node_va"]
        raw = node.read(va, 24)
        ptr_word, ln, line, col = struct.unpack("<QQII", raw)
        tgt = node.relative.get(va)
        if ptr_word != 0 or tgt is None:
            raise AssertionError(f"Location @ {va:#x} missing R_X86_64_RELATIVE")
        fstr = node.read(tgt, ln).decode("utf-8")
        if (fstr, line, col) != (sp["file"], sp["line"], sp["col"]):
            raise AssertionError(f"Location mismatch @ {va:#x}: {(fstr, line, col)} != {sp}")
        loc_records.append({
            "node_va": va,
            "bytes": 24,
            "file": fstr,
            "line": line,
            "col": col,
            "relative_target": tgt,
            "raw_sha256": sha256_bytes(raw),
        })

    doc = {
        "work_item": "RE-007-node115-dex-registry-table-data-identity",
        "issue": 3920,
        "component": "dex-registry",
        "compiler": rustc_ver,
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": len(node.data),
            "sha256": EXPECTED_NODE_SHA256,
        },
        "ours_rodata_sha256": sha256_bytes(bytes(ro_buf)),
        "ours_rodata_bytes": len(ro_buf),
        "ours_relro_sha256": sha256_bytes(bytes(relro_buf)),
        "ours_relro_bytes": len(relro_buf),
        "rodata_tables": ro_records,
        "relro_tables": relro_records,
        "location_records": loc_records,
        "summary": {
            "rodata_tables": len(ro_records),
            "rodata_bytes": len(ro_buf),
            "relro_types": len(relro_records),
            "relro_unique_bytes": total_unique_bytes,
            "relro_node_copies": total_copies,
            "relro_node_copy_bytes": total_copy_bytes,
            "location_records": len(loc_records),
            "location_bytes": len(loc_records) * 24,
            "total_node_data_bytes": len(ro_buf) + total_copy_bytes + len(loc_records) * 24,
        },
    }
    return doc, bytes(ro_buf), bytes(relro_buf)


def verify_committed(doc: dict, ro_bin: bytes, relro_bin: bytes, node: Image) -> dict:
    if doc["target_binary"]["sha256"] != EXPECTED_NODE_SHA256 or sha256_bytes(node.data) != EXPECTED_NODE_SHA256:
        raise AssertionError("target binary sha256 mismatch")
    if sha256_bytes(ro_bin) != doc["ours_rodata_sha256"] or len(ro_bin) != doc["ours_rodata_bytes"]:
        raise AssertionError("ours-rodata.bin mismatch")
    if sha256_bytes(relro_bin) != doc["ours_relro_sha256"] or len(relro_bin) != doc["ours_relro_bytes"]:
        raise AssertionError("ours-relro-raw.bin mismatch")

    for r in doc["rodata_tables"]:
        nb = node.read(r["node_va"], r["bytes"])
        ob = ro_bin[r["ours_offset"] : r["ours_offset"] + r["bytes"]]
        if nb != ob or sha256_bytes(nb) != r["sha256"]:
            raise AssertionError(f"rodata mismatch on {r['name']}")

    for r in doc["relro_tables"]:
        ob = relro_bin[r["ours_offset"] : r["ours_offset"] + r["bytes_per_copy"]]
        if sha256_bytes(ob) != r["ours_raw_sha256"]:
            raise AssertionError(f"ours relro digest mismatch on {r['name']}")
        for cp in r["node_copies"]:
            nraw, nrows = read_str_table(node, cp["node_va"], r["entries"])
            if nraw != ob:
                raise AssertionError(f"node relro raw mismatch on {r['name']} @ {cp['node_va']:#x}")
            if [x["text"] for x in nrows] != r["texts"]:
                raise AssertionError(f"node relro text mismatch on {r['name']} @ {cp['node_va']:#x}")
            if not all(x["ptr_word"] == 0 and x["relative"] is not None for x in nrows):
                raise AssertionError(f"node relro relocation missing on {r['name']} @ {cp['node_va']:#x}")

    for loc in doc["location_records"]:
        raw = node.read(loc["node_va"], 24)
        ptr_word, ln, line, col = struct.unpack("<QQII", raw)
        tgt = node.relative.get(loc["node_va"])
        if ptr_word != 0 or tgt is None or node.read(tgt, ln).decode("utf-8") != loc["file"] or (line, col) != (loc["line"], loc["col"]):
            raise AssertionError(f"location mismatch @ {loc['node_va']:#x}")
    return doc["summary"]


def run_negative_controls(doc: dict, ro_bin: bytes, relro_bin: bytes, node: Image) -> int:
    rejected = 0

    def must_fail(fn):
        nonlocal rejected
        try:
            fn()
        except AssertionError:
            rejected += 1
            return
        raise AssertionError("negative control unexpectedly passed!")

    # 1. Flip 1 byte in ours-rodata.bin (MAX_PERPS)
    bad_ro = bytearray(ro_bin)
    bad_ro[0] ^= 0x01
    must_fail(lambda: verify_committed(doc, bytes(bad_ro), relro_bin, node))

    # 2. Flip 1 byte in ours-relro-raw.bin (length word)
    bad_rel = bytearray(relro_bin)
    bad_rel[8] ^= 0x01
    must_fail(lambda: verify_committed(doc, ro_bin, bytes(bad_rel), node))

    # 3. Mutate expected text in PerpDeployAction
    bad_doc = copy.deepcopy(doc)
    bad_doc["relro_tables"][3]["texts"][0] = "registerAssetX"
    must_fail(lambda: verify_committed(bad_doc, ro_bin, relro_bin, node))

    # 4. Shift a node copy address by +16 bytes
    bad_doc2 = copy.deepcopy(doc)
    bad_doc2["relro_tables"][0]["node_copies"][0]["node_va"] += 16
    must_fail(lambda: verify_committed(bad_doc2, ro_bin, relro_bin, node))

    # 5. Mutate a Location line number
    bad_doc3 = copy.deepcopy(doc)
    bad_doc3["location_records"][0]["line"] += 1
    must_fail(lambda: verify_committed(bad_doc3, ro_bin, relro_bin, node))

    # 6. Mutate target binary sha256
    bad_doc4 = copy.deepcopy(doc)
    bad_doc4["target_binary"]["sha256"] = "0" * 64
    must_fail(lambda: verify_committed(bad_doc4, ro_bin, relro_bin, node))

    return rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--live", action="store_true")
    args = ap.parse_args()

    node = Image(NODE)
    if args.write or args.live:
        app_path, rustc_ver, td = build_harness()
        try:
            ours = Image(app_path)
            doc, ro_buf, relro_buf = extract_and_compare(node, ours, rustc_ver)
        finally:
            td.cleanup()
        if args.write:
            RODATA_BIN.write_bytes(ro_buf)
            RELRO_BIN.write_bytes(relro_buf)
            RECORDS_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        else:
            if ro_buf != RODATA_BIN.read_bytes() or relro_buf != RELRO_BIN.read_bytes():
                raise AssertionError("live rebuild bytes diverged from committed bins")
    else:
        doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        ro_buf = RODATA_BIN.read_bytes()
        relro_buf = RELRO_BIN.read_bytes()

    sm = verify_committed(doc, ro_buf, relro_buf, node)
    print(
        f"verified {sm['rodata_tables']} .rodata tables ({sm['rodata_bytes']} B raw-eq), "
        f"{sm['relro_types']} .data.rel.ro serde types across {sm['relro_node_copies']} #115 CGU copies "
        f"({sm['relro_node_copy_bytes']} B, {sm['relro_unique_bytes']} B unique), "
        f"{sm['location_records']} Location records ({sm['location_bytes']} B) -> "
        f"total {sm['total_node_data_bytes']} B"
    )
    if args.self_test:
        rej = run_negative_controls(doc, ro_buf, relro_buf, node)
        print(f"negative controls rejected: {rej}/6")


if __name__ == "__main__":
    main()
