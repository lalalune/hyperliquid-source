#!/usr/bin/env python3
"""Deterministic clean-room rustc 1.95.0 rebuild, relocation placement, and verifier for RE-006-i3915-orderbook-vecdeque-btree-wave6."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_INDEX = ROOT / "work/index/node-115-fde.tsv"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

PACKET_ID = "RE-006-i3915-orderbook-vecdeque-btree-wave6"
COMPONENT = "orderbook"
ISSUE = 3915
APP_PKG = "node115-orderbook-vecdeque-btree-w6"
APP_UNDERSCORE = "node115_orderbook_vecdeque_btree_w6"

SPECS = [
    {
        "id": "node115-i3915-w6-orderbook-5b779f0",
        "symbol_sub": "SpecFromIter",
        "start": 0x5B779F0,
        "size": 676,
        "label": "<Vec<(u64, Val128)> as SpecFromIter<_, VecDeque::IntoIter>>::from_iter CGU A (orderbook #3915, 0x5b779f0)",
        "call_oracles": {
            "drop_in_place$LT$alloc..vec..Vec": "node115-rsc-5b142e0",
            "drop_in_place$LT$alloc..collections..vec_deque..into_iter": "node115-fde-twin-5b17440",
        },
        "witness_call_oracles": {
            "VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop": ("node115-fde-twin-5b16a40", 7),
        },
        "intra_packet_calls": {},
        "got_target_oracles": {
            "handle_error": "node115-std-141e264",
            "_rjem_malloc": "node115-native-w3-tls-0315",
            "_rjem_sdallocx": "node115-native-w3-tls-0320",
            "panic_in_cleanup": "node115-std-1680cab",
        },
        "got_dynsyms": {"memcpy"},
        "plt_dynsyms": {"_Unwind_Resume"},
    },
    {
        "id": "node115-i3915-w6-orderbook-5b79ef0",
        "symbol_sub": "SpecFromIter",
        "start": 0x5B79EF0,
        "size": 676,
        "label": "<Vec<(u64, Val128)> as SpecFromIter<_, VecDeque::IntoIter>>::from_iter CGU B (orderbook #3915, 0x5b79ef0)",
        "call_oracles": {
            "drop_in_place$LT$alloc..vec..Vec": "node115-rsc-5b142e0",
            "drop_in_place$LT$alloc..collections..vec_deque..into_iter": "node115-fde-twin-5b16a40",
        },
        "witness_call_oracles": {
            "VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop": ("node115-fde-twin-5b16a40", 7),
        },
        "intra_packet_calls": {},
        "got_target_oracles": {
            "handle_error": "node115-std-141e264",
            "_rjem_malloc": "node115-native-w3-tls-0315",
            "_rjem_sdallocx": "node115-native-w3-tls-0320",
            "panic_in_cleanup": "node115-std-1680cab",
        },
        "got_dynsyms": {"memcpy"},
        "plt_dynsyms": {"_Unwind_Resume"},
    },
    {
        "id": "node115-i3915-w6-orderbook-5153d20",
        "symbol_sub": "FromIterator",
        "start": 0x5153D20,
        "size": 435,
        "label": "<BTreeMap<u64, Val128> as FromIterator>::from_iter::<VecDeque> CGU A (orderbook #3915, 0x5153d20)",
        "call_oracles": {
            "insertion_sort_shift_left": "node115-i3929-sv-53e67a0",
            "drop_in_place$LT$alloc..vec..Vec": "node115-rsc-51b8360",
        },
        "witness_call_oracles": {},
        "intra_packet_calls": {
            "SpecFromIter": "node115-i3915-w6-orderbook-5b79ef0",
        },
        "got_target_oracles": {
            "_rjem_malloc": "node115-native-w3-tls-0315",
            "_rjem_sdallocx": "node115-native-w3-tls-0320",
            "handle_alloc_error": "node115-reserve-failure-141e251",
            "driftsort_main": "node115-coll-w12-4f3e4e0",
            "panic_in_cleanup": "node115-std-1680cab",
        },
        "got_dynsyms": set(),
        "plt_dynsyms": {"_Unwind_Resume"},
    },
    {
        "id": "node115-i3915-w6-orderbook-515c470",
        "symbol_sub": "FromIterator",
        "start": 0x515C470,
        "size": 435,
        "label": "<BTreeMap<u64, Val128> as FromIterator>::from_iter::<VecDeque> CGU B (orderbook #3915, 0x515c470)",
        "call_oracles": {
            "insertion_sort_shift_left": "node115-i3929-sv-53e67a0",
            "drop_in_place$LT$alloc..vec..Vec": "node115-rsc-51b9900",
        },
        "witness_call_oracles": {},
        "intra_packet_calls": {
            "SpecFromIter": "node115-i3915-w6-orderbook-5b779f0",
        },
        "got_target_oracles": {
            "_rjem_malloc": "node115-native-w3-tls-0315",
            "_rjem_sdallocx": "node115-native-w3-tls-0320",
            "handle_alloc_error": "node115-reserve-failure-141e251",
            "driftsort_main": "node115-coll-w12-4f44440",
            "panic_in_cleanup": "node115-std-1680cab",
        },
        "got_dynsyms": set(),
        "plt_dynsyms": {"_Unwind_Resume"},
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_tables(raw: bytes, secs: dict) -> tuple[dict[int, list[int]], dict[str, list[int]], dict[str, int]]:
    """Pure ELF parsing of .rela.dyn (relative + dynsym GOT) and .plt/.rela.plt stubs."""
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    dynstr_bytes = raw[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]

    def dynsym_name(idx: int) -> str:
        st_name = struct.unpack_from("<I", raw, dynsym["offset"] + idx * 24)[0]
        if st_name == 0:
            return ""
        end = dynstr_bytes.index(b"\x00", st_name)
        return dynstr_bytes[st_name:end].decode("utf-8", "replace")

    target_to_got: dict[int, list[int]] = defaultdict(list)
    sym_to_got: dict[str, list[int]] = defaultdict(list)
    rd = secs[".rela.dyn"]
    for o in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, o)
        rt = r_info & 0xFFFFFFFF
        rs = r_info >> 32
        if rt == 8:
            target_to_got[r_add].append(r_off)
        elif rs:
            sym_to_got[dynsym_name(rs)].append(r_off)

    plt_got_to_sym: dict[int, str] = {}
    rp = secs[".rela.plt"]
    for o in range(rp["offset"], rp["offset"] + rp["size"], 24):
        r_off, r_info, _ = struct.unpack_from("<QQq", raw, o)
        rs = r_info >> 32
        if rs:
            plt_got_to_sym[r_off] = dynsym_name(rs)

    sym_to_plt: dict[str, int] = {}
    for pname in (".plt.sec", ".plt"):
        if pname not in secs:
            continue
        ps = secs[pname]
        pbytes = raw[ps["offset"] : ps["offset"] + ps["size"]]
        pva = ps["address"]
        idx = 0
        while True:
            pos = pbytes.find(b"\xff\x25", idx)
            if pos == -1 or pos + 6 > len(pbytes):
                break
            disp = struct.unpack_from("<i", pbytes, pos + 2)[0]
            got_va = pva + pos + 6 + disp
            if got_va in plt_got_to_sym:
                entry = pva + pos - 4 if pos >= 4 and pbytes[pos - 4 : pos] == b"\xf3\x0f\x1e\xfa" else pva + pos
                sym_to_plt.setdefault(plt_got_to_sym[got_va], entry)
            idx = pos + 2

    return target_to_got, sym_to_got, sym_to_plt


def parse_obj_functions(obj_bytes: bytes) -> list[tuple[str, bytes, list[dict]]]:
    e_shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    shstr_off = struct.unpack_from("<Q", obj_bytes, e_shoff + e_shstrndx * e_shentsize + 24)[0]

    shdrs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", obj_bytes, o)
        )
        end = obj_bytes.index(b"\x00", shstr_off + sh_name)
        name = obj_bytes[shstr_off + sh_name : end].decode("utf-8", "replace")
        shdrs.append({
            "idx": i, "name": name, "type": sh_type, "offset": sh_offset,
            "size": sh_size, "link": sh_link, "info": sh_info, "entsize": sh_entsize,
        })

    sym_names: list[str] = []
    symtab = next(s for s in shdrs if s["type"] == 2)
    strtab = shdrs[symtab["link"]]
    strbytes = obj_bytes[strtab["offset"] : strtab["offset"] + strtab["size"]]
    for o in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        st_name, st_info, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", obj_bytes, o)
        if st_name:
            end = strbytes.index(b"\x00", st_name)
            sym_names.append(strbytes[st_name:end].decode("utf-8", "replace"))
        elif (st_info & 0xF) == 3 and st_shndx < len(shdrs):
            sym_names.append(shdrs[st_shndx]["name"])
        else:
            sym_names.append("")

    relas_by_sec: dict[int, list[dict]] = defaultdict(list)
    for s in shdrs:
        if s["type"] == 4:
            target_idx = s["info"]
            for o in range(s["offset"], s["offset"] + s["size"], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj_bytes, o)
                rt = r_info & 0xFFFFFFFF
                rs = r_info >> 32
                relas_by_sec[target_idx].append({
                    "offset": r_off,
                    "width": 4,
                    "kind": rt,
                    "addend": r_add,
                    "symbol": sym_names[rs] if rs < len(sym_names) else "",
                })

    out: list[tuple[str, bytes, list[dict]]] = []
    for s in shdrs:
        if s["name"].startswith(".text.") and s["size"] > 0:
            body = obj_bytes[s["offset"] : s["offset"] + s["size"]]
            rels = sorted(relas_by_sec.get(s["idx"], []), key=lambda r: r["offset"])
            out.append((s["name"], body, rels))
    return out


def cargo_env(target_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    if "CARGO_HOME" not in env and Path("/srv/cargo").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    return env


def build_all(tmp_dir: Path) -> dict[str, tuple[bytes, list[dict]]]:
    tdir = tmp_dir / "target"
    env = cargo_env(tdir)
    cmd = [
        "cargo", "+1.95.0", "rustc", "-p", APP_PKG, "--bin", APP_PKG,
        "--release", "--offline", "--locked",
        "--manifest-path", str(PACKET_DIR / "Cargo.toml"),
        "--", "-C", "save-temps",
    ]
    subprocess.run(cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deps_dir = tdir / "release/deps"
    objs = sorted(
        p for p in deps_dir.glob("*.rcgu.o")
        if APP_UNDERSCORE in p.name and "-cgu." in p.name
    )
    if not objs:
        raise RuntimeError("No post-ThinLTO .rcgu.o produced")
    fns: list[tuple[str, bytes, list[dict]]] = []
    for obj in objs:
        fns.extend(parse_obj_functions(obj.read_bytes()))

    out: dict[str, tuple[bytes, list[dict]]] = {}
    for spec in SPECS:
        matches = [
            (sn, body, rels)
            for sn, body, rels in fns
            if spec["symbol_sub"] in sn and len(body) == spec["size"]
        ]
        uniq = []
        for sn, body, rels in matches:
            if not any(body == b and rels == r for _, b, r in uniq):
                uniq.append((sn, body, rels))
        if len(uniq) != 1:
            raise RuntimeError(f"Expected 1 unique match for {spec['id']}, got {[(sn, len(b)) for sn, b, _ in uniq]}")
        out[spec["id"]] = (uniq[0][1], uniq[0][2])
    return out


def resolve_oracle(
    rel: dict,
    spec: dict,
    by_id: dict[str, dict],
    spec_by_id: dict[str, dict],
    raw: bytes,
    tva: int,
    toff: int,
    target_to_got: dict[int, list[int]],
    sym_to_got: dict[str, list[int]],
    sym_to_plt: dict[str, int],
) -> tuple[int, str] | None:
    sym = rel.get("symbol", "")
    kind = rel["kind"]
    if kind == 4:
        if sym in spec["plt_dynsyms"]:
            if sym not in sym_to_plt:
                raise RuntimeError(f"Missing PLT entry for {sym}")
            return sym_to_plt[sym], f"elf_plt:{sym}"
        for key, wid in spec["call_oracles"].items():
            if key in sym:
                w = by_id.get(wid)
                if w is None or w.get("component") == COMPONENT:
                    raise RuntimeError(f"Missing non-{COMPONENT} dependency window {wid}")
                return w["start"], f"registry_non_{COMPONENT}_window:{wid}"
        for key, (wid, call_off) in spec["witness_call_oracles"].items():
            if key in sym:
                w = by_id.get(wid)
                if w is None or w.get("component") == COMPONENT:
                    raise RuntimeError(f"Missing non-{COMPONENT} witness window {wid}")
                ws = w["start"]
                if raw[toff + (ws - tva) + call_off] != 0xE8:
                    raise RuntimeError(f"Witness {wid}+{call_off} is not E8 call")
                disp = struct.unpack_from("<i", raw, toff + (ws - tva) + call_off + 1)[0]
                dest = ws + call_off + 5 + disp
                return dest, f"non_{COMPONENT}_witness_call:{wid}+{call_off}"
        for key, sid in spec["intra_packet_calls"].items():
            if key in sym:
                return spec_by_id[sid]["start"], f"intra_packet_window:{sid}"
    elif kind in (9, 41, 42):
        if sym in spec["got_dynsyms"]:
            slots = sym_to_got.get(sym, [])
            if len(slots) != 1:
                raise RuntimeError(f"Expected unique dynsym GOT slot for {sym}, got {slots}")
            return slots[0], f"elf_rela_dyn_dynsym:{sym}"
        for key, wid in spec["got_target_oracles"].items():
            if key in sym:
                w = by_id.get(wid)
                if w is None or w.get("component") == COMPONENT:
                    raise RuntimeError(f"Missing non-{COMPONENT} dependency window {wid}")
                slots = target_to_got.get(w["start"], [])
                if len(slots) != 1:
                    raise RuntimeError(f"Expected unique .rela.dyn GOT slot for {wid} ({hex(w['start'])}), got {slots}")
                return slots[0], f"rela_dyn_got_to_non_{COMPONENT}_window:{wid}"
    return None


def check_fde_and_overlaps(reg: dict) -> None:
    if FDE_INDEX.is_file():
        fdes: dict[int, int] = {}
        with FDE_INDEX.open() as f:
            f.readline()
            for line in f:
                cols = line.strip().split("\t")
                if len(cols) >= 3:
                    fdes[int(cols[0], 16)] = int(cols[2])
        for spec in SPECS:
            if fdes.get(spec["start"]) != spec["size"]:
                raise RuntimeError(f"FDE extent mismatch for {hex(spec['start'])}")
    spans = sorted((s["start"], s["start"] + s["size"], s["id"]) for s in SPECS)
    for a, b in zip(spans, spans[1:]):
        if a[1] > b[0]:
            raise RuntimeError(f"Internal overlap between {a[2]} and {b[2]}")
    for spec in SPECS:
        s, e = spec["start"], spec["start"] + spec["size"]
        for w in reg["windows"]:
            ws, we = w.get("start"), w.get("end")
            if isinstance(ws, int) and isinstance(we, int) and max(s, ws) < min(e, we) and (s, e) != (ws, we):
                raise RuntimeError(f"Partial overlap for {spec['id']} with {w.get('id')}")


def evaluate_all(
    raw: bytes,
    secs: dict,
    by_id: dict[str, dict],
    unlinked_map: dict[str, tuple[bytes, list[dict]]],
) -> tuple[bytes, bytes, dict]:
    text = secs[".text"]
    tva, toff = text["address"], text["offset"]
    target_to_got, sym_to_got, sym_to_plt = parse_elf_tables(raw, secs)
    spec_by_id = {s["id"]: s for s in SPECS}

    unlinked_blob = bytearray()
    placed_blob = bytearray()
    records = []

    tot_bytes = raw_eq_windows = raw_eq_bytes = tot_nonreloc_diffs = 0
    tot_relocs = relocs_placed = relocs_remaining = 0
    shift8_failed = bitflip_failed = va_shift1_failed = reversibility_ok = 0

    for spec in SPECS:
        s, sz = spec["start"], spec["size"]
        tbody = raw[toff + (s - tva) : toff + (s - tva) + sz]
        ubody, urels = unlinked_map[spec["id"]]
        if len(ubody) != sz:
            raise RuntimeError(f"Extent mismatch for {spec['id']}: {len(ubody)} != {sz}")

        clean_urels = [
            {"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]}
            for r in urels
        ]
        ucmp = byte_progress.compare(tbody, ubody, clean_urels)
        if not ucmp["relocation_qualified"] or ucmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Unlinked comparison failed for {spec['id']}: {ucmp}")

        pbody = bytearray(ubody)
        fields = []
        remaining_rels = []
        for r in urels:
            tot_relocs += 1
            res = resolve_oracle(
                r, spec, by_id, spec_by_id, raw, tva, toff, target_to_got, sym_to_got, sym_to_plt
            )
            if res is None:
                remaining_rels.append({
                    "offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]
                })
                relocs_remaining += 1
                continue
            dest_va, oracle = res
            off = r["offset"]
            add = r["addend"]
            disp = dest_va + add - (s + off)
            encoded = struct.pack("<i", disp)
            if encoded != tbody[off : off + 4]:
                raise RuntimeError(f"Relocation mismatch in {spec['id']} at +{off} ({oracle})")
            pbody[off : off + 4] = encoded
            fields.append({
                "offset": off, "width": 4, "kind": r["kind"], "addend": add,
                "destination": dest_va, "oracle": oracle,
            })
            relocs_placed += 1

            bad = bytearray(pbody)
            struct.pack_into("<i", bad, off, (dest_va + 8) + add - (s + off))
            if not byte_progress.compare(tbody, bytes(bad), remaining_rels)["relocation_qualified"]:
                shift8_failed += 1
            else:
                raise RuntimeError(f"+8B shift control was not rejected in {spec['id']} at +{off}")

        pbytes = bytes(pbody)
        pcmp = byte_progress.compare(tbody, pbytes, remaining_rels)
        if not pcmp["relocation_qualified"] or pcmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Placed comparison failed for {spec['id']}: {pcmp}")

        rem_masked = {k for r in remaining_rels for k in range(r["offset"], r["offset"] + r["width"])}
        flip_idx = next(i for i in range(sz) if i not in rem_masked)
        mut = bytearray(pbytes)
        mut[flip_idx] ^= 0x01
        if not byte_progress.compare(tbody, bytes(mut), remaining_rels)["relocation_qualified"]:
            bitflip_failed += 1
        else:
            raise RuntimeError(f"1-bit flip control not rejected for {spec['id']}")

        tbody_shift = raw[toff + (s + 1 - tva) : toff + (s + 1 - tva) + sz]
        if not byte_progress.compare(tbody_shift, pbytes, remaining_rels)["relocation_qualified"]:
            va_shift1_failed += 1
        else:
            raise RuntimeError(f"+1B VA shift control not rejected for {spec['id']}")

        rev = bytearray(pbytes)
        for f in fields:
            off = f["offset"]
            rev[off : off + 4] = ubody[off : off + 4]
        if bytes(rev) == ubody:
            reversibility_ok += 1
        else:
            raise RuntimeError(f"Reversibility failed for {spec['id']}")

        uoff = len(unlinked_blob)
        poff = len(placed_blob)
        unlinked_blob.extend(ubody)
        placed_blob.extend(pbytes)

        tot_bytes += sz
        is_raw_eq = (len(remaining_rels) == 0 and pbytes == tbody)
        if is_raw_eq:
            raw_eq_windows += 1
        raw_eq_bytes += pcmp["raw_equal_bytes"]
        tot_nonreloc_diffs += len(pcmp["non_relocation_difference_offsets"])

        records.append({
            "id": spec["id"],
            "label": spec["label"],
            "component": COMPONENT,
            "target": "node115",
            "target_sha256": TARGET_SHA256,
            "start": s,
            "end": s + sz,
            "size": sz,
            "target_body_sha256": sha256_bytes(tbody),
            "unlinked_offset": uoff,
            "unlinked_body_sha256": sha256_bytes(ubody),
            "placed_offset": poff,
            "placed_body_sha256": sha256_bytes(pbytes),
            "source_offset": poff,
            "source_body_sha256": sha256_bytes(pbytes),
            "relocations": remaining_rels,
            "unlinked_relocations": urels,
            "fields": fields,
            "remaining_relocations": remaining_rels,
            "raw_equal": is_raw_eq,
            "raw_equal_bytes": pcmp["raw_equal_bytes"],
            "non_relocation_diffs": len(pcmp["non_relocation_difference_offsets"]),
            "relocation_qualified": pcmp["relocation_qualified"],
        })

    doc = {
        "schema_version": 1,
        "work_item": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": TARGET_SHA256,
        },
        "build": {
            "toolchain": "rustc 1.95.0",
            "flags": ["-C", "opt-level=3", "-C", "lto=thin", "-C", "codegen-units=16", "-C", "overflow-checks=false"],
            "forbid_unsafe_code": True,
        },
        "summary": {
            "windows": len(records),
            "total_bytes": tot_bytes,
            "raw_equal_windows_after": raw_eq_windows,
            "raw_equal_bytes_after": raw_eq_bytes,
            "non_relocation_diffs_total": tot_nonreloc_diffs,
            "total_relocations": tot_relocs,
            "relocations_placed": relocs_placed,
            "relocations_remaining": relocs_remaining,
            "shift8_controls_failed": shift8_failed,
            "bitflip_controls_failed": bitflip_failed,
            "va_shift1_controls_failed": va_shift1_failed,
            "reversibility_verified": reversibility_ok,
        },
        "records": records,
    }
    return bytes(unlinked_blob), bytes(placed_blob), doc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Compile live and write committed artifacts")
    ap.add_argument("--double-build", action="store_true", help="Compile twice in fresh temp dirs and assert byte equality")
    ap.add_argument("--check", action="store_true", help="Verify committed artifacts, oracles, and negative controls")
    args = ap.parse_args()

    reg = byte_progress.load_registry(ROOT)
    check_fde_and_overlaps(reg)
    raw = TARGET_BIN.read_bytes()
    if sha256_bytes(raw) != TARGET_SHA256:
        raise RuntimeError("Target node #115 SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(raw)}
    by_id = {w["id"]: w for w in reg["windows"]}

    if args.write or args.double_build:
        with tempfile.TemporaryDirectory(prefix=f"{PACKET_ID}-a-") as td1:
            b1 = build_all(Path(td1))
        if args.double_build:
            with tempfile.TemporaryDirectory(prefix=f"{PACKET_ID}-b-") as td2:
                b2 = build_all(Path(td2))
            for k in b1:
                if b1[k] != b2[k]:
                    raise RuntimeError(f"Non-deterministic double build for {k}")
        unlinked_bin, placed_bin, doc = evaluate_all(raw, secs, by_id, b1)
        if args.write:
            (PACKET_DIR / "unlinked.bin").write_bytes(unlinked_bin)
            (PACKET_DIR / "placed.bin").write_bytes(placed_bin)
            (PACKET_DIR / "comparison.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"status": "BUILD_PASS", "summary": doc["summary"]}, indent=2))
        return 0

    committed_doc = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
    committed_unlinked = (PACKET_DIR / "unlinked.bin").read_bytes()
    committed_placed = (PACKET_DIR / "placed.bin").read_bytes()

    unlinked_map = {}
    for rec in committed_doc["records"]:
        uoff, sz = rec["unlinked_offset"], rec["size"]
        unlinked_map[rec["id"]] = (committed_unlinked[uoff : uoff + sz], rec["unlinked_relocations"])

    rebuilt_unlinked, rebuilt_placed, rebuilt_doc = evaluate_all(raw, secs, by_id, unlinked_map)
    if rebuilt_unlinked != committed_unlinked:
        raise RuntimeError("unlinked.bin mismatch")
    if rebuilt_placed != committed_placed:
        raise RuntimeError("placed.bin mismatch")
    if json.dumps(rebuilt_doc, indent=2) + "\n" != (PACKET_DIR / "comparison.json").read_text(encoding="utf-8"):
        raise RuntimeError("comparison.json mismatch")

    print(json.dumps({"status": "CHECK_PASS", "summary": rebuilt_doc["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
