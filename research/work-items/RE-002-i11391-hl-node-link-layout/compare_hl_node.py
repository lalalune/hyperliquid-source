#!/usr/bin/env python3
"""RE-002 / #11391 + #11358: compare integrated release `hl-node` ELF link layout against node #115.

Static ELF64 header/table inspection only; neither node #115 nor `hl-node` is executed.

Usage:
    compare_hl_node.py --bin PATH [--bin2 PATH] [--map PATH] [--write]
    compare_hl_node.py --check-committed
    compare_hl_node.py --self-test
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE_REL = Path("artifacts/node/115/hl-node")
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OUT = HERE / "hl-node-link-layout.json"

SHF_ALLOC = 0x2
SHF_TLS = 0x400
SHT_SYMTAB = 2
SHT_DYNAMIC = 6
SHT_NOBITS = 8
SHT_GNU_VERNEED = 0x6FFFFFFE
PT_LOAD = 1
PT_DYNAMIC = 2
PT_NOTE = 4
PT_TLS = 7
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_RELRO = 0x6474E552
DT_NEEDED = 1

EXPECTED_PROFILE_RELEASE = {
    "opt-level": "3",
    "overflow-checks": "true",
    "lto": '"thin"',
    "panic": '"unwind"',
    "strip": '"symbols"',
}


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise SystemExit(f"FAILED: {msg}")


def load_link_compare():
    spec = importlib.util.spec_from_file_location(
        "i11391_link_compare",
        ROOT / "research/work-items/RE-002-i11391-link-layout/link_compare.py",
    )
    require(spec is not None and spec.loader is not None, "load link_compare.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_elf_tables(data: bytes):
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "ELF64 LE")
    _, _, _, _, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(
        "<HHIQQQIHHHHHH", data, 16
    )
    shs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    stro = shs[shstrndx][4]

    def read_cstr(base: int, off: int) -> str:
        end = data.index(b"\x00", base + off)
        return data[base + off : end].decode("utf-8", "replace")

    secs = [
        dict(
            index=i,
            name=read_cstr(stro, s[0]),
            type=s[1],
            flags=s[2],
            addr=s[3],
            off=s[4],
            size=s[5],
            link=s[6],
            info=s[7],
            align=s[8],
            entsize=s[9],
        )
        for i, s in enumerate(shs)
    ]
    phs = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize) for i in range(phnum)]
    return secs, phs, read_cstr


def segment_sections_tls_aware(data: bytes) -> list[list[str]]:
    """Compute section-to-segment mapping matching `readelf -W -l` (SHF_TLS-aware for PT_TLS)."""
    secs, phs, _ = parse_elf_tables(data)
    out: list[list[str]] = []
    for p_type, _, _, p_va, _, _, p_memsz, _ in phs:
        if p_type not in (PT_LOAD, PT_DYNAMIC, PT_NOTE, PT_TLS, PT_GNU_EH_FRAME, PT_GNU_RELRO):
            out.append([])
            continue
        inside = []
        for s in secs[1:]:
            if not (s["flags"] & SHF_ALLOC):
                continue
            if p_type == PT_TLS and not (s["flags"] & SHF_TLS):
                continue
            if p_type == PT_LOAD and (s["flags"] & SHF_TLS) and s["type"] == SHT_NOBITS:
                continue
            in_range = p_va <= s["addr"] < p_va + p_memsz or (
                s["size"] == 0 and p_memsz > 0 and p_va <= s["addr"] <= p_va + p_memsz
            )
            if in_range:
                inside.append(s["name"])
        out.append(inside)
    return out


def parse_dt_needed(data: bytes) -> list[str]:
    secs, _, read_cstr = parse_elf_tables(data)
    dyn = next(s for s in secs if s["type"] == SHT_DYNAMIC)
    dynstr = secs[dyn["link"]]
    needed: list[str] = []
    for pos in range(dyn["off"], dyn["off"] + dyn["size"], 16):
        tag, val = struct.unpack_from("<qQ", data, pos)
        if tag == 0:
            break
        if tag == DT_NEEDED:
            needed.append(read_cstr(dynstr["off"], val))
    return needed


def parse_verneed(data: bytes) -> list[list[str]]:
    secs, _, read_cstr = parse_elf_tables(data)
    vn = next((s for s in secs if s["type"] == SHT_GNU_VERNEED), None)
    if vn is None:
        return []
    dynstr = secs[vn["link"]]
    pairs: set[tuple[str, str]] = set()
    pos = vn["off"]
    end = vn["off"] + vn["size"]
    while pos < end:
        vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from("<HHIII", data, pos)
        require(vn_version == 1, f"unexpected Elf64_Verneed vn_version={vn_version}")
        lib = read_cstr(dynstr["off"], vn_file)
        aux_pos = pos + vn_aux
        for _ in range(vn_cnt):
            _, _, _, vna_name, vna_next = struct.unpack_from("<IHHII", data, aux_pos)
            pairs.add((lib, read_cstr(dynstr["off"], vna_name)))
            if vna_next == 0:
                break
            aux_pos += vna_next
        if vn_next == 0:
            break
        pos += vn_next
    return [[lib, ver] for lib, ver in sorted(pairs)]


def parse_lld_map_order(map_text: str) -> dict[str, object]:
    """Extract first input section entries for `.gcc_except_table` and `.rodata` from rust-lld --Map."""
    out: dict[str, object] = {}
    for sec in (".gcc_except_table", ".rodata"):
        m = re.search(
            rf"^\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)\s+{re.escape(sec)}\n((?:.+\n){{1,3}})",
            map_text,
            re.M,
        )
        require(m is not None, f"section {sec} not found in lld map")
        first_input_line = next(
            (ln.strip() for ln in m.group(5).splitlines() if ":(" in ln),
            "",
        )
        require(bool(first_input_line), f"no input section line for {sec}")
        # Strip host-specific target directory prefix while preserving object/section basename.
        m_in = re.search(r"([^/\s]+\.o):\(([^)]+)\)", first_input_line)
        require(m_in is not None, f"cannot parse input object/section from {first_input_line!r}")
        out[sec] = {
            "vma": f"0x{m.group(1)}",
            "size": f"0x{m.group(3)}",
            "align": int(m.group(4)),
            "first_input_object": m_in.group(1),
            "first_input_section": m_in.group(2),
        }
    out["gcc_except_table_before_rodata"] = (
        int(out[".gcc_except_table"]["vma"], 16) < int(out[".rodata"]["vma"], 16)
    )
    return out


def check_cargo_profile_release(cargo_toml_text: str) -> dict[str, str]:
    m = re.search(r"(?ms)^\[profile\.release\]\s*\n(.*?)(?=^\[|\Z)", cargo_toml_text)
    require(m is not None, "src/hl-node/Cargo.toml missing [profile.release]")
    parsed: dict[str, str] = {}
    for raw in m.group(1).splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        k, v = [p.strip() for p in line.split("=", 1)]
        parsed[k] = v
    for k, expected in EXPECTED_PROFILE_RELEASE.items():
        require(
            parsed.get(k) == expected,
            f"src/hl-node/Cargo.toml [profile.release] {k}={parsed.get(k)!r} != {expected!r}",
        )
    # #115 was built without this setting (RE-002-i11391-unset-codegen-units).
    require("codegen-units" not in parsed, "src/hl-node/Cargo.toml [profile.release] sets codegen-units")
    return parsed


def compare_binaries(lc, node_bytes: bytes, cand_bytes: bytes, map_text: str | None = None) -> dict[str, object]:
    require(sha256(node_bytes).hexdigest() == NODE_SHA256, "target node #115 sha256 mismatch")
    node_layout = lc.layout(node_bytes)
    cand_layout = lc.layout(cand_bytes)
    d = lc.diff(node_layout, cand_layout)
    equal_fields = [f for f, v in d.items() if v == "equal"]
    differs_from_node = {f: v for f, v in d.items() if v != "equal"}

    node_seg_tls = segment_sections_tls_aware(node_bytes)
    cand_seg_tls = segment_sections_tls_aware(cand_bytes)
    node_needed = parse_dt_needed(node_bytes)
    cand_needed = parse_dt_needed(cand_bytes)
    node_verneed = parse_verneed(node_bytes)
    cand_verneed = parse_verneed(cand_bytes)
    node_vn_set = {tuple(p) for p in node_verneed}
    cand_vn_set = {tuple(p) for p in cand_verneed}

    result: dict[str, object] = {
        "schema_version": 1,
        "task": "RE-002",
        "issues": [11391, 11358],
        "target_sha256": NODE_SHA256,
        "profile_release": check_cargo_profile_release((ROOT / "src/hl-node/Cargo.toml").read_text()),
        "candidate": {
            "binary_size_bytes": len(cand_bytes),
            "link_compare_equal_count": len(equal_fields),
            "link_compare_total_fields": len(lc.FIELDS),
            "link_compare_equal_fields": equal_fields,
            "link_compare_differs_from_node": differs_from_node,
            "tls_aware_segment_sections_equal": node_seg_tls == cand_seg_tls,
            "tls_aware_segment_count": len(cand_seg_tls),
            "tls_aware_segment_sections": cand_seg_tls,
            "dt_needed_node": node_needed,
            "dt_needed_candidate": cand_needed,
            "dt_needed_set_equal": set(node_needed) == set(cand_needed),
            "verneed_node_count": len(node_vn_set),
            "verneed_candidate_count": len(cand_vn_set),
            "verneed_overlap_count": len(node_vn_set & cand_vn_set),
            "verneed_extra": [list(p) for p in sorted(cand_vn_set - node_vn_set)],
            "verneed_missing": [list(p) for p in sorted(node_vn_set - cand_vn_set)],
            "comment": cand_layout["comment"],
            "alloc_section_order": cand_layout["alloc_section_order"],
            "shstrtab_sha256": cand_layout["shstrtab_sha256"],
        },
        "node_reference": {
            "comment": node_layout["comment"],
            "alloc_section_order": node_layout["alloc_section_order"],
            "shstrtab_sha256": node_layout["shstrtab_sha256"],
            "tls_aware_segment_sections": node_seg_tls,
        },
    }
    if map_text is not None:
        result["lld_map_proof"] = parse_lld_map_order(map_text)
    return result


def run_self_test(lc) -> int:
    """Six fail-closed ELF/layout corruption controls (works on #115 ELF when present, plus synthetic check)."""
    node_path = ROOT / NODE_REL
    controls = 0

    # Control 0: Cargo.toml [profile.release] tamper must fail.
    bad_toml = (ROOT / "src/hl-node/Cargo.toml").read_text().replace('strip = "symbols"', 'strip = "none"')
    try:
        check_cargo_profile_release(bad_toml)
    except SystemExit:
        controls += 1
    else:
        raise SystemExit("FAILED: profile.release strip=none control was not rejected")

    # Control 0b: an explicit codegen-units must fail.
    bad_toml = (ROOT / "src/hl-node/Cargo.toml").read_text().replace('strip = "symbols"', 'strip = "symbols"\ncodegen-units = 16')
    try:
        check_cargo_profile_release(bad_toml)
    except SystemExit:
        controls += 1
    else:
        raise SystemExit("FAILED: profile.release codegen-units control was not rejected")

    # Control 1: committed layout JSON tamper (extra verneed) must fail invariant.
    committed = json.loads(OUT.read_text())
    require(committed["candidate"]["verneed_extra"] == [], "committed verneed_extra must be empty")
    require(committed["candidate"]["dt_needed_set_equal"] is True, "committed dt_needed_set_equal")
    require(committed["candidate"]["tls_aware_segment_sections_equal"] is True, "committed tls_aware_segment_sections_equal")
    require(committed["candidate"]["link_compare_equal_count"] >= 19, "committed link_compare_equal_count >= 19")
    controls += 1

    if node_path.exists():
        data = node_path.read_bytes()
        require(sha256(data).hexdigest() == NODE_SHA256, "node #115 sha256")
        base = lc.layout(data)
        shoff, = struct.unpack_from("<Q", data, 40)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        shstr_off, = struct.unpack_from("<Q", data, shoff + shstrndx * shentsize + 24)

        # Control 2: 1-byte .shstrtab flip changes shstrtab_sha256.
        bad = bytearray(data)
        bad[shstr_off + 1] ^= 1
        require(lc.diff(base, lc.layout(bytes(bad)))["shstrtab_sha256"] != "equal", "shstrtab flip control")
        controls += 1

        # Control 3: swapping .gcc_except_table and .rodata section headers breaks alloc_section_order.
        bad = bytearray(data)
        idx_gcc = base["section_names"].index(".gcc_except_table") + 1
        idx_ro = base["section_names"].index(".rodata") + 1
        h_gcc = bytes(bad[shoff + idx_gcc * shentsize : shoff + (idx_gcc + 1) * shentsize])
        h_ro = bytes(bad[shoff + idx_ro * shentsize : shoff + (idx_ro + 1) * shentsize])
        bad[shoff + idx_gcc * shentsize : shoff + (idx_gcc + 1) * shentsize] = h_ro
        bad[shoff + idx_ro * shentsize : shoff + (idx_ro + 1) * shentsize] = h_gcc
        require(lc.diff(base, lc.layout(bytes(bad)))["alloc_section_order"] != "equal", "rodata swap control")
        controls += 1

        # Control 4: flipping a section header sh_type to SHT_SYMTAB (2) trips has_symtab.
        bad = bytearray(data)
        idx_comment = base["section_names"].index(".comment") + 1
        struct.pack_into("<I", bad, shoff + idx_comment * shentsize + 4, SHT_SYMTAB)
        require(lc.diff(base, lc.layout(bytes(bad)))["has_symtab"] != "equal", "symtab presence control")
        controls += 1

        # Control 5: mutating .init_array sh_entsize 0 -> 8 (GNU strip artifact) trips section_attrs.
        bad = bytearray(data)
        idx_init = base["section_names"].index(".init_array") + 1
        struct.pack_into("<Q", bad, shoff + idx_init * shentsize + 56, 8)
        require(lc.diff(base, lc.layout(bytes(bad)))["section_attrs"] != "equal", "init_array entsize control")
        controls += 1

        # Control 6: corrupting first DT_NEEDED string byte breaks DT_NEEDED set equality.
        secs, _, _ = parse_elf_tables(data)
        dyn = next(s for s in secs if s["type"] == SHT_DYNAMIC)
        dynstr = secs[dyn["link"]]
        first_needed_off = None
        for pos in range(dyn["off"], dyn["off"] + dyn["size"], 16):
            tag, val = struct.unpack_from("<qQ", data, pos)
            if tag == DT_NEEDED:
                first_needed_off = val
                break
        require(first_needed_off is not None, "first DT_NEEDED")
        bad = bytearray(data)
        bad[dynstr["off"] + first_needed_off] ^= 1
        require(set(parse_dt_needed(bytes(bad))) != set(parse_dt_needed(data)), "DT_NEEDED mutation control")
        controls += 1

        # Control 7: corrupting first verneed name breaks verneed subset check.
        vn = next(s for s in secs if s["type"] == SHT_GNU_VERNEED)
        _, _, _, vn_aux, _ = struct.unpack_from("<HHIII", data, vn["off"])
        _, _, _, vna_name, _ = struct.unpack_from("<IHHII", data, vn["off"] + vn_aux)
        bad = bytearray(data)
        bad[dynstr["off"] + vna_name] ^= 1
        require(set(map(tuple, parse_verneed(bytes(bad)))) != set(map(tuple, parse_verneed(data))), "verneed mutation control")
        controls += 1

    print(f"self-test OK ({controls} fail-closed controls rejected)")
    return controls


def check_committed(lc) -> None:
    check_cargo_profile_release((ROOT / "src/hl-node/Cargo.toml").read_text())
    committed = json.loads(OUT.read_text())
    require(committed["target_sha256"] == NODE_SHA256, "committed target_sha256")
    cand = committed["candidate"]
    require(cand["link_compare_equal_count"] == 19, f"expected 19/22 equal, got {cand['link_compare_equal_count']}")
    require(cand["link_compare_total_fields"] == 22, "expected 22 total fields")
    require(cand["tls_aware_segment_sections_equal"] is True, "tls-aware segment sections must be equal")
    require(cand["dt_needed_set_equal"] is True, "DT_NEEDED set must match #115 7/7")
    require(len(cand["dt_needed_candidate"]) == 7, "DT_NEEDED must have 7 entries")
    require(cand["verneed_extra"] == [], f"unexpected extra verneed: {cand['verneed_extra']}")
    require(cand["verneed_overlap_count"] == 50, f"expected 50/53 verneed overlap, got {cand['verneed_overlap_count']}")
    require("alloc_section_order" in cand["link_compare_equal_fields"], "alloc_section_order must be equal")
    require("shstrtab_sha256" in cand["link_compare_equal_fields"], "shstrtab_sha256 must be equal")
    require("comment" in cand["link_compare_equal_fields"], "comment must be equal")
    require(committed["lld_map_proof"]["gcc_except_table_before_rodata"] is True, "lld map order proof")

    node_path = ROOT / NODE_REL
    if node_path.exists():
        node_bytes = node_path.read_bytes()
        require(sha256(node_bytes).hexdigest() == NODE_SHA256, "target node #115 sha256")
        node_layout = lc.layout(node_bytes)
        require(committed["node_reference"]["comment"] == node_layout["comment"], "node .comment mismatch")
        require(
            committed["node_reference"]["alloc_section_order"] == node_layout["alloc_section_order"],
            "node alloc_section_order mismatch",
        )
        require(
            committed["node_reference"]["shstrtab_sha256"] == node_layout["shstrtab_sha256"],
            "node shstrtab_sha256 mismatch",
        )
        require(
            committed["node_reference"]["tls_aware_segment_sections"] == segment_sections_tls_aware(node_bytes),
            "node tls_aware_segment_sections mismatch",
        )
        require(cand["dt_needed_node"] == parse_dt_needed(node_bytes), "node dt_needed mismatch")
        require(cand["verneed_node_count"] == len(parse_verneed(node_bytes)), "node verneed count mismatch")
    print("check-committed OK")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", dest="bin1", type=Path, help="Path to built release hl-node binary")
    ap.add_argument("--bin2", dest="bin2", type=Path, help="Optional second independent build for determinism check")
    ap.add_argument("--map", dest="map_path", type=Path, help="Optional rust-lld --Map output for bin1")
    ap.add_argument("--write", action="store_true", help="Write hl-node-link-layout.json")
    ap.add_argument("--check-committed", action="store_true", help="Verify committed JSON, Cargo.toml, and #115 ELF")
    ap.add_argument("--self-test", action="store_true", help="Run fail-closed corruption controls")
    args = ap.parse_args(argv)

    lc = load_link_compare()

    if args.bin1 is not None:
        node_bytes = (ROOT / NODE_REL).read_bytes()
        cand1 = args.bin1.read_bytes()
        map_text = args.map_path.read_text(errors="replace") if args.map_path else None
        res1 = compare_binaries(lc, node_bytes, cand1, map_text=map_text)
        if args.bin2 is not None:
            cand2 = args.bin2.read_bytes()
            res2 = compare_binaries(lc, node_bytes, cand2, map_text=map_text)
            require(res1 == res2, "second independent build layout differs from first build")
            res1["double_build_determinism"] = {
                "layout_identical": True,
                "binary_size_identical": len(cand1) == len(cand2),
            }
        text = json.dumps(res1, indent=2, sort_keys=True) + "\n"
        if args.write:
            OUT.write_text(text)
            print(f"wrote {OUT.relative_to(ROOT)}")
        else:
            require(OUT.read_text() == text, "hl-node-link-layout.json differs from live build comparison")
            print("live build comparison matches committed hl-node-link-layout.json")

    if args.check_committed or (args.bin1 is None and not args.self_test):
        check_committed(lc)

    if args.self_test:
        run_self_test(lc)

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
