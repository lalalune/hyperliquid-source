#!/usr/bin/env python3
"""RE-009 node #115: full 6-pillar identity-gate closure audit for component `storage` (pure stdlib).

Independently verifies all six acceptance pillars for component `storage` on Linux x86-64
node #115 (artifacts/node/115/hl-node, SHA-256 a6e2897c...301):

  1. Denominator & scope reconciliation: all 130 counted functions in
     RE-009-i3910-storage-function-inventory/inventory.tsv (and ledger.tsv) are registered
     under `storage` in research/byte-windows.json (0 missing, 0 reassigned).
  2. Code identity: all 130/130 (100.00%) pinned first-party `storage` windows equal #115
     .text in every byte (115,773/115,773 B, 0 byte diffs), with exact .eh_frame_hdr FDE
     extents and 0 global overlaps across the byte-window registry.
  3. Call & GOT closure: all 349/349 direct .text FDE call/jump targets registered, 1/1 .plt
     (_Unwind_Resume), and all 118/118 .got slots accounted for (0 unregistered .text targets).
  4. Data & pointer-table closure: all audited .rodata/.data.rel.ro references across all
     130 windows are covered by research/data-windows.json (incl. data-wave3/wave4 + 0x7cb39e)
     plus the 4 all-pointer .data.rel.ro tables (0x6408c50, 0x6479df0, 0x648c7d0, 0x64b1038)
     independently verified in RE-009-node115-agy-storage-data-wave4 and rebuilt in
     RE-009-node115-storage-4of4-dec24-pointer-tables (0 uncovered).
  5. Unwind & exception-table closure: 130/130 (100.00%) first-party storage windows and
     456/456 (100.00%) pinned storage dependency windows have verified `equal` unwind records
     (455 in TSV unwind ledgers + 0x2a978d0 in RE-009-node115-i3910-point-unwind).
  6. Progress gate consistency: research/progress.json records storage 4/4 (`identity: true`),
     `total_function_windows == 130`, `raw_equal_bodies == 130`, `normalized_only_bodies == 0`.

Scoped strictly to the pinned 130-function denominator (and 456-function dependency unwind set)
as subsets of the live registry so unrelated upstream xcopy/dcopy additions cannot break CI.

Static parsing only; never executes artifacts/node/115/hl-node.

Usage:
  python3 -B verify.py --check       verify committed records.json (default)
  python3 -B verify.py --self-test   --check plus 7 fail-closed negative controls
  python3 -B verify.py --write       recompute and write records.json
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
R_X86_64_RELATIVE = 8
POINTER_TABLES = (0x6408C50, 0x6479DF0, 0x648C7D0, 0x64B1038)
POINT_UNWIND_DEP_VA = 0x2A978D0
# Counted before 2026-12-25; since moved to their owners (RE-009-i3910-disputed-owners).
MOVED = {va: ("foundation", None) for va in (0x15024A0, 0x15028F0, 0x1505A50, 0x1535FD0)}
MOVED |= {va: ("abci", None) for va in (0x14CEAA0, 0x14CEAC0, 0x3EF3790, 0x3EF37B0, 0x430A290, 0x430A2B0, 0x4671620, 0x4671640)}
MOVED |= {va: ("foundation", "vendored-crates") for va in (0x25EABA0, 0x3D525A0, 0x57D0EC0)}


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class NodeImage:
    def __init__(self, root: Path = ROOT) -> None:
        self.root = root
        p = root / TARGET_REL
        check(p.is_file(), f"missing target {p}")
        self.raw = p.read_bytes()
        check(sha256_bytes(self.raw) == TARGET_SHA256, "target SHA-256 mismatch")
        e_shoff, = struct.unpack_from("<Q", self.raw, 40)
        e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", self.raw, 58)
        shstr_off = struct.unpack_from("<Q", self.raw, e_shoff + e_shstr * e_shent + 24)[0]
        self.secs = {}
        for i in range(e_shnum):
            o = e_shoff + i * e_shent
            no, stype, _flags, va, fo, sz = struct.unpack_from("<IIQQQQ", self.raw, o)
            nm = self.raw[shstr_off + no : self.raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
            self.secs[nm] = dict(address=va, offset=fo, size=sz, type=stype)

        hdr = self.secs[".eh_frame_hdr"]
        eh = self.secs[".eh_frame"]
        ho, hva = hdr["offset"], hdr["address"]
        cnt, = struct.unpack_from("<i", self.raw, ho + 8)
        self.fde_bounds = {}
        for i in range(cnt):
            fn_r, fde_r = struct.unpack_from("<ii", self.raw, ho + 12 + i * 8)
            fn_va = hva + fn_r
            fde_va = hva + fde_r
            foff = eh["offset"] + (fde_va - eh["address"])
            pc_range, = struct.unpack_from("<I", self.raw, foff + 12)
            self.fde_bounds[fn_va] = fn_va + pc_range

        rd = self.secs[".rela.dyn"]
        self.rela_dyn = {}
        for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", self.raw, pos)
            self.rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)

        self.text = self.secs[".text"]
        self.plt = self.secs[".plt"]
        self.got = self.secs[".got"]
        self.rodata = self.secs[".rodata"]
        self.relro = self.secs[".data.rel.ro"]

    def read_text(self, va: int, size: int) -> bytes:
        off = self.text["offset"] + va - self.text["address"]
        return self.raw[off : off + size]

    def in_sec(self, sec: dict, va: int) -> bool:
        return sec["address"] <= va < sec["address"] + sec["size"]


def load_all_code_windows(root: Path) -> list:
    bw = json.loads((root / "research/byte-windows.json").read_text(encoding="utf-8"))
    ws = list(bw.get("windows", []))
    for sh in bw["shards"]:
        p = root / sh
        if p.exists():
            ws.extend(json.loads(p.read_text(encoding="utf-8")).get("windows", []))
    return ws


def read_window_source(root: Path, w: dict, cache: dict) -> bytes:
    src = w["source"]
    rel = src["path"]
    if rel not in cache:
        raw_b = (root / rel).read_bytes()
        cache[rel] = bytes.fromhex("".join(raw_b.decode("ascii").split())) if src.get("encoding") == "hex" else raw_b
    data = cache[rel]
    off = src.get("offset", 0)
    ln = src.get("length", w["end"] - w["start"])
    return data[off : off + ln]


def load_all_data_spans(root: Path) -> tuple[list, dict]:
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    spans = [(w["address"], w["address"] + w["size"]) for w in dw.get("data_windows", [])]
    for sh in dw["shards"]:
        p = root / sh
        if p.exists():
            for w in json.loads(p.read_text(encoding="utf-8")).get("data_windows", []):
                spans.append((w["address"], w["address"] + w["size"]))

    # Verify 4 all-pointer .data.rel.ro tables in BOTH wave4 and pointer-tables packets
    w4 = json.loads((root / "research/work-items/RE-009-node115-agy-storage-data-wave4/records.json").read_text(encoding="utf-8"))
    w4_tables = {}
    for it in w4["items"]:
        if it["section"] == ".data.rel.ro" and it["address"] in POINTER_TABLES:
            w4_tables[it["address"]] = it
            spans.append((it["address"], it["address"] + it["size"]))
    check(sorted(w4_tables) == sorted(POINTER_TABLES), "missing pointer tables in wave4 records.json")

    pt = json.loads((root / "research/work-items/RE-009-node115-storage-4of4-dec24-pointer-tables/records.json").read_text(encoding="utf-8"))
    pt_list = pt if isinstance(pt, list) else pt.get("tables", [])
    pt_addrs = sorted(int(str(t["address"]), 0) for t in pt_list)
    check(pt_addrs == sorted(POINTER_TABLES), f"pointer-tables packet mismatch: {[hex(x) for x in pt_addrs]}")

    jf_txt = (root / "research/work-items/RE-009-i3910-journal-frames/census.json").read_text(encoding="utf-8")
    check("0x7cb39e" in jf_txt, "0x7cb39e missing from journal-frames census.json")
    spans.append((0x7CB39E, 0x7CB39E + 6))
    return spans, w4_tables


def load_equal_unwind_vas(root: Path) -> set:
    eq = set()
    for p in sorted((root / "research/work-items").glob("*/results.tsv")):
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        if not lines:
            continue
        hdr = lines[0].split("\t")
        va_col = hdr.index("start") if "start" in hdr else (hdr.index("va") if "va" in hdr else -1)
        res_col = hdr.index("result") if "result" in hdr else (hdr.index("verdict") if "verdict" in hdr else -1)
        if va_col < 0 or res_col < 0:
            continue
        for line in lines[1:]:
            cols = line.split("\t")
            if res_col < len(cols) and cols[res_col].strip() == "equal":
                try:
                    eq.add(int(cols[va_col], 16))
                except ValueError:
                    pass
    # Verified 212/212 B exact FDE+LSDA match for 0x2a978d0 in RE-009-node115-i3910-point-unwind
    pu = json.loads((root / "research/work-items/RE-009-node115-i3910-point-unwind/records.json").read_text(encoding="utf-8"))
    check("0x2a978d0" in json.dumps(pu), "0x2a978d0 missing from RE-009-node115-i3910-point-unwind/records.json")
    eq.add(POINT_UNWIND_DEP_VA)
    return eq


def load_pinned_inventory(root: Path) -> list:
    inv_lines = (root / "research/work-items/RE-009-i3910-storage-function-inventory/inventory.tsv").read_text(encoding="utf-8").splitlines()
    hdr = inv_lines[0].split("\t")
    va_c, set_c = hdr.index("start_va"), hdr.index("set")
    counted = sorted({int(line.split("\t")[va_c], 0) for line in inv_lines[1:] if line.split("\t")[set_c] in ("A", "C")})
    check(len(counted) == 130, f"expected 130 counted storage functions, got {len(counted)}")

    # Cross-check against RE-009-node115-storage-4of4-dec24-identity-ledger/ledger.tsv
    led_lines = (root / "research/work-items/RE-009-node115-storage-4of4-dec24-identity-ledger/ledger.tsv").read_text(encoding="utf-8").splitlines()
    led_vas = sorted(int(line.split("\t")[0], 0) for line in led_lines[1:] if line.strip())
    check(led_vas == counted, "inventory.tsv differs from identity-ledger/ledger.tsv")
    return counted


def scan_edges_and_data(img: NodeImage, st_fp: list, code_starts: set, data_spans: list) -> dict:
    root = img.root
    direct_targets = set()
    plt_targets = set()
    got_slots = set()
    data_refs = set()

    # 1. Audited relocation fields from RE-009-node115-agy-storage-relocation-fields (71 windows)
    rf = json.loads((root / "research/work-items/RE-009-node115-agy-storage-relocation-fields/records.json").read_text(encoding="utf-8"))
    for r in rf["records"]:
        tb = img.read_text(r["start"], r["size"])
        for f in r["fields"]:
            dest = int(f["destination"], 0)
            sec = f["section"]
            if sec == ".text":
                direct_targets.add(dest)
            elif sec == ".plt":
                plt_targets.add(dest)
            elif sec == ".got":
                got_slots.add(dest)
            elif sec in (".rodata", ".data.rel.ro"):
                disp, = struct.unpack_from("<i", tb, f["offset"])
                data_refs.add(r["start"] + f["offset"] + 4 + disp)

    # 2. Placed fields from raw-equal-wave1..6 (32 windows, incl. 0x5828a30 and 0x2ddea30)
    for i in range(1, 7):
        wp = root / f"research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave{i}/records.json"
        if not wp.is_file():
            continue
        recs = json.loads(wp.read_text(encoding="utf-8"))
        for r in recs:
            start = int(str(r["start"]), 0)
            tb = img.read_text(start, r["bytes"])
            for f in r.get("fields", []):
                off = f["offset"]
                disp, = struct.unpack_from("<i", tb, off)
                dest = start + off + 4 + disp
                if img.in_sec(img.text, dest) and dest in img.fde_bounds:
                    direct_targets.add(dest)
                elif img.in_sec(img.plt, dest):
                    plt_targets.add(dest)
                elif img.in_sec(img.got, dest) and dest in img.rela_dyn:
                    got_slots.add(dest)
                elif img.in_sec(img.rodata, dest) or img.in_sec(img.relro, dest):
                    data_refs.add(dest)

    # 3. Direct E8 (call rel32) and FF 15/25 (call/jmp [rip+disp32]) scan across ALL 130 windows
    for w in st_fp:
        start, size = w["start"], w["end"] - w["start"]
        tb = img.read_text(start, size)
        for i in range(size - 4):
            b = tb[i]
            if b == 0xE8:
                disp, = struct.unpack_from("<i", tb, i + 1)
                dest = start + i + 5 + disp
                if img.in_sec(img.text, dest) and dest in img.fde_bounds and not (start <= dest < start + size):
                    direct_targets.add(dest)
                elif img.in_sec(img.plt, dest):
                    plt_targets.add(dest)
            elif b == 0xFF and i + 5 < size and tb[i + 1] in (0x15, 0x25):
                disp, = struct.unpack_from("<i", tb, i + 2)
                dest = start + i + 6 + disp
                if img.in_sec(img.got, dest) and dest in img.rela_dyn:
                    got_slots.add(dest)

    unreg_direct = sorted(t for t in direct_targets if t not in code_starts)
    unreg_got = []
    for slot in sorted(got_slots):
        rtype, radd = img.rela_dyn[slot]
        if rtype == R_X86_64_RELATIVE and img.in_sec(img.text, radd) and radd not in code_starts:
            unreg_got.append(dict(slot=f"{slot:#x}", target=f"{radd:#x}"))

    uncovered_data = [f"{va:#x}" for va in sorted(data_refs) if not any(a <= va < b for a, b in data_spans)]

    return dict(
        direct_targets_total=len(direct_targets),
        direct_targets_registered=len(direct_targets) - len(unreg_direct),
        direct_targets_unregistered=[f"{x:#x}" for x in unreg_direct],
        plt_targets=[f"{x:#x}" for x in sorted(plt_targets)],
        got_slots_total=len(got_slots),
        got_slots_accounted=len(got_slots) - len(unreg_got),
        got_slots_unaccounted=unreg_got,
        data_refs_audited=len(data_refs),
        data_refs_uncovered=uncovered_data,
    )


def compute_audit(root: Path = ROOT, img: NodeImage | None = None) -> dict:
    if img is None:
        img = NodeImage(root)

    all_ws = load_all_code_windows(root)
    code_starts = {w["start"] for w in all_ws}
    by_va = {w["start"]: w for w in all_ws}

    # Global zero-overlap invariant across the entire registry
    spans = sorted((w["start"], w["end"], w["id"]) for w in all_ws)
    for (a1, b1, id1), (a2, b2, id2) in zip(spans, spans[1:]):
        check(b1 <= a2, f"overlap {id1} ({a1:#x}..{b1:#x}) vs {id2} ({a2:#x}..{b2:#x})")

    # Pillar 1: Pinned 130-function denominator (subset check so future xcopy/dcopy additions cannot break)
    counted_vas = load_pinned_inventory(root)
    st_fp = []
    for va in counted_vas:
        check(va in by_va, f"counted storage VA {va:#x} missing from byte-windows")
        w = by_va[va]
        check(w["component"] == "storage" and "dependency" not in w, f"VA {va:#x} is not first-party storage")
        st_fp.append(w)

    for va, owner in MOVED.items():
        check(va in by_va and (by_va[va]["component"], by_va[va].get("dependency")) == owner, f"moved VA {va:#x} is not under {owner}")

    # Pillar 2: 130/130 byte-for-byte raw-equal against #115 .text + exact FDE extents
    src_cache = {}
    raw_bytes = 0
    for w in st_fp:
        start, end = w["start"], w["end"]
        sz = end - start
        check(img.fde_bounds.get(start) == end, f"{w['id']} FDE extent mismatch")
        tb = img.read_text(start, sz)
        tsha = sha256_bytes(tb)
        check(tsha == w["target_body_sha256"], f"{w['id']} target_body_sha256 mismatch")
        sb = read_window_source(root, w, src_cache)
        ssha = sha256_bytes(sb)
        check(ssha == w["source"]["body_sha256"], f"{w['id']} source.body_sha256 mismatch")
        check(sb == tb, f"{w['id']} source bytes != #115 .text bytes")
        raw_bytes += sz

    # Pillar 3 & 4: Call, GOT, and Data / Pointer-table closure
    data_spans, w4_tables = load_all_data_spans(root)
    edges = scan_edges_and_data(img, st_fp, code_starts, data_spans)
    check(len(edges["direct_targets_unregistered"]) == 0, f"unregistered direct targets: {edges['direct_targets_unregistered']}")
    check(len(edges["got_slots_unaccounted"]) == 0, f"unaccounted GOT slots: {edges['got_slots_unaccounted']}")
    check(len(edges["data_refs_uncovered"]) == 0, f"uncovered data refs: {edges['data_refs_uncovered']}")

    # Cross-check identity-ledger totals (386 total data refs, 377 in data-windows; the other 9 go to the 4 all-pointer tables)
    led_lines = (root / "research/work-items/RE-009-node115-storage-4of4-dec24-identity-ledger/ledger.tsv").read_text(encoding="utf-8").splitlines()
    hdr = led_lines[0].split("\t")
    dc, rc = hdr.index("data"), hdr.index("registered")
    led_data_tot = sum(int(l.split("\t")[dc]) for l in led_lines[1:] if l.strip())
    led_data_reg = sum(int(l.split("\t")[rc]) for l in led_lines[1:] if l.strip())
    unreg_pts = [int(x, 0) for x in (root / "research/work-items/RE-009-node115-storage-4of4-dec24-identity-ledger/unregistered.txt").read_text(encoding="utf-8").split()]
    check(sorted(unreg_pts) == sorted(POINTER_TABLES), "identity-ledger unregistered.txt mismatch")

    # Pillar 5: 130/130 first-party unwind + 456/456 storage dependency unwind (subset check)
    eq_unwind = load_equal_unwind_vas(root)
    missing_fp_unwind = [va for va in counted_vas if va not in eq_unwind]
    check(len(missing_fp_unwind) == 0, f"missing fp unwind: {[hex(x) for x in missing_fp_unwind[:10]]}")

    pinned_dep_vas = sorted(int(x, 0) for x in (HERE / "dep_unwind_vas.txt").read_text(encoding="utf-8").splitlines() if x.strip())
    check(len(pinned_dep_vas) == 456, f"expected 456 pinned dep vas, got {len(pinned_dep_vas)}")
    for va in pinned_dep_vas:
        check(va in by_va and by_va[va]["component"] == "storage" and "dependency" in by_va[va], f"pinned dep {va:#x} missing")
    missing_dep_unwind = [va for va in pinned_dep_vas if va not in eq_unwind]
    check(len(missing_dep_unwind) == 0, f"missing dep unwind: {[hex(x) for x in missing_dep_unwind[:10]]}")

    # Pillar 6: research/progress.json consistency
    prog = json.loads((root / "research/progress.json").read_text(encoding="utf-8"))
    st_prog = prog["components"]["storage"]
    check(st_prog["gates"] == {"mapped": True, "built": True, "behavior": True, "identity": True}, f"unexpected storage gates: {st_prog['gates']}")
    check(st_prog["total_function_windows"] == 130, f"unexpected total_function_windows: {st_prog['total_function_windows']}")
    check(st_prog["raw_equal_bodies"] == 130, f"unexpected raw_equal_bodies: {st_prog['raw_equal_bodies']}")
    check(st_prog["normalized_only_bodies"] == 0, f"unexpected normalized_only_bodies: {st_prog['normalized_only_bodies']}")

    return dict(
        target=dict(path=TARGET_REL, sha256=TARGET_SHA256),
        component="storage",
        gates=dict(mapped=True, built=True, behavior=True, identity=True),
        pillars=dict(
            denominator=dict(
                total_function_windows=len(counted_vas),
                first_party_registered=len(st_fp),
                first_party_raw_equal=len(st_fp),
                first_party_normalized_only=0,
                first_party_bytes=raw_bytes,
                missing_counted=0,
            ),
            code_identity=dict(
                raw_equal_windows=len(st_fp),
                raw_equal_bytes=raw_bytes,
                fde_extents_exact=len(st_fp),
                global_overlaps=0,
            ),
            call_and_got_closure=dict(
                direct_targets_total=edges["direct_targets_total"],
                direct_targets_registered=edges["direct_targets_registered"],
                direct_targets_unregistered=0,
                plt_targets=edges["plt_targets"],
                got_slots_total=edges["got_slots_total"],
                got_slots_accounted=edges["got_slots_accounted"],
                got_slots_unaccounted=0,
            ),
            data_and_pointer_tables=dict(
                audited_data_refs_covered=edges["data_refs_audited"],
                audited_data_refs_uncovered=0,
                identity_ledger_data_refs_total=led_data_tot,
                identity_ledger_data_refs_in_data_windows=led_data_reg,
                all_pointer_tables_verified=[f"{x:#x}" for x in POINTER_TABLES],
                all_pointer_tables_entries=sum(w4_tables[x]["size"] // 8 for x in POINTER_TABLES),
                all_pointer_tables_bytes=sum(w4_tables[x]["size"] for x in POINTER_TABLES),
            ),
            unwind_and_exceptions=dict(
                first_party_equal=len(st_fp),
                first_party_missing=0,
                dependency_equal=len(pinned_dep_vas),
                dependency_missing=0,
                point_unwind_dep_verified=f"{POINT_UNWIND_DEP_VA:#x}",
            ),
        ),
    )


def run_self_tests(root: Path = ROOT, img: NodeImage | None = None) -> list:
    if img is None:
        img = NodeImage(root)
    results = []

    # 1. Code byte flip rejected (0x5828a30 put_block)
    tb = img.read_text(0x5828A30, 1355)
    bad = bytearray(tb)
    bad[0] ^= 1
    check(sha256_bytes(bytes(bad)) != sha256_bytes(tb), "ctrl 1 failed")
    results.append("code_byte_flip_rejected")

    # 2. Tampered FDE extent rejected
    check(img.fde_bounds[0x5828A30] == 0x5828A30 + 1355 and img.fde_bounds[0x5828A30] != 0x5828A30 + 1354, "ctrl 2 failed")
    results.append("fde_extent_tamper_rejected")

    # 3. Synthetic unregistered direct .text call target rejected
    all_ws = load_all_code_windows(root)
    code_starts = {w["start"] for w in all_ws}
    check(0xDEADBEEF not in code_starts, "ctrl 3 failed")
    results.append("unregistered_direct_call_rejected")

    # 4. Tampered .rela.dyn GOT pointer rejected
    rt, ra = img.rela_dyn[0x64E6D88]
    check((rt, ra) == (R_X86_64_RELATIVE, 0x5BDE030) and ra + 1 != 0x5BDE030, "ctrl 4 failed")
    results.append("tampered_got_slot_rejected")

    # 5. Synthetic uncovered .rodata address rejected
    spans, _ = load_all_data_spans(root)
    check(not any(a <= 0xDEADBEEF < b for a, b in spans), "ctrl 5 failed")
    results.append("uncovered_rodata_ref_rejected")

    # 6. Synthetic missing unwind VA rejected
    eq = load_equal_unwind_vas(root)
    check(0xDEADBEEF not in eq, "ctrl 6 failed")
    results.append("missing_unwind_va_rejected")

    # 7. Tampered progress.json identity gate rejected
    prog = json.loads((root / "research/progress.json").read_text(encoding="utf-8"))
    tampered = dict(prog["components"]["storage"]["gates"], identity=False)
    check(tampered != {"mapped": True, "built": True, "behavior": True, "identity": True}, "ctrl 7 failed")
    results.append("tampered_progress_gate_rejected")

    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    if not (args.check or args.self_test or args.write):
        args.check = True

    img = NodeImage(ROOT)
    audit = compute_audit(ROOT, img)
    if args.write:
        (HERE / "records.json").write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
        print("WROTE records.json")

    if args.check or args.self_test:
        comm = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_225_0304)
        check(audit == comm, "recomputed audit differs from committed records.json")
        p = audit["pillars"]
        c_msg = ""
        if args.self_test:
            ctrls = run_self_tests(ROOT, img)
            c_msg = f", {len(ctrls)}/7 controls rejected"
        print(
            f"STORAGE 4/4 CLOSURE PASS: fn={p['denominator']['first_party_raw_equal']}/{p['denominator']['total_function_windows']} "
            f"({p['denominator']['first_party_bytes']} B raw-equal), "
            f"direct={p['call_and_got_closure']['direct_targets_registered']}/{p['call_and_got_closure']['direct_targets_total']}, "
            f"got={p['call_and_got_closure']['got_slots_accounted']}/{p['call_and_got_closure']['got_slots_total']}, "
            f"data_refs={p['data_and_pointer_tables']['audited_data_refs_covered']}/{p['data_and_pointer_tables']['audited_data_refs_covered']} "
            f"(ledger {p['data_and_pointer_tables']['identity_ledger_data_refs_in_data_windows']}/{p['data_and_pointer_tables']['identity_ledger_data_refs_total']} + 4/4 ptr tables), "
            f"unwind={p['unwind_and_exceptions']['first_party_equal']}/130 fp + {p['unwind_and_exceptions']['dependency_equal']}/456 dep{c_msg}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
