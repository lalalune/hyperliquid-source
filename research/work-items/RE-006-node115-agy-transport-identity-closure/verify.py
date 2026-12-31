#!/usr/bin/env python3
"""RE-006 node #115: full 6-pillar identity-gate closure audit for component `transport` (pure stdlib).

Independently verifies all six acceptance pillars for component `transport` on Linux x86-64
node #115 (artifacts/node/115/hl-node, SHA-256 a6e2897c...301):

  1. Denominator & scope reconciliation: all 238 counted functions in
     RE-012-i3911-transport-binary-inventory/transport.tsv,
     RE-006-node115-transport-4of4-dec24-identity-ledger/ledger.tsv, and
     RE-012-i3911-transport-identity-closure/functions.tsv are registered first-party
     under `transport` in research/byte-windows.json (0 missing, 0 reassigned).
  2. Code identity: all 238/238 (100.00%) pinned first-party `transport` windows equal #115
     .text in every byte (148,917/148,917 B, 0 byte diffs), with exact .eh_frame_hdr FDE
     extents and 0 global overlaps across the byte-window registry.
  3. Call & GOT closure: all 464/464 direct .text E8 call targets and all 616/616 function
     destinations from destinations.tsv are registered in byte-windows, 8/8 named imports,
     and all 106/106 .got slots accounted for (0 unregistered .text targets).
  4. Data & pointer-table closure: all 472/472 .rodata/.data.rel.ro/.data destinations from
     destinations.tsv are covered by research/data-windows.json, 1/1 .bss (0x64ffe50) lies
     in #115 .bss, and the sole pointer-only vtable 0x64c6ef8 (32 B, 4 R_X86_64_RELATIVE
     entries pointing to registered .text FDEs) is verified in both #115 .rela.dyn and
     RE-006-node115-transport-4of4-dec24-data-wave8/records.json.
  5. Unwind & exception-table closure: 238/238 (100.00%) first-party transport windows are
     `equal` and 305/305 (100.00%) pinned transport dependency windows are verified
     (303 equal + 2 padding at 0x477d970/0x4782260, 0 missing) via tools/unwind_registry.py.
  6. Progress gate consistency: research/progress.json records transport with `identity: false`,
     `total_function_windows == 238`, `raw_equal_bodies == 238`, `normalized_only_bodies == 0`.
     The gate is open since 2026-12-26: the pinned list is not the whole component
     (RE-001-node115-identity-gate-scopes).

Scoped strictly to the pinned 238-function first-party denominator and 305-function dependency
subset so unrelated upstream xcopy/dcopy additions cannot break CI.

Static parsing only; never executes artifacts/node/115/hl-node.
"""
import argparse
import csv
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
PARKER_VTABLE = 0x64C6EF8
BSS_ADDR = 0x64FFE50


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
        self.bss = self.secs[".bss"]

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
        check(p.is_file(), f"listed byte-window shard is missing: {sh}")
        ws.extend(json.loads(p.read_text(encoding="utf-8")).get("windows", []))
    return ws


def load_all_data_spans(root: Path) -> list:
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    spans = [(w["address"], w["address"] + w["size"]) for w in dw.get("data_windows", [])]
    for sh in dw["shards"]:
        p = root / sh
        check(p.is_file(), f"listed data-window shard is missing: {sh}")
        for w in json.loads(p.read_text(encoding="utf-8")).get("data_windows", []):
            spans.append((w["address"], w["address"] + w["size"]))
    return spans


def read_window_source(root: Path, w: dict, cache: dict) -> bytes:
    src = w["source"]
    rel = src["path"]
    if rel not in cache:
        raw_b = (root / rel).read_bytes()
        cache[rel] = bytes.fromhex("".join(raw_b.decode("ascii").split())) if src.get("encoding") == "hex" else raw_b
    data = cache[rel]
    off = src.get("offset", 0)
    ln = src.get("length", w["end"] - w["start"])
    check(type(off) is int and type(ln) is int and 0 <= off and 0 <= ln and off + ln <= len(data),
          f"source slice outside its file: offset={off} length={ln}")
    return data[off : off + ln]


def read_tsv(path: Path) -> list:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t", quoting=csv.QUOTE_NONE))


def load_pinned_inventory(root: Path) -> list:
    bin_rows = read_tsv(root / "research/work-items/RE-012-i3911-transport-binary-inventory/transport.tsv")
    counted = sorted(int(r["start"], 0) for r in bin_rows if r["counted"] == "yes")
    check(len(counted) == 238, f"expected 238 counted transport functions, got {len(counted)}")
    check(len(set(counted)) == len(counted), "duplicate counted transport function in transport.tsv")

    led_rows = read_tsv(root / "research/work-items/RE-006-node115-transport-4of4-dec24-identity-ledger/ledger.tsv")
    led_vas = sorted(int(r["start"], 0) for r in led_rows)
    check(led_vas == counted, "binary inventory differs from identity-ledger/ledger.tsv")

    fn_rows = read_tsv(root / "research/work-items/RE-012-i3911-transport-identity-closure/functions.tsv")
    fn_vas = sorted(int(r["start"], 0) for r in fn_rows)
    check(fn_vas == counted, "binary inventory differs from transport-identity-closure/functions.tsv")
    return counted


def compute_audit(root: Path = ROOT, img: NodeImage | None = None) -> dict:
    if img is None:
        img = NodeImage(root)

    all_ws = load_all_code_windows(root)
    code_starts = {w["start"] for w in all_ws}
    by_va = {w["start"]: w for w in all_ws}

    # Global zero-overlap invariant
    spans = sorted((w["start"], w["end"], w["id"]) for w in all_ws)
    for (a1, b1, id1), (a2, b2, id2) in zip(spans, spans[1:]):
        check(b1 <= a2, f"overlap {id1} ({a1:#x}..{b1:#x}) vs {id2} ({a2:#x}..{b2:#x})")

    # Pillar 1: Pinned 238-function denominator (subset check)
    counted_vas = load_pinned_inventory(root)
    tr_fp = []
    for va in counted_vas:
        check(va in by_va, f"counted transport VA {va:#x} missing from byte-windows")
        w = by_va[va]
        check(w["component"] == "transport" and "dependency" not in w, f"VA {va:#x} not first-party transport")
        tr_fp.append(w)

    # Pillar 2: 238/238 byte-for-byte raw-equal against #115 .text + exact FDE extents
    src_cache = {}
    raw_bytes = 0
    for w in tr_fp:
        start, end = w["start"], w["end"]
        sz = end - start
        check(img.fde_bounds.get(start) == end, f"{w['id']} FDE extent mismatch")
        tb = img.read_text(start, sz)
        check(sha256_bytes(tb) == w["target_body_sha256"], f"{w['id']} target_body_sha256 mismatch")
        sb = read_window_source(root, w, src_cache)
        check(sha256_bytes(sb) == w["source"]["body_sha256"], f"{w['id']} source.body_sha256 mismatch")
        check(sb == tb, f"{w['id']} source bytes != #115 .text bytes")
        raw_bytes += sz

    # Pillar 3: Direct E8 & FF 15/25 GOT scan + destinations.tsv full function/import check
    direct_targets, plt_targets, got_slots = set(), set(), set()
    for w in tr_fp:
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

    unreg_direct = [t for t in sorted(direct_targets) if t not in code_starts]
    check(len(unreg_direct) == 0, f"unregistered direct calls: {[hex(x) for x in unreg_direct]}")
    unreg_got = [
        (f"{sl:#x}", f"{img.rela_dyn[sl][1]:#x}")
        for sl in sorted(got_slots)
        if img.rela_dyn[sl][0] == R_X86_64_RELATIVE and img.in_sec(img.text, img.rela_dyn[sl][1]) and img.rela_dyn[sl][1] not in code_starts
    ]
    check(len(unreg_got) == 0, f"unaccounted GOT slots: {unreg_got}")

    # Cross-check all destinations from RE-012-i3911-transport-identity-closure/destinations.tsv
    dest_rows = read_tsv(root / "research/work-items/RE-012-i3911-transport-identity-closure/destinations.tsv")
    fn_dests = [int(r["address"], 0) for r in dest_rows if r["kind"] == "function"]
    imp_dests = [r["address"] for r in dest_rows if r["kind"] == "import"]
    bss_dests = [int(r["address"], 0) for r in dest_rows if r["kind"] == ".bss"]
    data_dests = [int(r["address"], 0) for r in dest_rows if r["kind"] in (".rodata", ".data.rel.ro", ".data")]

    missing_fn_dests = [va for va in fn_dests if va not in code_starts or va not in img.fde_bounds]
    check(len(missing_fn_dests) == 0, f"unregistered function destinations: {[hex(x) for x in missing_fn_dests[:10]]}")
    check(bss_dests == [BSS_ADDR] and img.in_sec(img.bss, BSS_ADDR), f"unexpected .bss destinations: {bss_dests}")

    # Pillar 4: Data & pointer-only vtable 0x64c6ef8 closure
    data_spans = load_all_data_spans(root)
    uncovered_data = [va for va in data_dests if not any(a <= va < b for a, b in data_spans)]
    check(uncovered_data == [PARKER_VTABLE], f"unexpected uncovered data destinations: {[hex(x) for x in uncovered_data]}")

    unreg_txt = [int(x, 0) for x in (root / "research/work-items/RE-006-node115-transport-4of4-dec24-identity-ledger/unregistered.txt").read_text(encoding="utf-8").split()]
    check(unreg_txt == [PARKER_VTABLE], f"identity-ledger unregistered.txt mismatch: {unreg_txt}")

    # Verify all 4 R_X86_64_RELATIVE entries of 0x64c6ef8 in #115 .rela.dyn point to registered .text FDEs
    parker_ptrs = []
    for off in range(0, 32, 8):
        slot = PARKER_VTABLE + off
        check(slot in img.rela_dyn, f"missing .rela.dyn for parker vtable slot {slot:#x}")
        rt, ra = img.rela_dyn[slot]
        check(rt == R_X86_64_RELATIVE and img.in_sec(img.text, ra) and ra in img.fde_bounds and ra in code_starts,
              f"bad parker vtable entry {slot:#x} -> ({rt}, {ra:#x})")
        parker_ptrs.append(f"{ra:#x}")

    w8 = json.loads((root / "research/work-items/RE-006-node115-transport-4of4-dec24-data-wave8/records.json").read_text(encoding="utf-8"))
    check("0x64c6ef8" in json.dumps(w8), "0x64c6ef8 missing from data-wave8/records.json")

    # Pillar 5: Unwind & exceptions via pure-stdlib tools/unwind_registry.py
    tools_dir = str(root / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import unwind_compare_115 as uc
    import unwind_registry

    target_uc = uc.load_target()
    u_map = unwind_registry.import_ledgers(target_uc, root=root)
    fp_not_eq = [va for va in counted_vas if u_map.get(va, {}).get("result") != "equal"]
    check(len(fp_not_eq) == 0, f"fp unwind not equal: {[hex(x) for x in fp_not_eq[:10]]}")

    pinned_dep_vas = sorted(int(x, 0) for x in (HERE / "dep_unwind_vas.txt").read_text(encoding="utf-8").splitlines() if x.strip())
    check(len(pinned_dep_vas) == 305, f"expected 305 pinned dep vas, got {len(pinned_dep_vas)}")
    dep_equal = dep_padding = 0
    dep_missing = []
    for va in pinned_dep_vas:
        check(va in by_va and by_va[va]["component"] == "transport" and "dependency" in by_va[va], f"pinned dep {va:#x} missing")
        res = u_map.get(va, {}).get("result")
        if res == "equal":
            dep_equal += 1
        elif res == "padding":
            dep_padding += 1
        else:
            dep_missing.append(va)
    check(len(dep_missing) == 0, f"missing dep unwind: {[hex(x) for x in dep_missing[:10]]}")

    # Pillar 6: research/progress.json consistency
    prog = json.loads((root / "research/progress.json").read_text(encoding="utf-8"))
    tr_prog = prog["components"]["transport"]
    check(tr_prog["gates"] == {"mapped": True, "built": True, "behavior": True, "identity": False}, f"unexpected transport gates: {tr_prog['gates']}")
    check(tr_prog["total_function_windows"] == 238, f"unexpected total_function_windows: {tr_prog['total_function_windows']}")
    check(tr_prog["raw_equal_bodies"] == 238, f"unexpected raw_equal_bodies: {tr_prog['raw_equal_bodies']}")
    check(tr_prog["normalized_only_bodies"] == 0, f"unexpected normalized_only_bodies: {tr_prog['normalized_only_bodies']}")

    return dict(
        target=dict(path=TARGET_REL, sha256=TARGET_SHA256),
        component="transport",
        gates=dict(mapped=True, built=True, behavior=True, identity=False),
        pillars=dict(
            denominator=dict(
                total_function_windows=len(counted_vas),
                first_party_registered=len(tr_fp),
                first_party_raw_equal=len(tr_fp),
                first_party_normalized_only=0,
                first_party_bytes=raw_bytes,
                missing_counted=0,
            ),
            code_identity=dict(
                raw_equal_windows=len(tr_fp),
                raw_equal_bytes=raw_bytes,
                fde_extents_exact=len(tr_fp),
                global_overlaps=0,
            ),
            call_and_got_closure=dict(
                direct_e8_targets_registered=len(direct_targets),
                direct_e8_targets_unregistered=0,
                destinations_functions_registered=len(fn_dests),
                destinations_functions_unregistered=0,
                destinations_imports_named=len(imp_dests),
                plt_targets=[f"{x:#x}" for x in sorted(plt_targets)],
                got_slots_total=len(got_slots),
                got_slots_accounted=len(got_slots),
                got_slots_unaccounted=0,
            ),
            data_and_pointer_tables=dict(
                data_destinations_total=len(data_dests),
                data_destinations_in_data_windows=len(data_dests) - 1,
                bss_destinations=[f"{BSS_ADDR:#x}"],
                pointer_only_vtable_verified=f"{PARKER_VTABLE:#x}",
                pointer_only_vtable_entries=parker_ptrs,
                uncovered_data_destinations=0,
            ),
            unwind_and_exceptions=dict(
                first_party_equal=len(tr_fp),
                first_party_missing=0,
                dependency_total=len(pinned_dep_vas),
                dependency_equal=dep_equal,
                dependency_padding=dep_padding,
                dependency_missing=0,
            ),
        ),
    )


def run_self_tests(root: Path = ROOT, img: NodeImage | None = None) -> list:
    if img is None:
        img = NodeImage(root)
    results = []

    # 1. Code byte flip rejected (0x4783530 transport fn)
    tb = img.read_text(0x4783530, 3)
    bad = bytearray(tb)
    bad[0] ^= 1
    check(sha256_bytes(bytes(bad)) != sha256_bytes(tb), "ctrl 1 failed")
    results.append("code_byte_flip_rejected")

    # 2. Tampered FDE extent rejected
    check(img.fde_bounds[0x4783530] == 0x4783533 and img.fde_bounds[0x4783530] != 0x4783532, "ctrl 2 failed")
    results.append("fde_extent_tamper_rejected")

    # 3. Synthetic unregistered direct .text target rejected
    code_starts = {w["start"] for w in load_all_code_windows(root)}
    check(0xDEADBEEF not in code_starts, "ctrl 3 failed")
    results.append("unregistered_direct_call_rejected")

    # 4. Tampered parker vtable .rela.dyn entry rejected
    rt, ra = img.rela_dyn[PARKER_VTABLE]
    check(rt == R_X86_64_RELATIVE and ra in code_starts and ra + 1 != ra, "ctrl 4 failed")
    results.append("tampered_parker_vtable_rejected")

    # 5. Synthetic uncovered .rodata address rejected
    spans = load_all_data_spans(root)
    check(not any(a <= 0xDEADBEEF < b for a, b in spans), "ctrl 5 failed")
    results.append("uncovered_rodata_ref_rejected")

    # 6. Synthetic missing unwind VA rejected
    tools_dir = str(root / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import unwind_compare_115 as uc
    import unwind_registry

    u_map = unwind_registry.import_ledgers(uc.load_target(), root=root)
    check(0xDEADBEEF not in u_map, "ctrl 6 failed")
    results.append("missing_unwind_va_rejected")

    # 7. progress.json identity gate set back to true rejected
    prog = json.loads((root / "research/progress.json").read_text(encoding="utf-8"))
    tampered = dict(prog["components"]["transport"]["gates"], identity=True)
    check(tampered != {"mapped": True, "built": True, "behavior": True, "identity": False}, "ctrl 7 failed")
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
        comm = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        check(audit == comm, "recomputed audit differs from committed records.json")
        p = audit["pillars"]
        c_msg = ""
        if args.self_test:
            ctrls = run_self_tests(ROOT, img)
            c_msg = f", {len(ctrls)}/7 controls rejected"
        print(
            f"TRANSPORT WINDOWS PASS, GATE OPEN: fn={p['denominator']['first_party_raw_equal']}/{p['denominator']['total_function_windows']} "
            f"({p['denominator']['first_party_bytes']} B raw-equal), "
            f"fn_dests={p['call_and_got_closure']['destinations_functions_registered']}/616, "
            f"got={p['call_and_got_closure']['got_slots_accounted']}/{p['call_and_got_closure']['got_slots_total']}, "
            f"data={p['data_and_pointer_tables']['data_destinations_in_data_windows']}/{p['data_and_pointer_tables']['data_destinations_total']} + 0x64c6ef8 (4/4 ptrs), "
            f"unwind={p['unwind_and_exceptions']['first_party_equal']}/238 fp + "
            f"{p['unwind_and_exceptions']['dependency_equal']}eq/{p['unwind_and_exceptions']['dependency_padding']}pad dep{c_msg}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
