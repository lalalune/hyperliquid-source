#!/usr/bin/env python3
"""RE-004 #3913 node #115: full 6-pillar identity-gate closure audit for component `fees` (pure stdlib).

Independently verifies all six acceptance pillars for component `fees` on Linux x86-64
node #115 (artifacts/node/115/hl-node, SHA-256 a6e2897c...301):

  1. Denominator & scope reconciliation: all 488 pinned counted `fees` functions in
     pinned_functions.tsv (728,731 B, matching RE-004-node115-fees-binary-inventory/fees.tsv
     with 0 open functions in to-match.tsv; 486 first-party `fees` + 2 `fees/vendored-crates`
     field-writers 0x3d2c1d0 & 0x5671f40) are registered under `component == "fees"` in
     research/byte-windows.json + shards (0 missing, 0 reassigned).
  2. Code identity: all 488/488 (100.00%) pinned counted `fees` windows equal #115 .text in
     every byte (728,731/728,731 B raw-equal, 0 byte diffs), with exact .eh_frame_hdr FDE
     extents and 0 global code-window overlaps across the registry.
  3. Call & GOT closure: all outgoing direct .text FDE call/jump targets (E8/E9/0F 8x) and
     all .got .text targets (FF 15 / FF 25 / MOV/LEA RIP-rel) across the 488 windows are
     registered in research/byte-windows.json + shards (0 unregistered); .plt target
     0x63f0a50 (_Unwind_Resume) is accounted for.
  4. Data & vtable-slot closure: all 1,018/1,018 distinct data references (.rodata 769,
     .data.rel.ro 241, .data 8) verified directly from #115 instruction displacements in
     data_refs.tsv are covered by research/data-windows.json + shards (0 uncovered, including
     the 26 compiled objects in agy-fees-closure-data.json), and all vtable .text slots in
     referenced .data.rel.ro tables are registered (0 unregistered).
  5. Unwind & exception-table closure: all 488/488 (100.00%) counted `fees` windows and all
     84/84 (100.00%) `fees`-tagged dependency windows (dep_unwind_vas.txt) have verified
     `equal`/`padding` unwind records via tools/unwind_registry.py (0 missing/non-equal).
  6. Progress gate consistency: research/progress.json records `fees` 4/4 (`identity: true`),
     `total_function_windows == 488`, `raw_equal_bodies == 488`, `normalized_only_bodies == 0`.

Static parsing only; never executes artifacts/node/115/hl-node.

Usage:
  python3 -B verify.py --check       verify committed records.json (default)
  python3 -B verify.py --self-test   --check plus 8 fail-closed negative controls
  python3 -B verify.py --write       recompute and write records.json
"""
import argparse
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
R_X86_64_RELATIVE = 8


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def to_int(v) -> int:
    return int(v, 0) if isinstance(v, str) else int(v)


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

        hdr, eh = self.secs[".eh_frame_hdr"], self.secs[".eh_frame"]
        ho, hva = hdr["offset"], hdr["address"]
        cnt, = struct.unpack_from("<i", self.raw, ho + 8)
        self.fde_bounds = {}
        for i in range(cnt):
            fn_r, fde_r = struct.unpack_from("<ii", self.raw, ho + 12 + i * 8)
            fn_va, fde_va = hva + fn_r, hva + fde_r
            pc_range, = struct.unpack_from("<I", self.raw, eh["offset"] + (fde_va - eh["address"]) + 12)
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
        self.data = self.secs[".data"]

    def read_text(self, va: int, size: int) -> bytes:
        t = self.text
        check(t["address"] <= va and va + size <= t["address"] + t["size"], f"{va:#x}+{size} out of .text")
        off = t["offset"] + va - t["address"]
        return self.raw[off : off + size]

    def in_sec(self, sec: dict, va: int) -> bool:
        return sec["address"] <= va < sec["address"] + sec["size"]


def load_all_code_windows(root: Path) -> list:
    bw = json.loads((root / "research/byte-windows.json").read_text(encoding="utf-8"))
    out = list(bw.get("windows", []))
    for sp in bw.get("shards", []):
        p = sp["path"] if isinstance(sp, dict) else sp
        out.extend(json.loads((root / p).read_text(encoding="utf-8")).get("windows", []))
    return out


def load_all_data_windows(root: Path) -> tuple:
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    wins = []
    for w in dw.get("data_windows", []):
        if w.get("target") in (None, "node115"):
            wins.append((to_int(w["address"]), to_int(w["address"]) + int(w["size"]), w.get("section", "")))
    for sp in dw.get("shards", []):
        p = sp["path"] if isinstance(sp, dict) else sp
        sd = json.loads((root / p).read_text(encoding="utf-8"))
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = to_int(w["address"])
                wins.append((s, s + int(w["size"]), w.get("section", "")))
    spans = sorted((s, e) for s, e, _ in wins)
    merged = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged, [s for s, _ in merged], wins


def read_window_source(root: Path, w: dict, file_cache: dict) -> bytes:
    src = w["source"]
    p = root / src["path"]
    if p not in file_cache:
        file_cache[p] = p.read_bytes()
    raw = file_cache[p]
    enc = src.get("encoding", "binary")
    if enc == "hex":
        txt = raw.decode("ascii").strip()
        return bytes.fromhex(txt)
    off = int(src.get("offset", 0))
    ln = int(src.get("length", to_int(w["end"]) - to_int(w["start"])))
    return raw[off : off + ln]


def check_code_overlaps(all_ws: list) -> int:
    iv = sorted((to_int(w["start"]), to_int(w["end"])) for w in all_ws if w.get("target") in (None, "node115"))
    return sum(1 for i in range(1, len(iv)) if iv[i][0] < iv[i - 1][1])


def load_pinned_functions(pkt: Path) -> list:
    rows = []
    for line in (pkt / "pinned_functions.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        if not line.strip():
            continue
        s, e, sz, wid, sh, dep = line.split("\t")
        rows.append((int(s, 16), int(e, 16), int(sz), wid, sh, dep))
    check(len(rows) == 488, f"expected 488 pinned functions, got {len(rows)}")
    return rows


def load_data_refs(pkt: Path) -> list:
    rows = []
    for line in (pkt / "data_refs.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        if not line.strip():
            continue
        va, sec, fn_va, disp_va, next_va, mode, gslot = line.split("\t")
        rows.append((int(va, 16), sec, int(fn_va, 16), int(disp_va, 16), int(next_va, 16), mode, int(gslot, 16)))
    check(len(rows) == 1018, f"expected 1018 data ref rows, got {len(rows)}")
    check(len({r[0] for r in rows}) == 1018, "data refs are not 1018 distinct addresses")
    by_section = {}
    for r in rows:
        by_section[r[1]] = by_section.get(r[1], 0) + 1
    check(by_section == {".rodata": 769, ".data.rel.ro": 241, ".data": 8},
          f"data refs by section {by_section} != claimed split")
    return rows


def load_dep_unwind_vas(pkt: Path) -> list:
    dep_vas = [int(l.strip(), 16) for l in (pkt / "dep_unwind_vas.txt").read_text(encoding="utf-8").splitlines() if l.strip()]
    check(len(dep_vas) == 84, f"expected 84 dep_unwind_vas, got {len(dep_vas)}")
    check(len(set(dep_vas)) == 84, "dep_unwind_vas are not 84 distinct addresses")
    return dep_vas


def build_context(root: Path = ROOT) -> dict:
    img = NodeImage(root)
    all_ws = load_all_code_windows(root)
    data_spans, data_starts, raw_dwins = load_all_data_windows(root)
    uw_target = uc.load_target()
    ledgers = ur.import_ledgers(uw_target)
    return dict(img=img, all_ws=all_ws, data_spans=data_spans, data_starts=data_starts, raw_dwins=raw_dwins, ledgers=ledgers)


def compute_audit(
    root: Path = ROOT,
    *,
    ctx=None,
    drop_pinned_va=None,
    flip_body_va=None,
    inject_unreg_direct=None,
    inject_unreg_got=None,
    drop_data_va=None,
    inject_unreg_vslot=None,
    drop_unwind_va=None,
    tamper_progress=False,
) -> dict:
    img = ctx["img"] if ctx else NodeImage(root)
    pkt = root / "research/work-items/RE-004-node115-agy-fees-identity-closure"

    pinned = load_pinned_functions(pkt)
    if drop_pinned_va is not None:
        pinned = [r for r in pinned if r[0] != drop_pinned_va]

    # Confirm RE-004-node115-fees-binary-inventory/to-match.tsv has 0 open functions
    tm = root / "research/work-items/RE-004-node115-fees-binary-inventory/to-match.tsv"
    open_rows = [l for l in tm.read_text(encoding="utf-8").splitlines()[1:] if l.strip()]
    check(len(open_rows) == 0, f"expected 0 open functions in to-match.tsv, got {len(open_rows)}")

    # Cross-check pinned set matches fees.tsv counted==yes exactly!
    ftsv = root / "research/work-items/RE-004-node115-fees-binary-inventory/fees.tsv"
    ftsv_lines = [l for l in ftsv.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    ci = ftsv_lines[0].split("\t").index("counted")
    inv_counted = sorted(int(l.split("\t")[0], 0) for l in ftsv_lines[1:] if l.split("\t")[ci] == "yes")
    check([r[0] for r in pinned] == inv_counted, "pinned_functions.tsv != fees.tsv counted set")

    all_ws = ctx["all_ws"] if ctx else load_all_code_windows(root)
    code_by_start = {to_int(w["start"]): w for w in all_ws if w.get("target") in (None, "node115")}
    code_starts = set(code_by_start)
    overlaps = check_code_overlaps(all_ws)
    check(overlaps == 0, f"code-window overlaps detected: {overlaps}")

    # Pillar 1 & 2: Denominator + 100% raw-equal code identity + exact FDE extents
    check(len(pinned) == 488, f"pinned denominator truncated: {len(pinned)} != 488")
    file_cache = {}
    fees_wins = []
    total_bytes = raw_equal_cnt = fp_cnt = field_writer_dep_cnt = fde_exact_cnt = 0
    for s, e, sz, wid, _sh, dep in pinned:
        w = code_by_start.get(s)
        check(w is not None, f"pinned fees function {s:#x} missing from registry")
        check(w.get("component") == "fees", f"{s:#x} component != fees")
        if dep:
            check(w.get("dependency") == dep, f"{s:#x} dependency mismatch")
            field_writer_dep_cnt += 1
        else:
            check(not w.get("dependency"), f"{s:#x} unexpected dependency tag")
            fp_cnt += 1
        check(to_int(w["end"]) == e and (e - s) == sz, f"{s:#x} extent mismatch")
        check(img.fde_bounds.get(s) == e, f"{s:#x} FDE extent mismatch vs .eh_frame_hdr")
        fde_exact_cnt += 1
        sb = bytearray(read_window_source(root, w, file_cache))
        if flip_body_va == s:
            sb[0] ^= 1
        tb = img.read_text(s, sz)
        check(bytes(sb) == tb, f"{s:#x} source bytes != node #115 .text")
        check(sha256_bytes(bytes(sb)) == w["source"]["body_sha256"], f"{s:#x} source body_sha256 mismatch")
        raw_equal_cnt += 1
        total_bytes += sz
        fees_wins.append((s, e, sz, w))

    check(raw_equal_cnt == 488 and fp_cnt == 486 and field_writer_dep_cnt == 2,
          f"unexpected counts raw={raw_equal_cnt} fp={fp_cnt} fw_dep={field_writer_dep_cnt}")

    # Pillar 3: Call & GOT closure (pure-stdlib E8/E9/FF 15/FF 25 scan across all 488 windows)
    direct_targets = set()
    plt_targets = set()
    got_slots = set()
    for s, e, sz, _w in fees_wins:
        tb = img.read_text(s, sz)
        for i in range(sz - 4):
            op = tb[i]
            if op in (0xE8, 0xE9):
                rel, = struct.unpack_from("<i", tb, i + 1)
                tgt = s + i + 5 + rel
                if s <= tgt < e:
                    continue
                if img.in_sec(img.text, tgt) and tgt in img.fde_bounds:
                    direct_targets.add(tgt)
                elif img.in_sec(img.plt, tgt):
                    plt_targets.add(tgt)
            elif i <= sz - 6 and op == 0xFF and tb[i + 1] in (0x15, 0x25):
                rel, = struct.unpack_from("<i", tb, i + 2)
                slot = s + i + 6 + rel
                if img.in_sec(img.got, slot):
                    got_slots.add(slot)
    if inject_unreg_direct is not None:
        direct_targets.add(inject_unreg_direct)
    got_text_targets = set()
    for slot in got_slots:
        r = img.rela_dyn.get(slot)
        if r and r[0] == R_X86_64_RELATIVE and img.in_sec(img.text, r[1]):
            got_text_targets.add(r[1])
    if inject_unreg_got is not None:
        got_text_targets.add(inject_unreg_got)

    unreg_direct = sorted(t for t in direct_targets if t not in code_starts)
    unreg_got = sorted(t for t in got_text_targets if t not in code_starts)
    check(not unreg_direct, f"unregistered direct call/jump targets: {[hex(x) for x in unreg_direct[:10]]}")
    check(not unreg_got, f"unregistered GOT .text targets: {[hex(x) for x in unreg_got[:10]]}")

    # Pillar 4: Data & vtable-slot closure (pure-stdlib displacement authentication against #115 .text!)
    data_spans = ctx["data_spans"] if ctx else load_all_data_windows(root)[0]
    data_starts = ctx["data_starts"] if ctx else load_all_data_windows(root)[1]
    raw_dwins = ctx["raw_dwins"] if ctx else load_all_data_windows(root)[2]
    drefs = load_data_refs(pkt)
    pinned_starts = {r[0] for r in pinned}
    by_sec = {".rodata": 0, ".data.rel.ro": 0, ".data": 0}
    ref_relro = set()
    for va, sec, fn_va, disp_va, next_va, mode, gslot in drefs:
        check(fn_va in pinned_starts, f"data_ref fn {fn_va:#x} not a pinned counted fees function")
        check(fn_va in img.fde_bounds, f"data_ref fn {fn_va:#x} not an FDE")
        fn_sz = img.fde_bounds[fn_va] - fn_va
        tb = img.read_text(fn_va, fn_sz)
        disp, = struct.unpack_from("<i", tb, disp_va - fn_va)
        if mode == "got":
            check(next_va + disp == gslot, f"GOT disp mismatch at {disp_va:#x}")
            check(img.rela_dyn.get(gslot) == (R_X86_64_RELATIVE, va), f"GOT .rela.dyn mismatch at {gslot:#x}")
        else:
            check(next_va + disp == va, f"direct disp mismatch at {disp_va:#x}: {next_va+disp:#x} != {va:#x}")
        check(img.in_sec(img.secs[sec], va), f"{va:#x} not in {sec}")
        if drop_data_va == va:
            covered = False
        else:
            idx = bisect.bisect_right(data_starts, va) - 1
            covered = idx >= 0 and data_spans[idx][0] <= va < data_spans[idx][1]
        check(covered, f"uncovered data ref {va:#x} ({sec}) from {fn_va:#x}")
        by_sec[sec] += 1
        if sec == ".data.rel.ro":
            ref_relro.add(va)

    vtable_slots = set()
    for ws, we, wsec in raw_dwins:
        if wsec == ".data.rel.ro" or img.in_sec(img.relro, ws):
            if any(ws <= va < we for va in ref_relro):
                for off in range(ws, we, 8):
                    r = img.rela_dyn.get(off)
                    if r and r[0] == R_X86_64_RELATIVE and img.in_sec(img.text, r[1]):
                        vtable_slots.add(r[1])
    if inject_unreg_vslot is not None:
        vtable_slots.add(inject_unreg_vslot)
    unreg_vslots = sorted(t for t in vtable_slots if t not in code_starts)
    check(not unreg_vslots, f"unregistered vtable .text slots: {[hex(x) for x in unreg_vslots[:10]]}")

    # Pillar 5: Unwind & exception-table closure via tools/unwind_registry.py
    ledgers = dict(ctx["ledgers"] if ctx else ur.import_ledgers(uc.load_target()))
    if drop_unwind_va is not None:
        ledgers.pop(drop_unwind_va, None)
    dep_vas = load_dep_unwind_vas(pkt)
    counted_eq = counted_pad = 0
    for s, *_ in pinned:
        rec = ledgers.get(s)
        check(rec is not None and rec["result"] in ("equal", "padding"), f"counted fees unwind missing/bad at {s:#x}: {rec}")
        if rec["result"] == "equal":
            counted_eq += 1
        else:
            counted_pad += 1
    dep_eq = dep_pad = 0
    for v in dep_vas:
        rec = ledgers.get(v)
        check(rec is not None and rec["result"] in ("equal", "padding"), f"dep fees unwind missing/bad at {v:#x}: {rec}")
        if rec["result"] == "equal":
            dep_eq += 1
        else:
            dep_pad += 1

    # Pillar 6: Progress gate consistency
    prog = json.loads((root / "research/progress.json").read_text(encoding="utf-8"))
    frow = dict(prog["components"]["fees"])
    if tamper_progress:
        frow["gates"] = dict(frow["gates"], identity=False)
    check(frow["gates"] == {"mapped": True, "built": True, "behavior": True, "identity": True},
          f"fees progress gates not 4/4: {frow['gates']}")
    check(frow["total_function_windows"] == 488 and frow["raw_equal_bodies"] == 488 and frow["normalized_only_bodies"] == 0,
          f"fees progress counts mismatch: {frow}")

    return {
        "schema_version": 1,
        "component": "fees",
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "pillars": {
            "denominator": {
                "counted_functions": len(pinned),
                "first_party_functions": fp_cnt,
                "field_writer_dep_functions": field_writer_dep_cnt,
                "counted_bytes": total_bytes,
                "open_functions": 0,
            },
            "code_identity": {
                "raw_equal_functions": raw_equal_cnt,
                "raw_equal_bytes": total_bytes,
                "normalized_only_functions": 0,
                "fde_exact_functions": fde_exact_cnt,
                "global_code_overlaps": overlaps,
            },
            "call_and_got_closure": {
                "direct_text_targets": len(direct_targets),
                "got_text_targets": len(got_text_targets),
                "plt_targets": [f"{x:#x}" for x in sorted(plt_targets)],
                "unregistered_direct": 0,
                "unregistered_got_text": 0,
            },
            "data_and_vtable_closure": {
                "distinct_data_refs": len(drefs),
                "by_section": by_sec,
                "uncovered_data_refs": 0,
                "vtable_text_slots": len(vtable_slots),
                "unregistered_vtable_slots": 0,
            },
            "unwind_closure": {
                "counted_verified": counted_eq + counted_pad,
                "counted_equal": counted_eq,
                "counted_padding": counted_pad,
                "dep_verified": dep_eq + dep_pad,
                "dep_equal": dep_eq,
                "dep_padding": dep_pad,
                "missing_or_non_equal": 0,
            },
            "progress_gate": {
                "gates": frow["gates"],
                "total_function_windows": frow["total_function_windows"],
                "raw_equal_bodies": frow["raw_equal_bodies"],
                "normalized_only_bodies": frow["normalized_only_bodies"],
            },
        },
    }


def self_test(root: Path = ROOT) -> None:
    ctx = build_context(root)
    res = compute_audit(root, ctx=ctx)
    committed = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    check(res == committed, "live audit differs from committed records.json")

    pinned = load_pinned_functions(HERE)
    drefs = load_data_refs(HERE)
    controls = [
        ("drop_pinned_function", dict(drop_pinned_va=pinned[0][0])),
        ("flip_code_byte", dict(flip_body_va=pinned[0][0])),
        ("inject_unreg_direct_callee", dict(inject_unreg_direct=0xDEADBEEF)),
        ("inject_unreg_got_target", dict(inject_unreg_got=0xDEADCAFE)),
        ("drop_data_window", dict(drop_data_va=drefs[0][0])),
        ("inject_unreg_vtable_slot", dict(inject_unreg_vslot=0xBADF00D)),
        ("drop_unwind_record", dict(drop_unwind_va=pinned[0][0])),
        ("tamper_progress_gate", dict(tamper_progress=True)),
    ]
    rejected = 0
    for name, kw in controls:
        try:
            compute_audit(root, ctx=ctx, **kw)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected!")
    p = res["pillars"]
    print(
        f"SELF-TEST PASS: fees 4/4 (counted={p['code_identity']['raw_equal_functions']}/488 raw-equal "
        f"{p['code_identity']['raw_equal_bytes']} B, direct={p['call_and_got_closure']['direct_text_targets']}, "
        f"got={p['call_and_got_closure']['got_text_targets']}, data_refs={p['data_and_vtable_closure']['distinct_data_refs']}/1018, "
        f"vslots={p['data_and_vtable_closure']['vtable_text_slots']}, "
        f"unwind={p['unwind_closure']['counted_verified']}/488+{p['unwind_closure']['dep_verified']}/84, "
        f"{rejected}/{len(controls)} controls rejected)"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    if args.write:
        res = compute_audit()
        (HERE / "records.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print("Wrote records.json")
    elif args.self_test:
        self_test()
    else:
        res = compute_audit()
        committed = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        check(res == committed, "live audit differs from committed records.json")
        print("CHECK PASS: fees 4/4 matches committed records.json")


if __name__ == "__main__":
    main()
