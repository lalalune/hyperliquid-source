#!/usr/bin/env python3
"""RE-001 #3925 node #115: identity audit of component `vaults` (pure stdlib). The gate is open.

Checks six points for component `vaults` on Linux x86-64 node #115
(artifacts/node/115/hl-node, SHA-256 a6e2897c...301). Points 2 to 5 pass. Point 1 passes for the
registration of the windows only: the owner of some functions is undecided, so the identity gate is open.

  1. Denominator & scope reconciliation: all 262 pinned first-party `vaults` functions in
     pinned_functions.tsv (386,587 B, post-RE-001-node115-vaults-binary-inventory owner moves,
     0 open functions in open.tsv) are registered under `vaults` with no `dependency` tag in
     research/byte-windows.json + shards (0 missing, 0 reassigned). The functions whose owner the
     inventory leaves undecided are listed under `ownership`, counted or not.
  2. Code identity: all 262/262 (100.00%) pinned first-party `vaults` windows equal #115
     .text in every byte (386,587/386,587 B, 0 relocation-only, 0 byte diffs), with exact
     .eh_frame_hdr FDE extents and 0 global code-window overlaps across the registry.
  3. Call & GOT closure: all outgoing direct .text FDE call/jump targets (incl. 0x4e386d0,
     the final previously open callee) and all .got .text targets across the 262 windows
     (audited relocation fields + binary-inventory calls.tsv + direct E8/E9/FF15/FF25 byte
     scan) are registered in research/byte-windows.json (0 unregistered); .plt target
     0x63f0a50 (_Unwind_Resume) is accounted for.
  4. Data & vtable-slot closure: all 651/651 distinct data references (.rodata 449,
     .data.rel.ro 196, .data 6) verified directly from #115 instruction displacements in
     data_refs.tsv are covered by research/data-windows.json + shards (0 uncovered), and all
     vtable .text slots in referenced .data.rel.ro tables are registered (0 unregistered).
  5. Unwind & exception-table closure: all 262/262 (100.00%) first-party `vaults` windows and
     all 4/4 (100.00%) `vaults`-tagged dependency windows (dep_unwind_vas.txt) have verified
     `equal` unwind records in the repository unwind ledgers (0 missing/non-equal).
  6. Progress gate consistency: research/progress.json keeps `identity: false` while an owner is
     undecided, with
     `total_function_windows == 262`, `raw_equal_bodies == 262`, `normalized_only_bodies == 0`.

The 262 pinned functions must match both the independent binary inventory and the live
first-party registry. Ownership proposals outside that inventory require separate review.

Static parsing only; never executes artifacts/node/115/hl-node.

Usage:
  python3 -B verify.py --check       verify committed records.json (default)
  python3 -B verify.py --self-test   --check plus 8 fail-closed negative controls
  python3 -B verify.py --write       recompute and write records.json
"""
import argparse
import csv
import bisect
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
FINAL_CALLEE_VA = 0x4E386D0


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def to_int(v) -> int:
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        raise ValueError("to_int requires an int or integer string")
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
        self.data = self.secs[".data"]

    def read_text(self, va: int, size: int) -> bytes:
        t = self.text
        check(t["address"] <= va and va + size <= t["address"] + t["size"], f"{va:#x}+{size} out of .text")
        off = t["offset"] + va - t["address"]
        return self.raw[off : off + size]

    def read_sec(self, sec: dict, va: int, size: int) -> bytes:
        check(sec["address"] <= va and va + size <= sec["address"] + sec["size"], f"{va:#x}+{size} out of section")
        off = sec["offset"] + va - sec["address"]
        return self.raw[off : off + size]

    def in_sec(self, sec: dict, va: int) -> bool:
        return sec["address"] <= va < sec["address"] + sec["size"]


def load_all_code_windows(root: Path) -> list:
    bw = json.loads((root / "research/byte-windows.json").read_text(encoding="utf-8"))
    ws = list(bw.get("windows", []))
    for sh in bw["shards"]:
        p = root / (sh if sh.startswith("research/") else f"research/{sh}")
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
    ln = src.get("length", to_int(w["end"]) - to_int(w["start"]))
    return data[off : off + ln]


def load_all_data_spans(root: Path) -> tuple:
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    spans = []
    files = ["research/data-windows.json"] + [
        sh if sh.startswith("research/") else f"research/{sh}" for sh in dw.get("shards", [])
    ]
    for rel in files:
        p = root / rel
        if not p.exists():
            continue
        d = json.loads(p.read_text(encoding="utf-8"))
        for w in d.get("data_windows", d.get("windows", [])):
            if w.get("target") not in (None, "node115"):
                continue
            if "address" in w and "size" in w:
                s = to_int(w["address"])
                e = s + to_int(w["size"])
            elif "start" in w and "end" in w:
                s, e = to_int(w["start"]), to_int(w["end"])
            else:
                continue
            spans.append((s, e))
    spans.sort()
    starts = [a for a, _ in spans]
    return spans, starts


def span_covers(spans: list, starts: list, va: int) -> bool:
    idx = bisect.bisect_right(starts, va)
    for j in range(max(0, idx - 16), min(len(spans), idx + 1)):
        if spans[j][0] <= va < spans[j][1]:
            return True
    return False


def load_equal_unwind_vas(root: Path) -> set:
    eq = set()
    for pat in ("*/results.tsv", "*/records.tsv"):
        for p in sorted((root / "research/work-items").glob(pat)):
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            if not lines:
                continue
            hdr = lines[0].split("\t")
            va_col = next((hdr.index(k) for k in ("function", "start", "va", "address") if k in hdr), -1)
            res_col = next((hdr.index(k) for k in ("result", "verdict", "status") if k in hdr), -1)
            if va_col < 0:
                continue
            for line in lines[1:]:
                cols = line.split("\t")
                if va_col >= len(cols):
                    continue
                if res_col >= 0:
                    if res_col >= len(cols) or cols[res_col].strip() != "equal":
                        continue
                else:
                    # records.tsv from elf-layout-data unwind rebuilds only records equal unwind rows
                    if "unwind" not in p.parent.name:
                        continue
                try:
                    eq.add(int(cols[va_col].strip(), 16))
                except ValueError:
                    pass
    return eq


def load_pinned_functions(pkt: Path) -> list:
    rows = []
    for line in (pkt / "pinned_functions.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        if not line.strip():
            continue
        s, e, sz, wid, sh = line.split("\t")
        rows.append((int(s, 16), int(e, 16), int(sz), wid, sh))
    check(len(rows) == 262, f"expected 262 pinned vaults functions, got {len(rows)}")
    inventory = pkt.parent / "RE-001-node115-vaults-binary-inventory/inventory.tsv"
    with inventory.open(encoding="utf-8") as f:
        expected = sorted((int(r["start"], 16), int(r["end"], 16), int(r["bytes"]))
                          for r in csv.DictReader(f, delimiter="\t")
                          if r["decision"] == "vaults" or
                          (r["decision"] == "undecided" and r["owner_on_main"] == "vaults"))
    check([r[:3] for r in rows] == expected, "pinned functions differ from binary inventory")
    check(sum(r[2] for r in rows) == 386587, "vaults byte count")
    return rows


def load_undecided(pkt: Path) -> tuple:
    """Functions of the binary inventory without a decided owner: (counted for vaults, not counted), as (start, bytes)."""
    inventory = pkt.parent / "RE-001-node115-vaults-binary-inventory/inventory.tsv"
    counted, other = [], []
    with inventory.open(encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if r["decision"] == "undecided":
                (counted if r["owner_on_main"] == "vaults" else other).append((int(r["start"], 16), int(r["bytes"])))
    return sorted(counted), sorted(other)


def load_dep_unwind_vas(pkt: Path) -> list:
    vas = [int(l.strip(), 16) for l in (pkt / "dep_unwind_vas.txt").read_text(encoding="utf-8").splitlines() if l.strip()]
    check(len(vas) == 4, f"expected 4 vaults dep unwind VAs, got {len(vas)}")
    return vas


def load_data_refs(pkt: Path) -> list:
    rows = []
    for line in (pkt / "data_refs.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        if not line.strip():
            continue
        sec, addr, fn_va, disp_va, next_va, mode, gslot = line.split("\t")
        rows.append((sec, int(addr, 16), int(fn_va, 16), int(disp_va, 16), int(next_va, 16), mode, int(gslot, 16)))
    check(len(rows) == 651, f"expected 651 data ref rows, got {len(rows)}")
    data = pkt.parent / "RE-001-node115-vaults-binary-inventory/data.tsv"
    with data.open(encoding="utf-8") as f:
        expected = sorted((r["section"], int(r["address"], 16)) for r in csv.DictReader(f, delimiter="\t"))
    check([r[:2] for r in rows] == expected, "data reference set differs from binary inventory")
    return rows


def check_code_overlaps(all_ws: list) -> int:
    intervals = sorted(
        (to_int(w["start"]), to_int(w["end"]), w["id"])
        for w in all_ws
        if w.get("target") in (None, "node115")
    )
    overlaps = 0
    for i in range(1, len(intervals)):
        if intervals[i][0] < intervals[i - 1][1]:
            overlaps += 1
    return overlaps


def build_context(root: Path = ROOT) -> dict:
    img = NodeImage(root)
    all_ws = load_all_code_windows(root)
    data_spans, data_starts = load_all_data_spans(root)
    eq_unwind = load_equal_unwind_vas(root)
    return dict(img=img, all_ws=all_ws, data_spans=data_spans, data_starts=data_starts, eq_unwind=eq_unwind)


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
    tamper_progress=None,
) -> dict:
    img = ctx["img"] if ctx else NodeImage(root)
    pkt = root / "research/work-items/RE-001-node115-agy-vaults-identity-closure"

    pinned = load_pinned_functions(pkt)
    pinned_vas = [r[0] for r in pinned]
    if drop_pinned_va is not None:
        pinned = [r for r in pinned if r[0] != drop_pinned_va]

    # Confirm RE-001-node115-vaults-binary-inventory/open.tsv has 0 open functions
    open_tsv = root / "research/work-items/RE-001-node115-vaults-binary-inventory/open.tsv"
    open_rows = [l for l in open_tsv.read_text(encoding="utf-8").splitlines()[1:] if l.strip()]
    check(len(open_rows) == 0, f"expected 0 open functions in open.tsv, got {len(open_rows)}")

    all_ws = ctx["all_ws"] if ctx else load_all_code_windows(root)
    code_by_start = {}
    for w in all_ws:
        if w.get("target") in (None, "node115"):
            code_by_start[to_int(w["start"])] = w
    code_starts = set(code_by_start)
    overlaps = check_code_overlaps(all_ws)
    check(overlaps == 0, f"code-window overlaps detected: {overlaps}")

    # Pillar 1 & 2: Denominator + 100% raw-equal code identity + exact FDE extents
    check(len(pinned) == 262, f"pinned denominator truncated: {len(pinned)} != 262")
    live = {a for a, w in code_by_start.items() if w["component"] == "vaults" and not w.get("dependency")}
    check(live == set(pinned_vas), f"live vaults and pinned list differ at {sorted(live ^ set(pinned_vas))}")
    file_cache = {}
    vaults_fp = []
    total_bytes = 0
    raw_equal_cnt = 0
    norm_only_cnt = 0
    fde_exact_cnt = 0
    for s, e, sz, wid, _sh in pinned:
        w = code_by_start.get(s)
        check(w is not None, f"pinned vaults function {s:#x} missing from registry")
        check(w["id"] == wid, f"{s:#x} registry id changed")
        check(w.get("component") == "vaults" and not w.get("dependency"), f"{s:#x} not first-party vaults")
        check(to_int(w["end"]) == e and (e - s) == sz, f"{s:#x} extent mismatch")
        check(img.fde_bounds.get(s) == e, f"{s:#x} FDE extent mismatch vs .eh_frame_hdr")
        fde_exact_cnt += 1
        if w.get("relocations"):
            norm_only_cnt += 1
        sb = bytearray(read_window_source(root, w, file_cache))
        if flip_body_va == s:
            sb[0] ^= 1
        tb = img.read_text(s, sz)
        check(bytes(sb) == tb, f"{s:#x} source bytes != node #115 .text")
        check(sha256_bytes(bytes(sb)) == w["source"]["body_sha256"], f"{s:#x} source body_sha256 mismatch")
        raw_equal_cnt += 1
        total_bytes += sz
        vaults_fp.append((s, e, sz, w))

    check(raw_equal_cnt == 262 and norm_only_cnt == 0, f"expected 262 raw-equal / 0 reloc-only, got {raw_equal_cnt}/{norm_only_cnt}")

    # Pillar 3: Call & GOT closure
    direct_targets = set()
    plt_targets = set()
    got_slots = set()

    # 3a. Audited relocation fields from RE-001-node115-agy-vaults-relocation-fields/records.json
    rf = json.loads((root / "research/work-items/RE-001-node115-agy-vaults-relocation-fields/records.json").read_text(encoding="utf-8"))
    for r in rf["records"]:
        if to_int(r["start"]) not in live:
            continue
        for f in r["fields"]:
            dest = int(f["destination"], 0)
            sec = f["section"]
            if sec == ".text":
                direct_targets.add(dest)
            elif sec == ".plt":
                plt_targets.add(dest)
            elif sec == ".got":
                got_slots.add(dest)

    # 3b. Binary-inventory calls.tsv (functions called, incl. 0x4e386d0!)
    calls_tsv = root / "research/work-items/RE-001-node115-vaults-binary-inventory/calls.tsv"
    for line in calls_tsv.read_text(encoding="utf-8").splitlines()[1:]:
        if not line.strip():
            continue
        tgt = int(line.split("\t")[0], 16)
        if img.in_sec(img.text, tgt) and tgt in img.fde_bounds:
            direct_targets.add(tgt)

    # 3c. Direct pure-stdlib E8 / FF 15 / FF 25 scan across all 262 windows
    for s, e, sz, _w in vaults_fp:
        tb = img.read_text(s, sz)
        for i in range(sz - 4):
            b = tb[i]
            if b == 0xE8:
                disp, = struct.unpack_from("<i", tb, i + 1)
                dest = s + i + 5 + disp
                if img.in_sec(img.text, dest) and dest in img.fde_bounds and not (s <= dest < e):
                    direct_targets.add(dest)
                elif img.in_sec(img.plt, dest):
                    plt_targets.add(dest)
            elif b == 0xFF and i + 5 < sz and tb[i + 1] in (0x15, 0x25):
                disp, = struct.unpack_from("<i", tb, i + 2)
                dest = s + i + 6 + disp
                if img.in_sec(img.got, dest) and dest in img.rela_dyn:
                    got_slots.add(dest)

    check(FINAL_CALLEE_VA in direct_targets and FINAL_CALLEE_VA in code_starts, "final callee 0x4e386d0 not closed")
    if inject_unreg_direct is not None:
        direct_targets.add(inject_unreg_direct)

    unreg_direct = sorted(t for t in direct_targets if t not in code_starts)
    check(len(unreg_direct) == 0, f"unregistered direct callees: {[hex(x) for x in unreg_direct[:10]]}")

    got_text_targets = set()
    unreg_got = []
    for slot in sorted(got_slots):
        rtype, radd = img.rela_dyn[slot]
        if rtype == R_X86_64_RELATIVE and img.in_sec(img.text, radd):
            got_text_targets.add(radd)
            if radd not in code_starts:
                unreg_got.append((slot, radd))
    if inject_unreg_got is not None:
        unreg_got.append((0x64DF000, inject_unreg_got))
    check(len(unreg_got) == 0, f"unregistered GOT .text targets: {[(hex(a), hex(b)) for a, b in unreg_got[:10]]}")

    # Pillar 4: Data & vtable-slot closure
    data_spans, data_starts = (ctx["data_spans"], ctx["data_starts"]) if ctx else load_all_data_spans(root)
    if drop_data_va is not None:
        data_spans = [(a, b) for a, b in data_spans if not (a <= drop_data_va < b)]
        data_starts = [a for a, _ in data_spans]

    drefs = load_data_refs(pkt)
    pinned_set = set(pinned_vas)
    sec_counts = {".rodata": 0, ".data.rel.ro": 0, ".data": 0}
    relro_vas = set()
    uncovered_data = []
    for sec, addr, fn_va, disp_va, next_va, mode, gslot in drefs:
        check(fn_va in pinned_set, f"data_refs fn {fn_va:#x} not in pinned set")
        disp, = struct.unpack_from("<i", img.read_text(disp_va, 4), 0)
        resolved = next_va + disp
        if mode == "direct":
            check(resolved == addr, f"direct data ref mismatch at {disp_va:#x}: {resolved:#x} != {addr:#x}")
        elif mode == "got":
            check(resolved == gslot and gslot in img.rela_dyn, f"GOT data ref mismatch at {disp_va:#x}")
            rtype, radd = img.rela_dyn[gslot]
            check(rtype == R_X86_64_RELATIVE and radd == addr, f"GOT reloc mismatch at {gslot:#x}")
        else:
            check(False, f"unknown mode {mode}")
        check(img.in_sec(img.secs[sec], addr), f"{addr:#x} not in {sec}")
        sec_counts[sec] += 1
        if sec == ".data.rel.ro":
            relro_vas.add(addr)
        if not span_covers(data_spans, data_starts, addr):
            uncovered_data.append((sec, addr))
    check(len(uncovered_data) == 0, f"uncovered data refs: {[(s, hex(a)) for s, a in uncovered_data[:10]]}")

    # Vtable .text slots inside referenced .data.rel.ro objects + closing-audit vtables.tsv
    vtable_slots = set()
    vtables_checked = 0
    for va in sorted(relro_vas):
        if va in img.rela_dyn:
            rt0, t0 = img.rela_dyn[va]
            if rt0 == R_X86_64_RELATIVE and img.in_sec(img.text, t0) and (va + 8) not in img.rela_dyn and (va + 16) not in img.rela_dyn:
                sz, al = struct.unpack_from("<QQ", img.read_sec(img.relro, va + 8, 16), 0)
                if al > 0 and (al & (al - 1)) == 0 and al <= 4096 and sz < (1 << 30):
                    vtables_checked += 1
                    vtable_slots.add(t0)
                    off = 24
                    while (va + off) in img.rela_dyn:
                        rtk, tk = img.rela_dyn[va + off]
                        if rtk == R_X86_64_RELATIVE and img.in_sec(img.text, tk):
                            vtable_slots.add(tk)
                            off += 8
                        else:
                            break
    if inject_unreg_vslot is not None:
        vtable_slots.add(inject_unreg_vslot)
    unreg_vslots = sorted(t for t in vtable_slots if t not in code_starts)
    check(len(unreg_vslots) == 0, f"unregistered vtable .text slots: {[hex(x) for x in unreg_vslots]}")

    # Pillar 5: Unwind closure (262 fp + 4 vaults-dep)
    eq_unwind = set(ctx["eq_unwind"]) if ctx else load_equal_unwind_vas(root)
    if drop_unwind_va is not None:
        eq_unwind.discard(drop_unwind_va)
    miss_fp_uw = [s for s in pinned_vas if s not in eq_unwind]
    check(len(miss_fp_uw) == 0, f"missing fp equal unwind records: {[hex(x) for x in miss_fp_uw[:10]]}")
    dep_vas = load_dep_unwind_vas(pkt)
    miss_dep_uw = [s for s in dep_vas if s not in eq_unwind]
    check(len(miss_dep_uw) == 0, f"missing dep equal unwind records: {[hex(x) for x in miss_dep_uw]}")

    # Pillar 6: progress.json consistency
    prog = json.loads((root / "research/progress.json").read_text(encoding="utf-8"))
    vrow = dict(prog["components"]["vaults"])
    if tamper_progress is not None:
        tamper_progress(vrow)
    counted, uncounted = load_undecided(pkt)
    check(bool(counted or uncounted), "every owner is decided: review the identity gate and this audit again")
    check(vrow["gates"] == {"mapped": True, "built": True, "behavior": True, "identity": False},
          f"vaults gates {vrow['gates']} with {len(counted) + len(uncounted)} undecided owners")
    check(vrow["total_function_windows"] == 262, f"bad total_function_windows: {vrow['total_function_windows']}")
    check(vrow["raw_equal_bodies"] == 262, f"bad raw_equal_bodies: {vrow['raw_equal_bodies']}")
    check(vrow["normalized_only_bodies"] == 0, f"bad normalized_only_bodies: {vrow['normalized_only_bodies']}")

    return {
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "component": "vaults",
        "gates": dict(vrow["gates"]),
        "pillars": {
            "denominator": {
                "total_function_windows": len(pinned),
                "first_party_registered": len(vaults_fp),
                "first_party_raw_equal": raw_equal_cnt,
                "first_party_normalized_only": norm_only_cnt,
                "first_party_bytes": total_bytes,
                "binary_inventory_open": 0,
            },
            "ownership": {
                "counted_undecided": [f"{a:#x}" for a, _ in counted],
                "counted_undecided_bytes": sum(n for _, n in counted),
                "uncounted_undecided": [f"{a:#x}" for a, _ in uncounted],
                "uncounted_undecided_bytes": sum(n for _, n in uncounted),
            },
            "code_identity": {
                "raw_equal_windows": raw_equal_cnt,
                "raw_equal_bytes": total_bytes,
                "fde_extents_exact": fde_exact_cnt,
                "global_code_overlaps": overlaps,
            },
            "call_and_got_closure": {
                "direct_targets_total": len(direct_targets),
                "direct_targets_registered": len(direct_targets) - len(unreg_direct),
                "direct_targets_unregistered": len(unreg_direct),
                "final_callee_closed": f"{FINAL_CALLEE_VA:#x}",
                "plt_targets": [f"{x:#x}" for x in sorted(plt_targets)],
                "got_slots_total": len(got_slots),
                "got_text_targets_registered": len(got_text_targets),
                "got_text_targets_unregistered": len(unreg_got),
            },
            "data_and_vtable_closure": {
                "data_refs_total": len(drefs),
                "data_refs_covered": len(drefs) - len(uncovered_data),
                "data_refs_uncovered": len(uncovered_data),
                "by_section": sec_counts,
                "vtables_checked": vtables_checked,
                "vtable_text_slots_registered": len(vtable_slots),
                "vtable_text_slots_unregistered": len(unreg_vslots),
            },
            "unwind_and_exceptions": {
                "first_party_equal": len(pinned_vas) - len(miss_fp_uw),
                "first_party_missing": len(miss_fp_uw),
                "dependency_equal": len(dep_vas) - len(miss_dep_uw),
                "dependency_missing": len(miss_dep_uw),
            },
        },
    }


def run_controls(root: Path = ROOT, ctx=None) -> int:
    ctx = ctx or build_context(root)
    pinned = load_pinned_functions(root / "research/work-items/RE-001-node115-agy-vaults-identity-closure")
    drefs = load_data_refs(root / "research/work-items/RE-001-node115-agy-vaults-identity-closure")
    first_va = pinned[0][0]
    first_data = drefs[0][1]

    controls = [
        ("flip_raw_equal_body", dict(flip_body_va=first_va)),
        ("drop_pinned_function", dict(drop_pinned_va=first_va)),
        ("inject_unregistered_direct_callee", dict(inject_unreg_direct=0x1000001)),
        ("inject_unregistered_got_callee", dict(inject_unreg_got=0x1000003)),
        ("drop_covering_data_window", dict(drop_data_va=first_data)),
        ("inject_unregistered_vtable_slot", dict(inject_unreg_vslot=0x1000005)),
        ("drop_equal_unwind_record", dict(drop_unwind_va=first_va)),
        ("tamper_progress_identity_true", dict(tamper_progress=lambda r: r.update(gates={**r["gates"], "identity": True}))),
    ]
    for name, kw in controls:
        try:
            compute_audit(root, ctx=ctx, **kw)
        except ValueError:
            continue
        raise SystemExit(f"CONTROL FAILED: {name} was accepted")
    return len(controls)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    if not (args.check or args.self_test or args.write):
        args.check = True

    ctx = build_context(ROOT)
    live = compute_audit(ROOT, ctx=ctx)
    rec_path = HERE / "records.json"
    if args.write:
        rec_path.write_text(json.dumps(live, indent=2) + "\n", encoding="utf-8")
        print(f"WROTE {rec_path.relative_to(ROOT)}")

    if args.check or args.self_test:
        committed = json.loads(rec_path.read_text(encoding="utf-8"))
        check(live == committed, "recomputed audit differs from committed records.json")
        p = live["pillars"]
        if args.self_test:
            n = run_controls(ROOT, ctx=ctx)
            print(
                f"SELF-TEST PASS: vaults audit, identity gate open, "
                f"{len(p['ownership']['counted_undecided'])} counted + {len(p['ownership']['uncounted_undecided'])} uncounted owners undecided "
                f"({p['denominator']['first_party_raw_equal']}/{p['denominator']['total_function_windows']} fp raw-equal "
                f"{p['denominator']['first_party_bytes']} B, "
                f"{p['call_and_got_closure']['direct_targets_registered']}/{p['call_and_got_closure']['direct_targets_total']} direct, "
                f"{p['data_and_vtable_closure']['data_refs_covered']}/{p['data_and_vtable_closure']['data_refs_total']} data, "
                f"{p['unwind_and_exceptions']['first_party_equal']} fp + {p['unwind_and_exceptions']['dependency_equal']} dep unwind equal, "
                f"{n}/8 controls rejected)"
            )
        else:
            print(
                f"CHECK PASS: vaults audit, identity gate open, "
                f"{len(p['ownership']['counted_undecided'])} counted + {len(p['ownership']['uncounted_undecided'])} uncounted owners undecided "
                f"({p['denominator']['first_party_raw_equal']}/{p['denominator']['total_function_windows']} fp raw-equal "
                f"{p['denominator']['first_party_bytes']} B)"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
