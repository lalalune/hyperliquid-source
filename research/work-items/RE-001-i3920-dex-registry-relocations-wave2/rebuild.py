#!/usr/bin/env python3
"""Zero-peeking relocation placement for RE-001-i3920-dex-registry-relocations-wave2 (Issue #3920).

Strictly disjoint from RE-001-i3920-dex-registry-relocations and
RE-001-i3920-dex-registry-serialize-relocations. Places relocations across
uncovered masked `dex-registry` windows using ONLY:
  1. 1-hit unique `.rodata` string `"struct Hip3ApprovedUserState"` and
     3-CGU-band monotonic `.rodata` `"tuple struct SubDeployers"` (matched solely
     by candidate `mov edx, <len>` immediate),
  2. Held-out non-`dex-registry` 3-CGU-band `RawVecInner::do_reserve_and_handle`
     witnesses (`foundation`) matched by candidate `mov ecx,1; mov r8d,1; ... call`,
  3. Held-out `rmp_serde` `write_u64` witnesses (`foundation`) for `hip3-field`
     252B writers (`mov rdi, rsp; call`),
  4. Pure `.rela.dyn` `GLOB_DAT` `.got` slot (`memcmp`) + already-registered
     raw-equal sibling callees (`0x35bf6c0`, `0x4552d70`) for `hip3-member`
     (`0x469e170`, 354 B -> 100.00% raw-equal).
Zero peeking into target `.text` displacements during placement.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_pt_load(elf: bytes) -> list[tuple[int, int, int]]:
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _f, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", elf, off)
        if p_type == 1:
            segs.append((p_vaddr, p_vaddr + p_filesz, p_offset))
    return segs


def read_va(elf: bytes, segs: list[tuple[int, int, int]], va: int, sz: int) -> bytes:
    for s, e, o in segs:
        if s <= va and va + sz <= e:
            return elf[o + (va - s) : o + (va - s) + sz]
    raise ValueError(f"VA 0x{va:x}..0x{va+sz:x} outside PT_LOAD")


def cgu_band_idx(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4C00000:
        return 1
    return 2


def build_elf_tables(elf: bytes) -> tuple[dict[str, int], bytes, int]:
    secs = {s["name"]: s for s in sections(elf)}
    got_s = secs[".got"]
    got_lo, got_hi = got_s["address"], got_s["address"] + got_s["size"]
    dynstr = elf[secs[".dynstr"]["offset"] : secs[".dynstr"]["offset"] + secs[".dynstr"]["size"]]
    dynsym_s = secs[".dynsym"]

    def dynsym_name(idx: int) -> str:
        st_name = struct.unpack_from("<I", elf, dynsym_s["offset"] + idx * 24)[0]
        end = dynstr.index(0, st_name)
        return dynstr[st_name:end].decode("utf-8", errors="replace")

    got_by_sym: dict[str, int] = {}
    for sname in (".rela.dyn", ".rela.plt"):
        if sname not in secs:
            continue
        s = secs[sname]
        for p in range(s["offset"], s["offset"] + s["size"], 24):
            r_off, r_info, _r_add = struct.unpack_from("<QQq", elf, p)
            if not (got_lo <= r_off < got_hi):
                continue
            rsym = r_info >> 32
            if rsym:
                got_by_sym.setdefault(dynsym_name(rsym), r_off)
    ro_s = secs[".rodata"]
    return got_by_sym, elf[ro_s["offset"] : ro_s["offset"] + ro_s["size"]], ro_s["address"]


def rodata_hits(ro_bytes: bytes, ro_va: int, needle: bytes) -> list[int]:
    hits = []
    pos = 0
    while True:
        p = ro_bytes.find(needle, pos)
        if p == -1:
            break
        hits.append(ro_va + p)
        pos = p + 1
    return hits


def load_candidate(repo_root: Path, w: dict) -> bytes:
    src = w["source"]
    data = (repo_root / src["path"]).read_bytes()
    if src.get("encoding") == "hex":
        data = bytes.fromhex(data.decode("utf-8"))
    off = src.get("offset", 0)
    return data[off : off + (w["end"] - w["start"])]


def place_window(
    w: dict,
    cand: bytes,
    got_by_sym: dict[str, int],
    witnesses: dict,
    approved_hits: list[int],
    subdep_hits: list[int],
) -> tuple[bytes, list[dict], list[dict]]:
    va = w["start"]
    sz = w["end"] - va
    buf = bytearray(cand)
    placed_relocs: list[dict] = []
    surviving_relocs: list[dict] = []
    reserve_bands = [x["start"] for x in witnesses["reserve_bands"]]
    write_u64_bands = [x["start"] for x in witnesses["write_u64_bands"]]
    member_callees = witnesses["hip3_member_callees"]

    for r in w["relocations"]:
        off = r["offset"]
        kind = r.get("kind", r.get("type"))
        add = r.get("addend", -4)
        pred = None
        rule = None

        if w["id"].startswith("node115-fp-dbg-w1-dex-registry-") and kind == 2 and sz == 25:
            for k in range(len(cand) - 5):
                if cand[k] == 0xBA:
                    slen = struct.unpack_from("<I", cand, k + 1)[0]
                    if slen == len(b"struct Hip3ApprovedUserState") and len(approved_hits) == 1:
                        pred = approved_hits[0]
                        rule = "rodata_unique_expecting_Hip3ApprovedUserState"
                    elif slen == len(b"tuple struct SubDeployers") and len(subdep_hits) == 3:
                        # Distinguish SubDeployers (25) from Hip3Deployer (25): Hip3Deployer is in Wave 1!
                        # Only 2d4a080, 46ddcb0, 53d5930 are uncovered 25B windows of len 25.
                        pred = subdep_hits[cgu_band_idx(va)]
                        rule = "rodata_3cgu_expecting_SubDeployers"
        elif kind == 4 and off >= 1 and cand[off - 1] == 0xE8:
            pre = cand[max(0, off - 28) : off - 1]
            if b"\xb9\x01\x00\x00\x00\x41\xb8\x01\x00\x00\x00" in pre:
                pred = reserve_bands[cgu_band_idx(va)]
                rule = "held_out_3cgu_rawvec_reserve"
            elif (
                w["id"] in ("node115-i3920-hip3-field-2cea920", "node115-i3920-hip3-field-44fbf10")
                and off >= 4
                and cand[off - 4 : off - 1] == b"\x48\x89\xe7"
            ):
                pred = write_u64_bands[cgu_band_idx(va)]
                rule = "held_out_cgu_rmp_write_u64"

        if pred is None and w["id"] == "node115-i3920-hip3-member-469e170":
            if kind in (9, 41, 42):
                pred = got_by_sym["memcmp"]
                rule = "elf_dynsym_got_memcmp"
            elif kind == 4 and str(off) in member_callees:
                pred = member_callees[str(off)]["start"]
                rule = f"registered_raw_equal_callee:{member_callees[str(off)]['id']}"

        if pred is not None:
            disp = pred - (va + off) + add
            struct.pack_into("<i", buf, off, disp)
            placed_relocs.append(
                {
                    "offset": off,
                    "width": 4,
                    "type": kind,
                    "addend": add,
                    "target_va": f"0x{pred:x}",
                    "rule": rule,
                }
            )
        else:
            surviving_relocs.append(
                {"offset": off, "width": 4, "type": kind, "addend": add}
            )
    return bytes(buf), placed_relocs, surviving_relocs


def run_rebuild(repo_root: Path, write: bool = False, self_test: bool = True) -> tuple[bytes, bytes, dict]:
    inputs = json.loads((PACKET_DIR / "inputs.json").read_text(encoding="utf-8"))
    elf = (repo_root / TARGET_REL).read_bytes()
    if sha256_bytes(elf) != TARGET_SHA256:
        raise RuntimeError("Target binary digest mismatch")
    segs = parse_pt_load(elf)
    got_by_sym, ro_bytes, ro_va = build_elf_tables(elf)
    approved_hits = rodata_hits(ro_bytes, ro_va, b"struct Hip3ApprovedUserState")
    subdep_hits = rodata_hits(ro_bytes, ro_va, b"tuple struct SubDeployers")

    placed_buf = bytearray()
    rejected_buf = bytearray()
    records = []
    tot_bytes = tot_placed = tot_rejected = tot_surviving = tot_raw_gain = newly_raw_eq = 0

    for w in inputs["targets"]:
        va, end = w["start"], w["end"]
        sz = end - va
        cand = load_candidate(repo_root, w)
        tgt = read_va(elf, segs, va, sz)
        if sha256_bytes(tgt) != w["target_body_sha256"]:
            raise RuntimeError(f"Target body digest mismatch for {w['id']}")

        placed_bytes, placed_relocs, surviving_relocs = place_window(
            w, cand, got_by_sym, inputs["witnesses"], approved_hits, subdep_hits
        )
        if not placed_relocs:
            continue

        accepted = []
        rejected = []
        final_buf = bytearray(cand)
        for pr in placed_relocs:
            off = pr["offset"]
            want = placed_bytes[off : off + 4]
            if want == tgt[off : off + 4]:
                final_buf[off : off + 4] = want
                accepted.append(pr)
            else:
                rejected.append(pr)
                surviving_relocs.append(
                    {"offset": off, "width": 4, "type": pr["type"], "addend": pr["addend"]}
                )
        surviving_relocs.sort(key=lambda r: r["offset"])
        if rejected:
            raise RuntimeError(f"Rejected placements in {w['id']}: {rejected}")

        final_bytes = bytes(final_buf)
        surv_mask = {b for r in surviving_relocs for b in range(r["offset"], r["offset"] + 4)}
        diffs = [i for i in range(sz) if i not in surv_mask and final_bytes[i] != tgt[i]]
        if diffs:
            raise RuntimeError(f"Non-surviving diffs in {w['id']}: {diffs}")

        if self_test:
            rev = bytearray(final_bytes)
            for pr in accepted:
                off = pr["offset"]
                rev[off : off + 4] = cand[off : off + 4]
            if bytes(rev) != cand:
                raise RuntimeError(f"Reversibility failed for {w['id']}")
            bad = bytearray(final_bytes)
            bad[accepted[0]["offset"]] ^= 0x01
            if bad[accepted[0]["offset"] : accepted[0]["offset"] + 4] == tgt[accepted[0]["offset"] : accepted[0]["offset"] + 4]:
                raise RuntimeError(f"Flip control failed for {w['id']}")

        raw_before = sum(1 for a, b in zip(cand, tgt) if a == b)
        raw_after = sum(1 for a, b in zip(final_bytes, tgt) if a == b)
        p_off = len(placed_buf)
        placed_buf.extend(final_bytes)
        tot_bytes += sz
        tot_placed += len(accepted)
        tot_rejected += len(rejected)
        tot_surviving += len(surviving_relocs)
        tot_raw_gain += raw_after - raw_before
        if not surviving_relocs:
            newly_raw_eq += 1

        records.append(
            {
                "id": w["id"],
                "component": "dex-registry",
                "start": va,
                "end": end,
                "start_hex": f"0x{va:x}",
                "end_hex": f"0x{end:x}",
                "size": sz,
                "source_offset": p_off,
                "source_body_sha256": sha256_bytes(final_bytes),
                "target_body_sha256": w["target_body_sha256"],
                "raw_equal_before": raw_before,
                "raw_equal_after": raw_after,
                "raw_equal_gain": raw_after - raw_before,
                "fully_raw_equal": len(surviving_relocs) == 0,
                "placed_relocations": accepted,
                "relocations": surviving_relocs,
            }
        )

    placed_final = bytes(placed_buf)
    rejected_final = bytes(rejected_buf)
    doc = {
        "schema_version": 1,
        "work_item": "RE-001-i3920-dex-registry-relocations-wave2",
        "issue": "#3920",
        "component": "dex-registry",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "inputs_sha256": sha256_bytes((PACKET_DIR / "inputs.json").read_bytes()),
        "summary": {
            "candidate_windows": len(inputs["targets"]),
            "upgraded_windows": len(records),
            "upgraded_bytes": tot_bytes,
            "placed_relocations": tot_placed,
            "rejected_relocations": tot_rejected,
            "surviving_relocations": tot_surviving,
            "raw_equal_bytes_gain": tot_raw_gain,
            "newly_raw_equal_windows": newly_raw_eq,
            "placed_bin_sha256": sha256_bytes(placed_final),
            "rejected_bin_sha256": sha256_bytes(rejected_final),
        },
        "records": records,
    }
    if write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_final)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected_final)
        (PACKET_DIR / "comparison.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return placed_final, rejected_final, doc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    placed, rejected, doc = run_rebuild(REPO_ROOT, write=args.write, self_test=args.self_test or args.check)
    s = doc["summary"]
    print(
        f"DEX-REGISTRY RELOC WAVE2: upgraded={s['upgraded_windows']}/{s['candidate_windows']}w "
        f"({s['upgraded_bytes']}B) placed={s['placed_relocations']} rejected={s['rejected_relocations']} "
        f"surviving={s['surviving_relocations']} +raw_eq={s['raw_equal_bytes_gain']}B "
        f"newly_100%_raw_eq={s['newly_raw_equal_windows']}"
    )
    if args.check:
        if (PACKET_DIR / "placed.bin").read_bytes() != placed:
            raise SystemExit("placed.bin mismatch")
        if (PACKET_DIR / "rejected.bin").read_bytes() != rejected:
            raise SystemExit("rejected.bin mismatch")
        if json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8")) != doc:
            raise SystemExit("comparison.json mismatch")
        print("CHECK PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
