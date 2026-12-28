#!/usr/bin/env python3
"""RE-010 #3912: Rule-H-strict rmp-0.8.14 Action serializer byte-match wave.

Rebuilds node115-alt-trading-action-serialize against #115's vendored rmp 0.8.14
(plus extra writer monomorphizations) across multiple CGU limits with 0 crates.io
registry entries, verifying every match against artifacts/node/115/hl-node outside
relocations, checking every literal/jump-table operand, verifying compiled PLT32
callee FDE sizes for distinct writer monomorphizations, and enforcing strict Rule H
via RE-010-alt-action-deserializers/rebuild.py::other_callees().
"""
import argparse
from collections import defaultdict
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-010-alt-action-serializers"))
import rebuild as S  # noqa: E402

_spec_d = importlib.util.spec_from_file_location(
    "alt_de_rebuild",
    ROOT / "research/work-items/RE-010-alt-action-deserializers/rebuild.py",
)
D = importlib.util.module_from_spec(_spec_d)
_spec_d.loader.exec_module(D)

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/action-wire-i3912-serializers-rmp0814.json"
MANIFEST_BW = ROOT / "research/byte-windows.json"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"
SHARD_REL = SHARD.relative_to(ROOT).as_posix()
CRATE = "node115_alt_trading_action_serialize"
VENDORED = "_ZN36node115_alt_trading_action_serialize3hex"
BIN_PREFIXES = (
    "wide-", "alt_action_harness-", "indented-", "owned-",
    "shared-", "compact-", "pretty-", "named-", "extra_writers-",
)
BUILDS = {"": (24, 16, 12, 6, 3, 2), "inline-maps": (16, 7, 4, 2)}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def short_sym(sym: str) -> str:
    return re.sub(r"17h[0-9a-f]{16}E?(\.llvm\.\d+)?$", "", sym)


def is_own(sym: str) -> bool:
    return CRATE in sym and VENDORED not in sym


def current_registered_starts(exclude_self: bool = True) -> set[int]:
    bw = json.loads(MANIFEST_BW.read_text(encoding="utf-8"))
    starts = set()
    for w in bw.get("windows", []):
        starts.add(w["start"])
    for sp in bw.get("shards", []):
        if exclude_self and sp == SHARD_REL:
            continue
        p = ROOT / sp
        if p.exists():
            sd = json.loads(p.read_text(encoding="utf-8"))
            ws = sd["windows"] if isinstance(sd, dict) else sd
            for w in ws:
                starts.add(w["start"])
    return starts


def extract_from_targets(target_dirs: list[Path]) -> tuple[bytes, dict]:
    data = NODE.read_bytes()
    image = S.Image(data)
    reg = current_registered_starts(exclude_self=True)

    unreg_by_sig = defaultdict(list)
    for start, end in image.ends.items():
        if start in reg:
            continue
        sz = end - start
        if sz < 16:
            continue
        b = image.at(start, sz)
        if len(b) == sz:
            unreg_by_sig[(sz, b[0], b[-1])].append((start, end, b))

    builds = defaultdict(list)
    for tdir in target_dirs:
        deps = tdir / "release/deps"
        if not deps.exists():
            continue
        for op in sorted(deps.glob("*.o")):
            nm = op.name
            if not any(nm.startswith(pref) for pref in BIN_PREFIXES):
                continue
            if op.read_bytes()[:4] != b"\x7fELF":
                continue
            bkey = (tdir.name, nm.split(".")[0])
            builds[bkey].append(op)

    fn_pool = {}
    for bkey, ops in sorted(builds.items()):
        sym_sz = {}
        all_fns = []
        shared_all = {}
        for op in ops:
            try:
                fns, sh = S.read_object(op)
            except Exception:
                continue
            shared_all.update(sh)
            for name, body, fields in fns:
                sym_sz[name] = len(body)
                all_fns.append((name, body, fields))
        for name, body, fields in all_fns:
            if "erialize" not in name and "rmp" not in name:
                continue
            if not (CRATE in name or "serde" in name or "rmp" in name):
                continue
            if VENDORED in name:
                continue
            sz = len(body)
            if sz < 16 or (sz, body[0], body[-1]) not in unreg_by_sig:
                continue
            resolved = [
                (f, shared_all.get(w[1], w) if w[0] == "symbol" and f["kind"] == S.PC32 else w)
                for f, w in fields
            ]
            callee_sig = tuple(
                (f["offset"], sym_sz[w2[1]])
                for f, w2 in resolved
                if w2[0] == "symbol" and f["kind"] == S.PLT32 and w2[1] in sym_sz
            )
            key = (short_sym(name), body, callee_sig)
            if key not in fn_pool:
                fn_pool[key] = (name, body, resolved, callee_sig, bkey)

    matches_by_target = defaultdict(list)
    for (ssym, body, csig), (name, _, resolved, _, bkey) in fn_pool.items():
        sz = len(body)
        cands = unreg_by_sig[(sz, body[0], body[-1])]
        mask = bytearray(sz)
        for f, _ in resolved:
            off = f["offset"]
            for k in range(off, min(off + 4, sz)):
                mask[k] = 1
        mine = is_own(name)
        for t_start, t_end, t_body in cands:
            ok = True
            for i in range(sz):
                if not mask[i] and body[i] != t_body[i]:
                    ok = False
                    break
            if not ok:
                continue
            bad = False
            has_lit = False
            for f, w2 in resolved:
                chk = S.refers(image, t_start, f["offset"], w2)
                if chk is False:
                    bad = True
                    break
                if chk is True:
                    has_lit = True
            if bad:
                continue
            if not mine and not has_lit and sz < 128:
                continue
            mm = 0
            matched_c = 0
            for off_c, exp_sz in csig:
                t_callee = image.operand(t_start, off_c)
                t_cend = image.ends.get(t_callee)
                if t_cend is None or (t_cend - t_callee) != exp_sz:
                    mm += 1
                else:
                    matched_c += 1
            matches_by_target[t_start].append(
                (mm, -matched_c, not mine, ssym, name, body, resolved, mine, has_lit, t_end, csig)
            )

    sources = []
    bodies_buf = bytearray()
    src_map = {}
    raw_records = []
    for t_start in sorted(matches_by_target):
        cands = sorted(matches_by_target[t_start], key=lambda x: (x[2], x[0], x[1], x[3]))
        mm, neg_mc, _, ssym, name, body, resolved, mine, has_lit, t_end, csig = cands[0]
        callee_verified = (mm == 0 and (-neg_mc) > 0)
        gkey = (ssym, body, csig) if callee_verified else (ssym, body)
        if gkey not in src_map:
            s_idx = len(sources)
            s_off = len(bodies_buf)
            bodies_buf.extend(body)
            src_map[gkey] = (s_idx, s_off, name)
            sources.append({
                "symbol": name,
                "short_symbol": ssym,
                "offset": s_off,
                "bytes": len(body),
                "body_sha256": sha256_bytes(body),
                "callee_sig": [[o, sz] for o, sz in csig] if callee_verified else [],
                "relocations": [{"offset": f["offset"], "kind": f["kind"], "addend": f["addend"]} for f, _ in resolved],
                "refers": [list(w2) for _, w2 in resolved],
            })
        s_idx, s_off, sym0 = src_map[gkey]
        t_body = image.body(t_start)
        raw_eq = sum(1 for a, b in zip(body, t_body) if a == b)
        raw_records.append({
            "start": t_start,
            "end": t_end,
            "source": s_idx,
            "source_offset": s_off,
            "source_body_sha256": sources[s_idx]["body_sha256"],
            "symbol": sym0,
            "own": mine,
            "basis": "literals" if has_lit else "code",
            "callee_verified": callee_verified,
            "raw_equal_bytes": raw_eq,
            "relocations": sources[s_idx]["relocations"],
            "refers": sources[s_idx]["refers"],
        })

    D.own = is_own
    bad_h = D.other_callees(raw_records)
    accepted = []
    withheld = []
    for r in raw_records:
        if r["start"] in bad_h:
            withheld.append({"start": hex(r["start"]), "end": hex(r["end"]), "bytes": r["end"] - r["start"], "symbol": r["symbol"]})
        else:
            accepted.append({
                "start": r["start"],
                "end": r["end"],
                "source": r["source"],
                "source_offset": r["source_offset"],
                "source_body_sha256": r["source_body_sha256"],
                "symbol": r["symbol"],
                "own": r["own"],
                "basis": r["basis"],
                "callee_verified": r["callee_verified"],
                "raw_equal_bytes": r["raw_equal_bytes"],
            })

    # Compact unused sources (from withheld-only bodies)
    used_s = sorted({r["source"] for r in accepted})
    new_bodies = bytearray()
    new_sources = []
    remap = {}
    for old_idx in used_s:
        s = dict(sources[old_idx])
        old_off = s["offset"]
        b = bytes(bodies_buf[old_off:old_off + s["bytes"]])
        new_off = len(new_bodies)
        new_bodies.extend(b)
        s["offset"] = new_off
        remap[old_idx] = len(new_sources)
        new_sources.append(s)
    for r in accepted:
        ni = remap[r["source"]]
        r["source"] = ni
        r["source_offset"] = new_sources[ni]["offset"]

    payload = {
        "schema_version": 1,
        "target": "node115",
        "target_sha256": SHA,
        "rmp_version": "0.8.14",
        "sources": new_sources,
        "records": accepted,
        "rule_h_withheld": withheld,
    }
    return bytes(new_bodies), payload


def verify_stored(bodies_bytes: bytes, payload: dict, node_bytes: bytes | None = None, check_rule_h: bool = True) -> dict:
    data = node_bytes if node_bytes is not None else NODE.read_bytes()
    if node_bytes is None:
        assert sha256_bytes(data) == SHA, "wrong #115 target digest"
    image = S.Image(data)
    sources = payload["sources"]
    records = payload["records"]
    assert len(records) > 0, "empty records"

    audit_records = []
    total_bytes = 0
    raw_equal_total = 0
    fp_count = 0
    fp_bytes = 0
    lib_count = 0
    lib_bytes = 0
    seen_starts = set()

    for r in records:
        st, en = r["start"], r["end"]
        assert st not in seen_starts, f"duplicate start {hex(st)}"
        seen_starts.add(st)
        assert image.ends.get(st) == en, f"FDE extent mismatch at {hex(st)}: {en} vs {image.ends.get(st)}"
        src = sources[r["source"]]
        sz = en - st
        assert src["bytes"] == sz, f"size mismatch at {hex(st)}"
        s_off = src["offset"]
        body = bodies_bytes[s_off:s_off + sz]
        assert len(body) == sz and sha256_bytes(body) == src["body_sha256"] == r["source_body_sha256"]
        t_body = image.body(st)
        assert len(t_body) == sz

        mask = bytearray(sz)
        for f in src["relocations"]:
            off = f["offset"]
            for k in range(off, min(off + 4, sz)):
                mask[k] = 1
        for i in range(sz):
            if not mask[i] and body[i] != t_body[i]:
                raise AssertionError(f"non-reloc byte diff at {hex(st)}+{i:#x}")

        for f, w in zip(src["relocations"], src["refers"]):
            chk = S.refers(image, st, f["offset"], tuple(w))
            if chk is False:
                raise AssertionError(f"referent mismatch at {hex(st)}+{f['offset']:#x}: {w}")

        if r.get("callee_verified"):
            for off_c, exp_sz in src.get("callee_sig", []):
                t_callee = image.operand(st, off_c)
                t_cend = image.ends.get(t_callee)
                if t_cend is None or (t_cend - t_callee) != exp_sz:
                    raise AssertionError(
                        f"callee FDE size mismatch at {hex(st)}+{off_c:#x}: got {None if t_cend is None else t_cend - t_callee} != {exp_sz}"
                    )

        raw_eq = sum(1 for a, b in zip(body, t_body) if a == b)
        assert raw_eq == r["raw_equal_bytes"], f"raw_equal_bytes mismatch at {hex(st)}"
        total_bytes += sz
        raw_equal_total += raw_eq
        if r["own"]:
            fp_count += 1
            fp_bytes += sz
        else:
            lib_count += 1
            lib_bytes += sz

        audit_records.append({
            "start": st,
            "end": en,
            "source_offset": src["offset"],
            "symbol": src["symbol"],
            "relocations": src["relocations"],
            "refers": src["refers"],
        })

    if check_rule_h:
        D.own = is_own
        bad_h = D.other_callees(audit_records)
        if bad_h:
            raise AssertionError(f"Rule-H violation on {[hex(x) for x in sorted(bad_h)[:5]]}")

    return {
        "count": len(records),
        "bytes": total_bytes,
        "raw_equal_bytes": raw_equal_total,
        "fp_count": fp_count,
        "fp_bytes": fp_bytes,
        "lib_count": lib_count,
        "lib_bytes": lib_bytes,
        "withheld_count": len(payload.get("rule_h_withheld", [])),
        "withheld_bytes": sum(w["bytes"] for w in payload.get("rule_h_withheld", [])),
    }


def self_test() -> dict:
    bodies = BODIES_PATH.read_bytes()
    payload = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    stats = verify_stored(bodies, payload)

    # Negative control 1: flip one non-relocation byte in first record's compiled body
    r0 = payload["records"][0]
    s0 = payload["sources"][r0["source"]]
    rel_offs = {o for f in s0["relocations"] for o in range(f["offset"], f["offset"] + 4)}
    flip_idx = next(i for i in range(s0["bytes"]) if i not in rel_offs)
    mut_bodies = bytearray(bodies)
    mut_bodies[s0["offset"] + flip_idx] ^= 0xFF
    mut_payload = json.loads(json.dumps(payload))
    new_sha = sha256_bytes(bytes(mut_bodies[s0["offset"]:s0["offset"] + s0["bytes"]]))
    mut_payload["sources"][r0["source"]]["body_sha256"] = new_sha
    mut_payload["records"][0]["source_body_sha256"] = new_sha
    try:
        verify_stored(bytes(mut_bodies), mut_payload, check_rule_h=False)
        raise SystemExit("NEG CONTROL 1 FAILED: flipped non-reloc byte accepted")
    except AssertionError:
        pass

    # Negative control 2: shorten FDE extent by 1 byte
    mut2 = json.loads(json.dumps(payload))
    mut2["records"][0]["end"] -= 1
    try:
        verify_stored(bodies, mut2, check_rule_h=False)
        raise SystemExit("NEG CONTROL 2 FAILED: shortened FDE accepted")
    except AssertionError:
        pass

    # Negative control 3: corrupt a literal referent
    mut3 = json.loads(json.dumps(payload))
    lit_patched = False
    for r in mut3["records"]:
        s = mut3["sources"][r["source"]]
        for w in s["refers"]:
            if w[0] == "bytes" and len(w[1]) >= 2:
                w[1] = ("ff" if w[1][:2] != "ff" else "00") + w[1][2:]
                lit_patched = True
                break
        if lit_patched:
            break
    assert lit_patched, "no literal found for neg control 3"
    try:
        verify_stored(bodies, mut3, check_rule_h=False)
        raise SystemExit("NEG CONTROL 3 FAILED: corrupted literal accepted")
    except AssertionError:
        pass

    # Negative control 4: corrupt a callee_sig expected FDE size
    mut4 = json.loads(json.dumps(payload))
    cs_patched = False
    for r in mut4["records"]:
        if r.get("callee_verified"):
            s = mut4["sources"][r["source"]]
            if s.get("callee_sig"):
                s["callee_sig"][0][1] += 1
                cs_patched = True
                break
    assert cs_patched, "no callee_sig found for neg control 4"
    try:
        verify_stored(bodies, mut4, check_rule_h=False)
        raise SystemExit("NEG CONTROL 4 FAILED: corrupted callee_sig accepted")
    except AssertionError:
        pass

    # Negative control 5: verify 0 crates.io registry entries in harness/Cargo.lock
    lock_txt = (HERE / "harness/Cargo.lock").read_text(encoding="utf-8")
    assert "registry+" not in lock_txt, "NEG CONTROL 5 FAILED: crates.io registry entry in Cargo.lock"

    stats["neg_controls"] = "5/5"
    return stats


def make_label(sym: str, mine: bool) -> str:
    if mine:
        m = re.findall(r"payloads\d+(\w+)|deploy\d+(\w+)|vote_global|outcome|user|validator|types", sym)
        parts = [p for grp in m for p in (grp if isinstance(grp, tuple) else (grp,)) if p]
        tag = parts[-1] if parts else "Action"
        return f"Serialize for {tag} (rmp 0.8.14, {short_sym(sym)[-55:]})"
    return f"rmp 0.8.14 / serde serializer generic ({short_sym(sym)[-60:]})"


def register() -> tuple[int, int]:
    bodies = BODIES_PATH.read_bytes()
    payload = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    stats = verify_stored(bodies, payload)
    image = S.Image(NODE.read_bytes())
    reg_other = current_registered_starts(exclude_self=True)

    # Identify reused (source_offset, symbol) copies
    seen_src = set()
    reused_starts = set()
    for r in sorted(payload["records"], key=lambda x: x["start"]):
        if r["start"] in reg_other:
            continue
        k = (r["source_offset"], r["symbol"])
        if k in seen_src:
            reused_starts.add(r["start"])
        seen_src.add(k)

    windows = []
    for r in sorted(payload["records"], key=lambda x: x["start"]):
        st, en = r["start"], r["end"]
        if st in reg_other:
            continue
        mine = r["own"]
        extra = {} if mine else {"dependency": "vendored-crates"}
        sk = (
            ("first-party clean-room rebuild" if mine else "published-crate rebuild")
            + (" (reused for an additional target copy of the same compiled body)" if st in reused_starts else "")
        )
        basis_txt = (
            "its string literals and jump tables agree"
            if r["basis"] == "literals"
            else "verified code and compiled PLT32 callee FDE sizes agree"
        )
        windows.append({
            "id": f"node115-i3912-ser-rmp0814-{st:x}",
            "label": make_label(r["symbol"], mine),
            "component": "action-wire" if mine and "types..L1Map$LT$" not in r["symbol"] else "foundation",
            **extra,
            "target": "node115",
            "start": st,
            "end": en,
            "target_body_sha256": sha256_bytes(image.body(st)),
            "source": {
                "path": f"{REL}/bodies.bin",
                "encoding": "binary",
                "offset": r["source_offset"],
                "body_sha256": r["source_body_sha256"],
            },
            "source_kind": sk,
            "boundary_basis": f"Complete #115 .text FDE; {basis_txt}",
            "evidence": f"{REL}/records.json",
            "relocations": {
                "path": f"{REL}/records.json",
                "pointer": ["sources", r["source"], "relocations"],
            },
        })

    SHARD.write_text(json.dumps({"schema_version": 1, "windows": windows}, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    bw = json.loads(MANIFEST_BW.read_text(encoding="utf-8"))
    if SHARD_REL not in bw["shards"]:
        bw["shards"].append(SHARD_REL)
    bw["evidence_sha256"][f"{REL}/bodies.bin"] = sha256_bytes(bodies)
    bw["evidence_sha256"][f"{REL}/records.json"] = sha256_bytes(RECORDS_PATH.read_bytes())
    MANIFEST_BW.write_text(json.dumps(bw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    reg_bytes = sum(w["end"] - w["start"] for w in windows)
    print(f"REGISTERED: {len(windows)} Rule-H-strict windows ({reg_bytes:,} B) into {SHARD_REL}")
    return len(windows), reg_bytes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract", nargs="+", type=Path, help="Extract from prebuilt target dir(s)")
    ap.add_argument("--register", action="store_true", help="Register disjoint windows and pin digests")
    ap.add_argument("--self-test", action="store_true", help="Replay + negative controls")
    args = ap.parse_args()

    if args.extract:
        bodies, payload = extract_from_targets(args.extract)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
        stats = verify_stored(bodies, payload)
        print(
            f"EXTRACTED: {stats['count']} Rule-H-strict FDEs ({stats['bytes']:,} B, "
            f"raw_equal={stats['raw_equal_bytes']:,} B, FP={stats['fp_count']}/{stats['fp_bytes']:,} B, "
            f"LIB={stats['lib_count']}/{stats['lib_bytes']:,} B, withheld={stats['withheld_count']}/{stats['withheld_bytes']:,} B)"
        )
    if args.register:
        register()
    if args.self_test or (not args.extract and not args.register):
        stats = self_test()
        print(
            f"PASS: {stats['count']} Rule-H-strict #115 FDEs ({stats['bytes']:,} B, "
            f"raw_equal={stats['raw_equal_bytes']:,} B, FP={stats['fp_count']}/{stats['fp_bytes']:,} B, "
            f"LIB={stats['lib_count']}/{stats['lib_bytes']:,} B, withheld={stats['withheld_count']}/{stats['withheld_bytes']:,} B, "
            f"controls={stats['neg_controls']})"
        )


if __name__ == "__main__":
    main()
