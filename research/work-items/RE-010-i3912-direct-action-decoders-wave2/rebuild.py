#!/usr/bin/env python3
"""RE-010 #3912 Wave 6: Rule-H-strict direct Action IO & container decoders (MpFile/JsonFile/Value/Option/Vec/BTreeMap)."""
import argparse
from collections import defaultdict
import hashlib
import importlib.util
import json
from pathlib import Path
import re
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
SHARD = ROOT / "research/byte-windows/action-wire-i3912-direct-decoders-w2.json"
MANIFEST_BW = ROOT / "research/byte-windows.json"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"
SHARD_REL = SHARD.relative_to(ROOT).as_posix()
CRATE = "node115_alt_trading_action_deserialize"
VENDORED = "__NO_VENDORED_ALIAS__"
BIN_PREFIXES = ("io_all-", "containers_all-", "wave3_de_io-", "alt_action_readers-")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def short_sym(sym: str) -> str:
    return re.sub(r"17h[0-9a-f]{16}E?(\.llvm\.\d+)?$", "", sym)


def classify_sym(sym: str) -> tuple[bool, str, str | None]:
    """Return (is_first_party, component, dependency_or_None)."""
    if sym.startswith("_ZN4core") or (sym.startswith("_RNv") and "4core" in sym[:40]):
        return False, "foundation", "rust-core"
    if sym.startswith("_ZN5alloc") or (sym.startswith("_RNv") and "5alloc" in sym[:40]):
        return False, "foundation", "rust-alloc"
    if sym.startswith("_ZN3std") or (sym.startswith("_RNv") and "3std" in sym[:40]):
        return False, "foundation", "rust-std"
    if CRATE in sym and VENDORED not in sym and "drop_in_place" not in sym:
        return True, ("foundation" if "types..L1Map$LT$" in sym else "action-wire"), None  # L1Map is base code
    return False, "foundation", "vendored-crates"


def is_own(sym: str) -> bool:
    return classify_sym(sym)[0]


def current_registered_starts(exclude_self: bool = True) -> set[int]:
    bw = json.loads(MANIFEST_BW.read_text(encoding="utf-8"))
    starts = {w["start"] for w in bw.get("windows", [])}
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
            builds[(tdir.name, nm.split(".")[0])].append(op)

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
            if VENDORED in name:
                continue
            if not (CRATE in name or "serde" in name or "rmp" in name or "alloc" in name or "core" in name):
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
                fn_pool[key] = (name, body, resolved, callee_sig)

    matches_by_target = defaultdict(list)
    for (ssym, body, csig), (name, _, resolved, _) in fn_pool.items():
        sz = len(body)
        mask = bytearray(sz)
        for f, _ in resolved:
            off = f["offset"]
            for k in range(off, min(off + 4, sz)):
                mask[k] = 1
        mine, comp, dep = classify_sym(name)
        for t_start, t_end, t_body in unreg_by_sig[(sz, body[0], body[-1])]:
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
            mc = 0
            for off_c, exp_sz in csig:
                t_callee = image.operand(t_start, off_c)
                t_cend = image.ends.get(t_callee)
                if t_cend is None or (t_cend - t_callee) != exp_sz:
                    mm += 1
                else:
                    mc += 1
            matches_by_target[t_start].append(
                (mm, -mc, not mine, ssym, name, body, resolved, mine, comp, dep, has_lit, t_end, csig)
            )

    sources = []
    bodies_buf = bytearray()
    src_map = {}
    raw_records = []
    for t_start in sorted(matches_by_target):
        cands = sorted(matches_by_target[t_start], key=lambda x: (x[2], x[0], x[1], x[3]))
        mm, neg_mc, _, ssym, name, body, resolved, mine, comp, dep, has_lit, t_end, csig = cands[0]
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
            "component": comp,
            "dependency": dep,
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
                k: r[k] for k in (
                    "start", "end", "source", "source_offset", "source_body_sha256",
                    "symbol", "own", "component", "dependency", "basis", "callee_verified", "raw_equal_bytes",
                )
            })

    used_s = sorted({r["source"] for r in accepted})
    new_bodies = bytearray()
    new_sources = []
    remap = {}
    for old_idx in used_s:
        s = dict(sources[old_idx])
        b = bytes(bodies_buf[s["offset"]:s["offset"] + s["bytes"]])
        s["offset"] = len(new_bodies)
        new_bodies.extend(b)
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


def verify_stored(bodies_bytes: bytes, payload: dict, check_rule_h: bool = True) -> dict:
    data = NODE.read_bytes()
    assert sha256_bytes(data) == SHA
    image = S.Image(data)
    sources = payload["sources"]
    records = payload["records"]
    assert len(records) > 0

    audit_records = []
    tot_b = raw_eq_b = fp_n = fp_b = lib_n = lib_b = 0
    seen = set()
    for r in records:
        st, en = r["start"], r["end"]
        assert st not in seen
        seen.add(st)
        assert image.ends.get(st) == en, f"FDE extent mismatch at {hex(st)}"
        src = sources[r["source"]]
        sz = en - st
        assert src["bytes"] == sz
        body = bodies_bytes[src["offset"]:src["offset"] + sz]
        assert len(body) == sz and sha256_bytes(body) == src["body_sha256"] == r["source_body_sha256"]
        t_body = image.body(st)
        mask = bytearray(sz)
        for f in src["relocations"]:
            for k in range(f["offset"], min(f["offset"] + 4, sz)):
                mask[k] = 1
        for i in range(sz):
            if not mask[i] and body[i] != t_body[i]:
                raise AssertionError(f"non-reloc diff at {hex(st)}+{i:#x}")
        for f, w in zip(src["relocations"], src["refers"]):
            if S.refers(image, st, f["offset"], tuple(w)) is False:
                raise AssertionError(f"referent mismatch at {hex(st)}+{f['offset']:#x}")
        if r.get("callee_verified"):
            for oc, esz in src.get("callee_sig", []):
                tc = image.operand(st, oc)
                te = image.ends.get(tc)
                if te is None or (te - tc) != esz:
                    raise AssertionError(f"callee size mismatch at {hex(st)}+{oc:#x}")
        req = sum(1 for a, b in zip(body, t_body) if a == b)
        assert req == r["raw_equal_bytes"]
        tot_b += sz
        raw_eq_b += req
        if r["own"]:
            fp_n += 1; fp_b += sz
        else:
            lib_n += 1; lib_b += sz
        audit_records.append({
            "start": st, "end": en, "source_offset": src["offset"],
            "symbol": src["symbol"], "relocations": src["relocations"], "refers": src["refers"],
        })

    if check_rule_h:
        D.own = is_own
        bad_h = D.other_callees(audit_records)
        if bad_h:
            raise AssertionError(f"Rule-H fail: {[hex(x) for x in sorted(bad_h)[:5]]}")

    return {
        "count": len(records), "bytes": tot_b, "raw_equal_bytes": raw_eq_b,
        "fp_count": fp_n, "fp_bytes": fp_b, "lib_count": lib_n, "lib_bytes": lib_b,
        "withheld_count": len(payload.get("rule_h_withheld", [])),
        "withheld_bytes": sum(w["bytes"] for w in payload.get("rule_h_withheld", [])),
    }


def self_test() -> dict:
    bodies = BODIES_PATH.read_bytes()
    payload = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    stats = verify_stored(bodies, payload)

    # Control 1: flip non-reloc byte
    r0 = payload["records"][0]
    s0 = payload["sources"][r0["source"]]
    ro = {o for f in s0["relocations"] for o in range(f["offset"], f["offset"] + 4)}
    fi = next(i for i in range(s0["bytes"]) if i not in ro)
    mb = bytearray(bodies); mb[s0["offset"] + fi] ^= 0xFF
    mp = json.loads(json.dumps(payload))
    nsha = sha256_bytes(bytes(mb[s0["offset"]:s0["offset"] + s0["bytes"]]))
    mp["sources"][r0["source"]]["body_sha256"] = nsha
    mp["records"][0]["source_body_sha256"] = nsha
    try:
        verify_stored(bytes(mb), mp, check_rule_h=False)
        raise SystemExit("CTRL 1 FAILED")
    except AssertionError:
        pass

    # Control 2: shorten FDE
    m2 = json.loads(json.dumps(payload)); m2["records"][0]["end"] -= 1
    try:
        verify_stored(bodies, m2, check_rule_h=False)
        raise SystemExit("CTRL 2 FAILED")
    except AssertionError:
        pass

    # Control 3: corrupt literal
    m3 = json.loads(json.dumps(payload)); patched = False
    for r in m3["records"]:
        for w in m3["sources"][r["source"]]["refers"]:
            if w[0] == "bytes" and len(w[1]) >= 2:
                w[1] = ("ff" if w[1][:2] != "ff" else "00") + w[1][2:]
                patched = True; break
        if patched: break
    assert patched
    try:
        verify_stored(bodies, m3, check_rule_h=False)
        raise SystemExit("CTRL 3 FAILED")
    except AssertionError:
        pass

    # Control 4: corrupt callee_sig
    m4 = json.loads(json.dumps(payload)); cpatched = False
    for r in m4["records"]:
        if r.get("callee_verified") and m4["sources"][r["source"]].get("callee_sig"):
            m4["sources"][r["source"]]["callee_sig"][0][1] += 1
            cpatched = True; break
    assert cpatched
    try:
        verify_stored(bodies, m4, check_rule_h=False)
        raise SystemExit("CTRL 4 FAILED")
    except AssertionError:
        pass

    # Control 5: 0 registry entries
    assert "registry+" not in (HERE / "harness/Cargo.lock").read_text(encoding="utf-8")
    stats["neg_controls"] = "5/5"
    return stats


def register() -> tuple[int, int]:
    bodies = BODIES_PATH.read_bytes()
    payload = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    verify_stored(bodies, payload)
    image = S.Image(NODE.read_bytes())
    reg_other = current_registered_starts(exclude_self=True)

    seen_src = set()
    reused = set()
    for r in sorted(payload["records"], key=lambda x: x["start"]):
        if r["start"] in reg_other:
            continue
        k = (r["source_offset"], r["symbol"])
        if k in seen_src:
            reused.add(r["start"])
        seen_src.add(k)

    windows = []
    for r in sorted(payload["records"], key=lambda x: x["start"]):
        st, en = r["start"], r["end"]
        if st in reg_other:
            continue
        mine = r["own"]
        dep = r["dependency"]
        extra = {} if mine else {"dependency": dep}
        base_sk = (
            "first-party clean-room rebuild" if mine
            else ("sysroot clean-room rebuild" if dep in ("rust-core", "rust-alloc", "rust-std") else "published-crate rebuild")
        )
        sk = base_sk + (" (reused for an additional target copy of the same compiled body)" if st in reused else "")
        basis_txt = "its string literals and jump tables agree" if r["basis"] == "literals" else "verified code and compiled PLT32 callee FDE sizes agree"
        lbl = f"Direct Action payload decoder ({short_sym(r['symbol'])[-58:]})" if mine else f"Direct decoder generic ({dep}, {short_sym(r['symbol'])[-55:]})"
        if not mine and "drop_in_place" in r["symbol"]:
            lbl = f"Drop glue core::ptr::drop_in_place ({dep}, {short_sym(r['symbol'])[-55:]})"
        windows.append({
            "id": f"node115-i3912-direct-de-w2-{st:x}",
            "label": lbl,
            "component": r["component"],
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
            "relocations": {"path": f"{REL}/records.json", "pointer": ["sources", r["source"], "relocations"]},
        })

    SHARD.write_text(json.dumps({"schema_version": 1, "windows": windows}, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    bw = json.loads(MANIFEST_BW.read_text(encoding="utf-8"))
    if SHARD_REL not in bw["shards"]:
        bw["shards"].append(SHARD_REL)
    bw["evidence_sha256"][f"{REL}/bodies.bin"] = sha256_bytes(bodies)
    bw["evidence_sha256"][f"{REL}/records.json"] = sha256_bytes(RECORDS_PATH.read_bytes())
    MANIFEST_BW.write_text(json.dumps(bw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    rb = sum(w["end"] - w["start"] for w in windows)
    print(f"REGISTERED_W6: {len(windows)} Rule-H-strict windows ({rb:,} B) into {SHARD_REL}")
    return len(windows), rb


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract", nargs="+", type=Path)
    ap.add_argument("--register", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.extract:
        bodies, payload = extract_from_targets(args.extract)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
        st = verify_stored(bodies, payload)
        print(f"EXTRACTED_W6: {st['count']} FDEs ({st['bytes']:,} B, raw={st['raw_equal_bytes']:,} B, FP={st['fp_count']}/{st['fp_bytes']:,} B, LIB={st['lib_count']}/{st['lib_bytes']:,} B, withheld={st['withheld_count']}/{st['withheld_bytes']:,} B)")
    if args.register:
        register()
    if args.self_test or (not args.extract and not args.register):
        st = self_test()
        print(f"PASS_W6: {st['count']} FDEs ({st['bytes']:,} B, raw={st['raw_equal_bytes']:,} B, FP={st['fp_count']}/{st['fp_bytes']:,} B, LIB={st['lib_count']}/{st['lib_bytes']:,} B, withheld={st['withheld_count']}/{st['withheld_bytes']:,} B, controls={st['neg_controls']})")


if __name__ == "__main__":
    main()
