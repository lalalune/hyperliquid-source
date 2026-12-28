"""RE-010 #3912: Rule-H-strict direct MessagePack & JSON decoders across all 92 Action payload types.

Extends RE-010-alt-action-deserializers (which only instantiated direct non-buffered readers for
VoteGlobalAction) to instantiate direct `ReadRefReader` (MessagePack) and `StrRead` (JSON)
readers for all 92 `Action` payload types in `src/node115-alt-trading-action-deserialize`.

Without arguments: replays `bodies.bin` and `comparison.json` against `artifacts/node/115/hl-node`,
verifying exact `.eh_frame` FDE bounds, non-relocation byte equality, operand literals/names/jump
tables, and strict Rule-H per-site callee equivalence (`other_callees() == set()`).
--build DIR: compiles `harness/` cleanly through fixed symlink `/tmp/node115-re010-direct-action-decoders`
             and compares against committed `bodies.bin` / `comparison.json` (or writes with `--write`).
--register: registers all Rule-H-strict windows into `research/byte-windows/fp-action-wire.json` and
            pins `bodies.bin` + `comparison.json` digests in `research/byte-windows.json`.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
FIXED = Path("/tmp/node115-re010-direct-action-decoders")
SHARD = ROOT / "research/byte-windows/fp-action-wire.json"
INDEX = ROOT / "research/byte-windows.json"
TRIPLE = "x86_64-unknown-linux-gnu"
UNITS = 16
# Drop of Result<Vec<PerpAssetInfo>, Error>, matched from its own type in RE-004-i3912-perp-asset-rows-drop. The record
# here came from a former (PerpCoin, MarginTableId) list with rows of the same layout, which the crate no longer has.
SUPERSEDED = {0x485a190}

_spec = importlib.util.spec_from_file_location(
    "re010_de_base", ROOT / "research/work-items/RE-010-alt-action-deserializers/rebuild.py"
)
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)
require = D.require


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def taken_spans() -> list[tuple[int, int]]:
    return sorted(
        (w["start"], w["end"])
        for w in D.load_registry(ROOT)["windows"]
        if w["target"] == "node115" and not w["source"]["path"].startswith(REL + "/")
    )


def overlaps(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    at = bisect.bisect_left(spans, (end,))
    return any(e > start for _, e in spans[max(0, at - 4) : at])


def compile_harness(build_dir: Path) -> Path:
    build_dir.mkdir(parents=True, exist_ok=True)
    if FIXED.is_symlink() or FIXED.exists():
        FIXED.unlink()
    FIXED.symlink_to(ROOT)
    try:
        env = dict(os.environ)
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "8")
        env["CARGO_TARGET_DIR"] = str(build_dir.resolve())
        env["RUSTFLAGS"] = f"-Copt-level=3 -Coverflow-checks=on -Clto=thin -Ccodegen-units={UNITS} -Csave-temps"
        subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "build",
                "--release",
                "--offline",
                "--locked",
                "--bin",
                "direct_all",
                "--target",
                TRIPLE,
                "--manifest-path",
                str(FIXED / REL / "harness/Cargo.toml"),
            ],
            env=env,
            check=True,
        )
    finally:
        if FIXED.is_symlink():
            FIXED.unlink()
    return build_dir / TRIPLE / "release/deps"


def collect_matches(img, deps_dir: Path, only: set[int] | None = None) -> tuple[bytes, dict]:
    """Search the functions at `only`, or without it all that no other packet has registered."""
    spans = taken_spans()
    unreg_by_key: dict[tuple[int, int, int, int], list[int]] = collections.defaultdict(list)
    for s, e in img.ends.items():
        if s in only if only is not None else not overlaps(spans, s, e):
            sz = e - s
            if sz >= 16:
                b = img.body(s)
                unreg_by_key[(sz, b[0], b[1], b[-1])].append(s)

    target_objs = [
        p
        for p in sorted(deps_dir.glob("*.o"))
        if any(k in p.name for k in ("direct_all", "alt_action_readers", "node115_alt_trading"))
    ]
    hits = []
    shared_all = {}
    for path in target_objs:
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        found, data = D.read_object(path)
        shared_all.update(data)
        for name, body, fields in found:
            if not (D.CRATE in name or "serde" in name):
                continue
            sz = len(body)
            if sz < 16:
                continue
            cands = unreg_by_key.get((sz, body[0], body[1], body[-1]))
            if not cands:
                continue
            mask = bytearray(b"\x01" * sz)
            for f, _ in fields:
                off = f["offset"]
                mask[off : off + f["width"]] = b"\x00" * f["width"]
            for s in cands:
                tb = img.body(s)
                if all(body[i] == tb[i] for i in range(sz) if mask[i]):
                    hits.append((s, name, body, fields))

    by_start = {}
    for s, name, body, fields in hits:
        rfields = [
            (
                f,
                shared_all[w[1]](f["addend"])
                if w[0] == "symbol" and f["kind"] == D.PC32 and w[1] in shared_all
                else w,
            )
            for f, w in fields
        ]
        ok = True
        lit_ok = False
        for f, w in rfields:
            r = D.refers(img, s, f["offset"], w)
            if r is False:
                ok = False
                break
            if r is True:
                lit_ok = True
        if not ok:
            continue
        is_own = D.own(name)
        if is_own and not lit_ok:
            continue
        if not is_own and not lit_ok and len(body) < 128:
            continue
        score = (int(is_own), int(lit_ok), -len(rfields), D.short(name))
        if s not in by_start or score > by_start[s][0]:
            by_start[s] = (score, name, body, rfields, lit_ok)

    # First pass to evaluate strict Rule-H other_callees() across all candidate copies
    pre_bodies, pre_offsets, pre_stored = bytearray(), {}, []
    for s in sorted(by_start):
        _, name, body, rfields, lit_ok = by_start[s]
        if body not in pre_offsets:
            pre_offsets[body] = len(pre_bodies)
            pre_bodies.extend(body)
        pre_stored.append(
            {
                "start": s,
                "end": img.ends[s],
                "symbol": name,
                "source_offset": pre_offsets[body],
                "length": len(body),
                "basis": "literals" if lit_ok else "code",
                "relocations": [f for f, _ in rfields],
                "refers": [list(w) for _, w in rfields],
            }
        )
    bad_h = D.other_callees(pre_stored)

    # Pack ONLY Rule-H-passing records cleanly into final bodies.bin & comparison.json
    bodies, offsets, src_idx, sources, records = bytearray(), {}, {}, [], []
    for r in pre_stored:
        if r["start"] in bad_h:
            continue
        s = r["start"]
        _, name, body, rfields, lit_ok = by_start[s]
        if body not in offsets:
            offsets[body] = len(bodies)
            bodies.extend(body)
        src_key = (offsets[body], name, json.dumps(r["relocations"], sort_keys=True))
        if src_key not in src_idx:
            src_idx[src_key] = len(sources)
            sources.append(
                {
                    "symbol": name,
                    "offset": offsets[body],
                    "length": len(body),
                    "body_sha256": sha(body),
                    "relocations": r["relocations"],
                }
            )
        tb = img.body(s)
        chk = D.compare(body, tb, r["relocations"])
        require(chk["relocation_qualified"], f"relocation_qualified failed at {hex(s)}")
        records.append(
            {
                "start": s,
                "end": r["end"],
                "symbol": name,
                "source": src_idx[src_key],
                "source_offset": offsets[body],
                "source_body_sha256": sha(body),
                "target_body_sha256": sha(tb),
                "basis": r["basis"],
                "raw_equal_bytes": chk["raw_equal_bytes"],
                "non_relocation_bytes": chk["non_relocation_bytes"],
                "relocations": r["relocations"],
                "refers": r["refers"],
            }
        )

    # Double-check Rule H on the final stored records == empty set!
    require(not D.other_callees(records), "final stored records violated Rule H")

    meta = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "action-wire",
        "issue": 3912,
        "target_sha256": D.SHA,
        "units": UNITS,
        "rule_h_withheld_count": len(bad_h),
        "rule_h_withheld_bytes": sum(r["end"] - r["start"] for r in pre_stored if r["start"] in bad_h),
        "record_count": len(records),
        "total_bytes": sum(r["end"] - r["start"] for r in records),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "first_party_count": sum(1 for r in records if D.own(r["symbol"])),
        "first_party_bytes": sum(r["end"] - r["start"] for r in records if D.own(r["symbol"])),
        "sources": sources,
        "records": records,
    }
    return bytes(bodies), meta


def by_start(bodies: bytes, meta: dict) -> dict[int, tuple]:
    """Each record with its body, without positions and names: several instances compile to one body, and which of them
    is recorded depends on symbol hashes. The search has checked the operands of either."""
    return {
        r["start"]: (
            bodies[r["source_offset"] : r["source_offset"] + r["end"] - r["start"]],
            {k: v for k, v in r.items() if k not in ("source", "source_offset", "symbol", "refers")},
        )
        for r in meta["records"]
    }


def verify_committed(img) -> dict:
    bodies = (HERE / "bodies.bin").read_bytes()
    meta = json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))
    require(meta["target_sha256"] == D.SHA, "target sha256 mismatch")
    records = meta["records"]
    require(not D.other_callees(records), "Rule H violation in committed comparison.json")
    total_b = 0
    raw_b = 0
    for r in records:
        s, e = r["start"], r["end"]
        require(img.ends.get(s) == e, f"FDE extent mismatch at {hex(s)}")
        src = meta["sources"][r["source"]]
        body = bodies[src["offset"] : src["offset"] + src["length"]]
        require(sha(body) == r["source_body_sha256"], f"source body hash mismatch at {hex(s)}")
        tb = img.body(s)
        require(sha(tb) == r["target_body_sha256"], f"target body hash mismatch at {hex(s)}")
        chk = D.compare(body, tb, r["relocations"])
        require(chk["relocation_qualified"], f"reloc compare failed at {hex(s)}")
        has_lit = False
        for f, w in zip(r["relocations"], r["refers"]):
            res = D.refers(img, s, f["offset"], tuple(w))
            require(res is not False, f"operand mismatch at {hex(s)}+{f['offset']}")
            if res is True:
                has_lit = True
        if D.own(r["symbol"]):
            require(has_lit, f"first-party record lacks literal/table witness at {hex(s)}")
        total_b += e - s
        raw_b += chk["raw_equal_bytes"]
    require(total_b == meta["total_bytes"] and raw_b == meta["raw_equal_bytes"], "summary totals mismatch")
    return meta


def window_for(r: dict, again: set[int]) -> dict:
    s, e = r["start"], r["end"]
    mine = D.own(r["symbol"])
    named = D.types(r)
    parent = re.findall(r"\.\.(\w+?)(?:\$GT\$|\$u20\$as)", r["symbol"]) if mine else []
    attributed = mine or bool(named)
    what = (
        f"Direct Deserialize for {parent[0]}"
        if parent
        else f"Direct decoder of {', '.join(named[:4])} ({r['symbol']})"
        if named
        else f"serde/rmp-serde/serde_json direct generic instance ({r['symbol']})"
    )
    extra = {} if mine else {"dependency": "vendored-crates"}
    ev = f"{REL}/comparison.json"
    return {
        "id": f"node115-i3912-direct-action-de-{s:x}",
        "label": what,
        "component": "action-wire" if attributed and not (mine and "types..L1Map$LT$" in r["symbol"]) else "foundation",
        **extra,
        "target": "node115",
        "start": s,
        "end": e,
        "target_body_sha256": r["target_body_sha256"],
        "source": {
            "path": f"{REL}/bodies.bin",
            "encoding": "binary",
            "offset": r["source_offset"],
            "length": e - s,
            "body_sha256": r["source_body_sha256"],
        },
        "source_kind": ("first-party clean-room rebuild" if mine else "published-crate rebuild")
        + (" (reused for an additional target copy of the same compiled body)" if s in again else ""),
        "boundary_basis": "Complete #115 .text FDE; " + D.BASIS.get(r["basis"], "verified operands") + "; Rule-H callee-checked",
        "evidence": ev,
        "relocations": {"path": ev, "pointer": ["sources", r["source"], "relocations"]},
    }


def register_windows(meta: dict) -> tuple[int, int]:
    shard = json.loads(SHARD.read_text(encoding="utf-8"))
    shard["windows"] = [w for w in shard["windows"] if not w["source"]["path"].startswith(REL + "/")]
    spans = taken_spans()
    again = D.reused(meta["records"])
    added = []
    for r in meta["records"]:
        if not overlaps(spans, r["start"], r["end"]):
            added.append(window_for(r, again))
    shard["windows"].extend(added)
    shard["windows"].sort(key=lambda w: (w["start"], w["id"]))
    SHARD.write_text(json.dumps(shard, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")

    idx = json.loads(INDEX.read_text(encoding="utf-8"))
    for fname in ("bodies.bin", "comparison.json"):
        idx["evidence_sha256"][f"{REL}/{fname}"] = sha((HERE / fname).read_bytes())
    INDEX.write_text(json.dumps(idx, separators=(",", ":")) + "\n", encoding="utf-8")
    return len(added), sum(w["end"] - w["start"] for w in added)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, help="Build harness into DIR (or reuse prebuilt deps with --deps)")
    ap.add_argument("--deps", type=Path, help="Use existing compiled release/deps directory")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()

    img = D.Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
    if args.build or args.deps:
        deps = args.deps if args.deps else compile_harness(args.build)
        stored = by_start((HERE / "bodies.bin").read_bytes(), json.loads((HERE / "comparison.json").read_text(encoding="utf-8")))
        bodies, meta = collect_matches(img, deps, None if args.write else set(stored) - SUPERSEDED)
        if args.write:
            (HERE / "bodies.bin").write_bytes(bodies)
            (HERE / "comparison.json").write_text(json.dumps(meta, separators=(",", ":")) + "\n", encoding="utf-8")
        else:
            fresh = by_start(bodies, meta)
            differ = [hex(s) for s in stored.keys() | fresh.keys() if s not in SUPERSEDED and stored.get(s) != fresh.get(s)]
            require(not differ, f"drift vs fresh build at {sorted(differ)}")
            print(f"BUILD: {len(fresh)} of {len(stored)} records rebuilt equal; superseded: {[hex(s) for s in SUPERSEDED]}")

    meta = verify_committed(img)
    if args.register:
        n, nb = register_windows(meta)
        print(f"REGISTERED: {n} Rule-H-strict windows ({nb:,} B)")
    print(
        f"PASS: {meta['record_count']} Rule-H-strict #115 FDEs ({meta['total_bytes']:,} B, "
        f"raw-equal={meta['raw_equal_bytes']:,} B, first-party={meta['first_party_count']}w/{meta['first_party_bytes']:,} B, "
        f"rule_h_withheld={meta['rule_h_withheld_count']}w/{meta['rule_h_withheld_bytes']:,} B)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
