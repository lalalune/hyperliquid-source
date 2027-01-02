"""RE-001 alloc: Vec<(Oid, UntriggeredOrder<M>)>::from_iter, node #115 0x5b7ece0 and 0x5b931c0 (1,643 B each).

CALLER maps each target to its node callers: the L1Map from_iter copies (0x4d55220 / 0x4d54d50 under the registered From impl
0x58c2440 / 0x58c25f0; 0x2cfcad0 and 0x2cfd920 for the dedup). The dedup comes from a build with 3 codegen units.

    verify.py            replay: compare rebuilt.hex with the target at every record (relocation fields masked)
    verify.py --build    rebuild harness/ (cargo, offline, locked) and check that the compiled bodies equal rebuilt.hex
    verify.py --write    rebuild and rewrite rebuilt.hex, records.json and offline.log
"""
import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

LBL = ("alloc (rustc 1.95.0) Vec<(Oid, UntriggeredOrder<%s>)>::from_iter over Map<L1Map IntoIter<Oid, TriggerOrder>, wrap in "
       "UntriggeredOrder::Trigger>, called by the L1Map from_iter of the BookUserState From impl [type names from the book model; "
       "market instance paired by address order only]")
DEDUP = ("alloc (rustc 1.95.0) Vec<(Oid, UntriggeredOrder<M>)>::dedup_by keep-last closure of L1Map::from_iter, shared by the "
         "two L1Map from_iter copies 0x2cfcad0 and 0x2cfd920 [type names from the book model; 3-unit build]")
TARGETS = [
    (0x5b7ece0, 1643, "14spec_from_iter", "10PerpMarket", "orderbook", "rust-alloc", LBL % "PerpMarket", None),
    (0x5b931c0, 1643, "14spec_from_iter", "10SpotMarket", "orderbook", "rust-alloc", LBL % "SpotMarket", None),
    (0x2319400, 1164, "8dedup_by", "", "orderbook", "rust-alloc", DEDUP, 3),
]
EXPECT = [
    ("_Unwind_Resume", 0x63f0a50),
]
CALLER = {0x5b7ece0: [0x4d55220], 0x5b931c0: [0x4d54d50], 0x2319400: [0x2cfcad0, 0x2cfd920]}
FROM_ITER = {}
FIXED = {}

def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(log, cgu=None):
    from elftools.elf.elffile import ELFFile
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0")
        env.pop("RUSTFLAGS", None)
        if cgu:
            env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = str(cgu)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--lib", "-q", "--", "-Csave-temps", "-Csymbol-mangling-version=v0"]
        subprocess.run(cmd, cwd=HERE / "harness", env=env, check=True, stderr=subprocess.DEVNULL)
        log.append("$ cd harness; CARGO_INCREMENTAL=0 " + ("CARGO_PROFILE_RELEASE_CODEGEN_UNITS=%d " % cgu if cgu else "") + " ".join(cmd))
        funcs = {}
        deps = Path(tmp, "release", "deps")
        for p in sorted(deps.glob("us.*.rcgu.o")):
            if p.name.endswith(".rcgu.o.rcgu.o"):
                continue
            data = p.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            st = elf.get_section_by_name(".symtab")
            for sec in elf.iter_sections():
                if not sec.name.startswith(".text."):
                    continue
                rel = []
                rs = elf.get_section_by_name(".rela" + sec.name)
                for r in (rs.iter_relocations() if rs else []):
                    s = st.get_symbol(r["r_info_sym"])
                    name = s.name
                    if not name and s["st_info"]["type"] == "STT_SECTION":
                        name = elf.get_section(s["st_shndx"]).name
                    rel.append({"offset": r["r_offset"], "kind": r["r_info_type"], "symbol": name or "section", "addend": r["r_addend"]})
                funcs[sec.name[6:] + "@" + p.name.split(".")[-3]] = (sec.data(), rel)
    return funcs


def pick(funcs, fam, key, size):
    if not fam or not key or not isinstance(size, int) or size <= 0:
        raise ValueError("pick requires non-empty family/key and a positive size")
    out = [(n, v) for n, v in funcs.items() if fam in n and key in n and len(v[0]) == size]
    if len(out) != 1:
        raise SystemExit("ambiguous or missing instance %s %s: %d" % (fam, key, len(out)))
    return out[0]


def compare(img, start, body, rel):
    t = bytes(img.blob[img.offset(start):img.offset(start) + len(body)])
    mask = set()
    for r in rel:
        mask.update(range(r["offset"], r["offset"] + 4))
    diff = [i for i in range(len(body)) if i not in mask and body[i] != t[i]]
    raw = sum(1 for i in range(len(body)) if body[i] == t[i])
    return t, diff, raw


def records_from_build(img, log):
    builds = {}
    blob, recs = b"", []
    for start, size, kind, key, comp, dep, what, cgu in TARGETS:
        if cgu not in builds:
            builds[cgu] = build(log, cgu)
        name, (body, rel) = pick(builds[cgu], kind, key, size)
        s, e = img.fde(start)
        if (s, e - s) != (start, size) or len(body) != size:
            raise SystemExit("size mismatch at 0x%x" % start)
        t, diff, raw = compare(img, start, body, rel)
        log.append("0x%x %d B  %s  non-relocation diffs %d  raw-equal %d/%d  relocations %d" % (start, size, name[-72:], len(diff), raw, size, len(rel)))
        if diff:
            raise SystemExit("code differs at 0x%x" % start)
        bind_calls(img, start, rel, log)
        check_caller(img, start, log)
        rec = {"id": "node115-alloc-book-trigger-collect-%x" % start, "label": "%s (0x%x)" % (what, start), "component": comp}
        if dep:
            rec["dependency"] = dep
        rec.update({"source_kind": "sysroot-crate rebuild (rustc 1.95.0)", "start": start, "end": start + size,
                    "target_body_sha256": sha(t), "source_body_sha256": sha(body), "source_offset": len(blob), "source_length": size,
                    "raw_equal_bytes": raw, "non_relocation_diffs": 0, "harness_symbol": name,
                    "codegen_units": cgu or 16, "relocations": rel})
        recs.append(rec)
        blob += body
    return blob, recs


def node_call_targets(img, start, rel):
    out = []
    for r in rel:
        o = img.offset(start + r["offset"])
        disp = int.from_bytes(bytes(img.blob[o:o + 4]), "little", signed=True)
        out.append(start + r["offset"] + 4 + disp)
    return out


def r_is_call(rel, tg, t):
    return any(x == t and r["kind"] in (2, 4) and "_RN" in r["symbol"] for r, x in zip(rel, tg))


def bind_calls(img, start, rel, log):
    tg = node_call_targets(img, start, rel)
    seen = {}
    for r, t in zip(rel, tg):
        r["node_target"] = t
        prev = seen.setdefault(r["symbol"], t)
        if prev != t:
            raise SystemExit("symbol %s reaches 0x%x and 0x%x" % (r["symbol"], prev, t))
        for key, va in EXPECT:
            if key in r["symbol"] and va is not None and t != va:
                raise SystemExit("%s -> 0x%x, expected 0x%x" % (r["symbol"][:80], t, va))
        if "9from_iter" in r["symbol"] and start in FROM_ITER and t != FROM_ITER[start]:
            raise SystemExit("from_iter -> 0x%x, expected 0x%x" % (t, FROM_ITER[start]))
        if t in FIXED and FIXED[t] not in r["symbol"]:
            raise SystemExit("0x%x reached by %s" % (t, r["symbol"][:80]))
    if len(set(seen.values())) != len(seen):
        raise SystemExit("two compiled symbols reach one node address at 0x%x" % start)
    code = 0
    for t in set(tg):
        try:
            fs = img.fde(t)[0]
        except Exception:
            continue
        if fs is not None and fs != t and r_is_call(rel, tg, t):
            raise SystemExit("call target 0x%x is not an FDE start" % t)
        code += fs == t
    log.append("0x%x: %d distinct targets are FDE starts" % (start, code))
    log.append("0x%x relocations: %d fields, %d distinct symbols, each reaching one node address: %s" % (
        start, len(rel), len(seen), ", ".join("0x%x" % t for t in sorted(set(tg)))))


def check_caller(img, start, log):
    """Each expected parent FDE contains a rel32 call to start."""
    out = []
    for p in CALLER[start]:
        ps, pe = img.fde(p)
        code = bytes(img.blob[img.offset(ps):img.offset(pe)])
        sites = [ps + i for i in range(len(code) - 4) if code[i] == 0xE8
                 and ps + i + 5 + int.from_bytes(code[i + 1:i + 5], "little", signed=True) == start]
        if not sites:
            raise SystemExit("0x%x does not call 0x%x" % (p, start))
        log.append("0x%x called from 0x%x at %s" % (start, p, ", ".join("0x%x" % x for x in sites)))
        out += sites
    return out


def replay(img, blob, recs):
    bad = 0
    for r in recs:
        body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
        t, diff, raw = compare(img, r["start"], body, r["relocations"])
        ok = sha(body) == r["source_body_sha256"] and sha(t) == r["target_body_sha256"] and not diff and raw == r["raw_equal_bytes"]
        ok = ok and node_call_targets(img, r["start"], r["relocations"]) == [x["node_target"] for x in r["relocations"]]
        bad += not ok
        print("0x%x %s raw-equal %d/%d" % (r["start"], "ok" if ok else "FAIL", raw, len(body)))
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    img = X.load_image()
    hexf, recf = HERE / "rebuilt.hex", HERE / "records.json"
    blob = bytes.fromhex(hexf.read_text().strip()) if hexf.exists() else b""
    recs = json.loads(recf.read_text())["records"] if recf.exists() else []
    if a.build or a.write:
        log = []
        nb, nr = records_from_build(img, log)
        if a.write:
            hexf.write_text(nb.hex() + "\n")
            recf.write_text(json.dumps({"records": nr}, indent=1) + "\n")
            total = sum(r["source_length"] for r in nr)
            raw = sum(r["raw_equal_bytes"] for r in nr)
            log.append("functions %d, bytes %d, raw-equal %d, non-relocation diffs 0" % (len(nr), total, raw))
            (HERE / "offline.log").write_text("\n".join(log) + "\n")
            print("\n".join(log))
            return 0
        if nb != blob or [r["source_body_sha256"] for r in nr] != [r["source_body_sha256"] for r in recs]:
            print("rebuild differs from rebuilt.hex")
            return 1
        print("rebuild equals rebuilt.hex (%d functions)" % len(nr))
    return 1 if replay(img, blob, recs) else 0


if __name__ == "__main__":
    sys.exit(main())
