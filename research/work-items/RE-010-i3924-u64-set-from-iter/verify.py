"""RE-010 #3924: BTreeSet<u64>::from_iter instances 0x53497f0 and 0x5347b00 of node #115 (480 B each).

    verify.py            replay: compare rebuilt.hex with the target at every record (relocation fields masked)
    verify.py --build    rebuild sets.rs and sorts.rs (offline) and check that the compiled bodies equal rebuilt.hex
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

LBL = ("alloc (rustc 1.95.0 sysroot) BTreeSet<u64>::from_iter of the dex-registry key-set GenericShunt (%s): "
       "collect to Vec, insertion sort up to 20 keys, driftsort_main through the GOT, bulk build [iterator is a layout stand-in]")
TARGETS = [
    (0x53497f0, 480, "9from_iter", "5probe4Keys", "dex-registry", "rust-alloc", LBL % "caller 0x50f9920"),
    (0x5347b00, 480, "9from_iter", "5probe5KeysB", "dex-registry", "rust-alloc", LBL % "caller 0x50fb0e0"),
]
# Calls whose node destination is fixed: a compiled relocation symbol containing the key must reach this FDE start.
EXPECT = [
    ("_Unwind_Resume", 0x63f0a50),
    ("14driftsort_main", 0x64e4de8),  # GOT slot; its R_X86_64_RELATIVE entry holds 0x3703d70
    ("25bulk_build_from_sorted_iter", 0x51d16e0),
]
# Per instance: the Vec::from_iter call differs between the two node copies.
VEC_FROM_ITER = {0x53497f0: 0x5b302c0, 0x5347b00: 0x5b30620}
FIXED = {}

def sha(b):
    return hashlib.sha256(b).hexdigest()


FLAGS = ["--crate-type", "bin", "--edition", "2021", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=4", "-Clto=thin", "-Csave-temps", "-Csymbol-mangling-version=v0", "--crate-name", "probe",
         "--cfg", "timed", "-Awarnings"]
SORTS = ["--crate-type", "lib", "--edition", "2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Zshare-generics=yes",
         "--crate-name", "sorts"]
DEPS = ROOT / "research" / "work-items" / "RE-010-node115-end-block-caller" / "harness"


def build(log):
    from elftools.elf.elffile import ELFFile
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        tmp = Path(tmp)
        env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps"), CARGO_INCREMENTAL="0")
        env.pop("RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline", "-p", "probe"]
        subprocess.run(cmd, cwd=DEPS, env=env, check=True)
        log.append("$ cd research/work-items/RE-010-node115-end-block-caller/harness; " + " ".join(cmd))
        deps = tmp / "deps" / "release" / "deps"
        jem, = deps.glob("libtikv_jemallocator-*.rlib")
        cmd = ["rustc", "+1.95.0", *SORTS, str(HERE / "sorts.rs"), "-o", str(tmp / "libsorts.rlib")]
        subprocess.run(cmd, env=dict(env, RUSTC_BOOTSTRAP="1"), check=True)
        log.append("$ RUSTC_BOOTSTRAP=1 rustc +1.95.0 " + " ".join(SORTS) + " sorts.rs")
        out = tmp / "out"
        out.mkdir()
        cmd = ["rustc", "+1.95.0", *FLAGS, "-L", "dependency=%s" % deps, "-L", str(tmp), "--extern", "sorts=%s" % (tmp / "libsorts.rlib"),
               "--extern", "tikv_jemallocator=%s" % jem, str(HERE / "sets.rs")]
        subprocess.run(cmd, cwd=out, env=env, check=True)
        log.append("$ rustc +1.95.0 " + " ".join(FLAGS) + " --extern sorts --extern tikv_jemallocator sets.rs")
        funcs = {}
        for p in sorted(out.glob("probe.*.rcgu.o")):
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
    out = [(n, v) for n, v in funcs.items() if fam in n and key in n and "8BTreeSety" in n and len(v[0]) == size]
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
    funcs = build(log)
    blob, recs = b"", []
    for start, size, kind, key, comp, dep, what in TARGETS:
        name, (body, rel) = pick(funcs, kind, key, size)
        s, e = img.fde(start)
        if (s, e - s) != (start, size) or len(body) != size:
            raise SystemExit("size mismatch at 0x%x" % start)
        t, diff, raw = compare(img, start, body, rel)
        log.append("0x%x %d B  %s  non-relocation diffs %d  raw-equal %d/%d  relocations %d" % (start, size, name[-72:], len(diff), raw, size, len(rel)))
        if diff:
            raise SystemExit("code differs at 0x%x" % start)
        bind_calls(img, start, rel, log)
        rec = {"id": "node115-i3924-u64-set-from-iter-%x" % start, "label": "%s (0x%x)" % (what, start), "component": comp}
        if dep:
            rec["dependency"] = dep
        rec.update({"source_kind": "published-crate rebuild" if dep else "first-party rebuild", "start": start, "end": start + size,
                    "target_body_sha256": sha(t), "source_body_sha256": sha(body), "source_offset": len(blob), "source_length": size,
                    "raw_equal_bytes": raw, "non_relocation_diffs": 0, "harness_symbol": name, "relocations": rel})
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
        if "9from_iter" in r["symbol"] and "3vec" in r["symbol"] and t != VEC_FROM_ITER[start]:
            raise SystemExit("Vec::from_iter -> 0x%x, expected 0x%x" % (t, VEC_FROM_ITER[start]))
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
    blob = bytes.fromhex(hexf.read_text(encoding="utf-8").strip()) if hexf.exists() else b""
    recs = json.loads(recf.read_text(encoding="utf-8"))["records"] if recf.exists() else []
    if a.build or a.write:
        log = []
        nb, nr = records_from_build(img, log)
        if a.write:
            hexf.write_text(nb.hex() + "\n", encoding="utf-8")
            recf.write_text(json.dumps({"records": nr}, indent=1) + "\n", encoding="utf-8")
            total = sum(r["source_length"] for r in nr)
            raw = sum(r["raw_equal_bytes"] for r in nr)
            log.append("functions %d, bytes %d, raw-equal %d, non-relocation diffs 0" % (len(nr), total, raw))
            (HERE / "offline.log").write_text("\n".join(log) + "\n", encoding="utf-8")
            print("\n".join(log))
            return 0
        if nb != blob or [r["source_body_sha256"] for r in nr] != [r["source_body_sha256"] for r in recs]:
            print("rebuild differs from rebuilt.hex")
            return 1
        print("rebuild equals rebuilt.hex (%d functions)" % len(nr))
    return 1 if replay(img, blob, recs) else 0


if __name__ == "__main__":
    sys.exit(main())
