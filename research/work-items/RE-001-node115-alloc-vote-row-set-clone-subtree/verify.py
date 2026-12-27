"""RE-001 node 115: BTreeMap<Row, ()> clone_subtree 0x521b040 (key-only map of the 0x110-byte vote row).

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

TARGETS = [
    (0x521b040, 1158, "13clone_subtree", "3RowuNtNt", "foundation", "rust-alloc",
     "alloc (rustc 1.95.0 sysroot) BTreeMap<Row, ()> clone_subtree (key-only map, BTreeSet<Row> or BTreeMap<Row, ()>), Row = vote row (Option<VoteGlobalAction>, L1Map<VoteGlobalAction, P2>) 0x110 B, cloned out of line by 0x5152bb0 [P2 stand-in]"),
]
# Calls whose node destination is fixed: a compiled relocation symbol containing the key must reach this FDE start.
EXPECT = [
    ("3RowNtNtCs", 0x5152bb0),
    ("13clone_subtree", 0x521b040),
    ("_Unwind_Resume", 0x63f0a50),
]
FIXED = {0x5152bb0: "5Clone5clone"}

def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(log):
    from elftools.elf.elffile import ELFFile
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0")
        env.pop("RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--lib", "-q", "--", "-Csave-temps", "-Csymbol-mangling-version=v0"]
        subprocess.run(cmd, cwd=HERE / "harness", env=env, check=True, stderr=subprocess.DEVNULL)
        log.append("$ cd harness; CARGO_INCREMENTAL=0 " + " ".join(cmd))
        funcs = {}
        deps = Path(tmp, "release", "deps")
        for p in sorted(deps.glob("cv.*.rcgu.o")):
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


SIZES = {t[2]: t[1] for t in TARGETS}


def pick(funcs, fam, key):
    out = [(n, v) for n, v in funcs.items() if fam in n and key in n and len(v[0]) == SIZES[fam]]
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
        name, (body, rel) = pick(funcs, kind, key)
        s, e = img.fde(start)
        if (s, e - s) != (start, size) or len(body) != size:
            raise SystemExit("size mismatch at 0x%x" % start)
        t, diff, raw = compare(img, start, body, rel)
        log.append("0x%x %d B  %s  non-relocation diffs %d  raw-equal %d/%d  relocations %d" % (start, size, name[-72:], len(diff), raw, size, len(rel)))
        if diff:
            raise SystemExit("code differs at 0x%x" % start)
        bind_calls(img, start, rel, log)
        rec = {"id": "node115-alloc-vote-row-set-clone-subtree-%x" % start, "label": "%s (0x%x)" % (what, start), "component": comp}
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


EXPECTED_README_MD_EXACT = ['# RE-001 node 115: BTreeMap<Row, ()> clone_subtree of the vote row (0x521b040)', '', '- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', '- Claim: one complete .eh_frame FDE, 0x521b040..0x521b4c6 (1,158 B), matches a rustc 1.95.0 rebuild in every byte', "  outside its relocation fields (1,023 raw-equal, 34 relocation fields; offline.log). Library code (alloc's", '  BTreeMap clone_subtree), registered with component foundation and dependency rust-alloc, like the vote-row clone', '  packet it builds on.', '- Static ELF reads and an offline build only; the node was not executed.', '', '## Observations', '', '- 0x521b040 is a key-only clone_subtree: leaf 0xbc0 B, internal node 0xc20 B, eleven 0x110-byte keys at +0, parent at', '  +0xbb0, len at +0xbba, edges at +0xbc0. Each key is cloned by a call to 0x5152bb0 into a stack temporary.', '- 0x5152bb0 (registered, RE-010-i3924-vote-row-clone) clones the vote row (Option<VoteGlobalAction>,', '  L1Map<VoteGlobalAction, P2>); that packet records that both of its call sites lie in 0x521b040.', '', '## Rebuild', '', 'harness/ is the RE-010-i3924-vote-row-clone harness (MIT) with one extra line in keep():', '`<BTreeMap<Row, ()> as Clone>::clone`. Build as there: cargo +1.95.0 rustc --release --offline --locked --lib --', '-Csave-temps -Csymbol-mangling-version=v0, thin LTO, overflow checks, 16 codegen units, CARGO_INCREMENTAL=0.', 'The instance comes from unit 01 with the Row clone kept out of line, as in the node. The verify.py relocation binding', 'checks that the Row clone symbol reaches 0x5152bb0, the recursive calls reach 0x521b040 and _Unwind_Resume 0x63f0a50.', '', '## Commands', '', '- python3 research/work-items/RE-001-node115-alloc-vote-row-set-clone-subtree/verify.py (replay against the node)', '- python3 research/work-items/RE-001-node115-alloc-vote-row-set-clone-subtree/verify.py --build (fresh offline rebuild equals rebuilt.hex)', '- python3 tools/run_tests.py --only tests/test_node115_alloc_vote_row_set_clone_subtree.py', '', 'offline.log holds the output of verify.py --write.', '', '## Unknowns', '', '- BTreeSet<Row> and BTreeMap<Row, ()> give the same instance; which one the node uses is not known.', '- P2 is a stand-in (see RE-010-i3924-vote-row-clone); the row type owner is not identified.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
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
