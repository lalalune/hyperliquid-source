"""RE-010 #3924: two out-of-line copies of the exchange user-info lookup with a lazy default, node #115.

    verify.py            replay: compare rebuilt.hex with the target at every record (relocation fields masked)
    verify.py --build    rebuild ext.rs + main.rs with rustc 1.95.0 and check that the body equals rebuilt.hex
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

FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021", "-Ccodegen-units=16", "-Clto=thin", "-Awarnings"]
TARGETS = [0x55e8cb0, 0x55feb10]
SIZE = 117
LABEL = ("Exchange user-info lookup: user map at exchange+0x14d8 (IndexMap::get 0x4ef4480, not inlined), "
         "miss returns a LazyLock default row; out-of-line copy (0x{:x})")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(log):
    from elftools.elf.elffile import ELFFile
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        c1 = ["rustc", "+1.95.0", *FLAGS, "--crate-type=rlib", "--crate-name=ext", "--out-dir", tmp, str(HERE / "ext.rs")]
        c2 = ["rustc", "+1.95.0", *FLAGS, "--extern", "ext=" + tmp + "/libext.rlib", "--crate-type=bin", "--crate-name=ui",
              "--emit=obj", "-Csave-temps", "--out-dir", tmp, str(HERE / "main.rs")]
        subprocess.run(c1, check=True)
        subprocess.run(c2, check=True)
        log.append("$ rustc +1.95.0 " + " ".join(FLAGS) + " --crate-type=rlib --crate-name=ext ext.rs")
        log.append("$ rustc +1.95.0 " + " ".join(FLAGS) + " --extern ext=libext.rlib --crate-type=bin --crate-name=ui --emit=obj -Csave-temps main.rs")
        found = []
        for p in sorted(Path(tmp).glob("*.rcgu.o")):
            if "no-opt" in p.name or ".lto." in p.name:
                continue
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            st = elf.get_section_by_name(".symtab")
            for sec in elf.iter_sections():
                if sec.name.startswith(".text.") and "8Exchange9user_info" in sec.name:
                    rel = []
                    rs = elf.get_section_by_name(".rela" + sec.name)
                    for r in (rs.iter_relocations() if rs else []):
                        s = st.get_symbol(r["r_info_sym"])
                        rel.append({"offset": r["r_offset"], "kind": r["r_info_type"], "symbol": s.name or "section", "addend": r["r_addend"]})
                    found.append((sec.name[6:], sec.data(), rel))
    if len(found) != 1:
        raise SystemExit("expected one user_info body, found %d" % len(found))
    return found[0]


def compare(img, start, body, rel):
    t = bytes(img.blob[img.offset(start):img.offset(start) + len(body)])
    mask = set()
    for r in rel:
        mask.update(range(r["offset"], r["offset"] + 4))
    diff = [i for i in range(len(body)) if i not in mask and body[i] != t[i]]
    raw = sum(1 for i in range(len(body)) if body[i] == t[i])
    return t, diff, raw


def records_from_build(img, log):
    name, body, rel = build(log)
    recs = []
    for start in TARGETS:
        s, e = img.fde(start)
        if (s, e - s) != (start, SIZE) or len(body) != SIZE:
            raise SystemExit("size mismatch at 0x%x" % start)
        t, diff, raw = compare(img, start, body, rel)
        log.append("0x%x %d B  %s  non-relocation diffs %d  raw-equal %d/%d  relocations %d" % (start, SIZE, name, len(diff), raw, SIZE, len(rel)))
        if diff:
            raise SystemExit("code differs at 0x%x" % start)
        recs.append({"id": "node115-i3924-user-info-%x" % start, "label": LABEL.format(start), "component": "exchange",
                     "source_kind": "first-party clean-room rebuild", "start": start, "end": start + SIZE,
                     "target_body_sha256": sha(t), "source_body_sha256": sha(body), "source_offset": 0, "source_length": SIZE,
                     "raw_equal_bytes": raw, "non_relocation_diffs": 0, "harness_symbol": name, "relocations": rel})
    return body, recs


def replay(img, blob, recs):
    bad = 0
    for r in recs:
        body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
        t, diff, raw = compare(img, r["start"], body, r["relocations"])
        ok = sha(body) == r["source_body_sha256"] and sha(t) == r["target_body_sha256"] and not diff and raw == r["raw_equal_bytes"]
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
            log.append("functions %d, bytes %d, raw-equal %d, non-relocation diffs 0" % (len(nr), SIZE * len(nr), sum(r["raw_equal_bytes"] for r in nr)))
            (HERE / "offline.log").write_text("\n".join(log) + "\n", encoding="utf-8")
            print("\n".join(log))
            return 0
        if nb != blob:
            print("rebuild differs from rebuilt.hex")
            return 1
        print("rebuild equals rebuilt.hex")
    return 1 if replay(img, blob, recs) else 0


if __name__ == "__main__":
    sys.exit(main())
