"""RE-010 #3924: DelayedAction rmp-serde serializers and the Vec-writer id field helper of node #115.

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
    (0x4d75be0, 865, "13DelayedActionNtNtCsh6URfD2f305_10serde_core3ser9Serialize9serialize", "14FallibleWriterEEB6_",
     "action-wire", None, "DelayedAction Serialize {user, action, id, is_frontend, expires_after, broadcaster} for rmp_serde Serializer<FallibleWriter> (rmp_serde::to_vec)"),
    (0x4d75830, 930, "13DelayedActionNtNtCsh6URfD2f305_10serde_core3ser9Serialize9serialize", "5alloc3vec3VechEEEB6_",
     "action-wire", None, "DelayedAction Serialize {user, action, id, is_frontend, expires_after, broadcaster} for rmp_serde Serializer<Vec<u8>> (unknown-length seq buffer)"),
    (0x4e0f640, 717, "15SerializeStruct15serialize_fieldNtCs", "2IdEB33_",
     "action-dispatch", "vendored-crates", "rmp-serde SerializeStruct::serialize_field id {height, tx_index} for Serializer<Vec<u8>>; twin of 0x4e0d7a0"),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(log):
    from elftools.elf.elffile import ELFFile
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        flags = "-Csave-temps -Csymbol-mangling-version=v0"
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS=flags, CARGO_INCREMENTAL="0")
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"]
        subprocess.run(cmd, cwd=HERE / "harness", env=env, check=True)
        log.append("$ cd harness; CARGO_INCREMENTAL=0 RUSTFLAGS=" + repr(flags) + " " + " ".join(cmd))
        funcs = {}
        deps = Path(tmp, "release", "deps")
        for p in sorted(deps.glob("da-*.rcgu.o")):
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
                    rel.append({"offset": r["r_offset"], "kind": r["r_info_type"], "symbol": s.name or "section", "addend": r["r_addend"]})
                funcs[sec.name[6:]] = (sec.data(), rel)
    return funcs


def pick(funcs, fam, key):
    out = [(n, v) for n, v in funcs.items() if fam in n and n.endswith(key)]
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
        rec = {"id": "node115-i3924-delayed-action-rmp-%x" % start, "label": "%s (0x%x)" % (what, start), "component": comp}
        if dep:
            rec["dependency"] = dep
        rec.update({"source_kind": "published-crate rebuild" if dep else "first-party rebuild", "start": start, "end": start + size,
                    "target_body_sha256": sha(t), "source_body_sha256": sha(body), "source_offset": len(blob), "source_length": size,
                    "raw_equal_bytes": raw, "non_relocation_diffs": 0, "harness_symbol": name, "relocations": rel})
        recs.append(rec)
        blob += body
    return blob, recs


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
    blob = bytes.fromhex(hexf.read_text().strip()) if hexf.exists() else b""
    recs = json.loads(recf.read_text())["records"] if recf.exists() else []
    if a.build or a.write:
        log = []
        nb, nr = records_from_build(img, log)
        if a.write:
            hexf.write_text(nb.hex() + "\n")
            recf.write_text(json.dumps({"records": nr}, indent=1, sort_keys=True) + "\n")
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
