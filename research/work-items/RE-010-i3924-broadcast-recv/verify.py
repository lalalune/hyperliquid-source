"""RE-010 #3924: tokio broadcast channel instances of node #115 (Recv::poll 0x59d6520 and four siblings).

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

STUB = " [payload Ev is a layout stand-in for the node-runtime broadcast item]"
TARGETS = [
    (0x59d6520, 312, "4RecvNtCs", "Future4poll", "node-runtime", "vendored-crates",
     "tokio 1.53.1 (rustc 1.95.0) broadcast Recv<Ev>::poll: recv_ref with the waiter, Lagged/Closed/Pending mapping, "
     "slot value clone (Arc increments) and inlined RecvGuard drop (rem decrement, value drop, parking_lot unlock)" + STUB),
    (0x5969290, 463, "8ReceiverNtCs", "4Drop4drop", "foundation", "vendored-crates",
     "tokio 1.53.1 (rustc 1.95.0) Drop for broadcast Receiver<Ev>: rx_cnt decrement, close notify, drain to tail via recv_ref" + STUB),
    (0x5963aa0, 462, "6SenderNtCs", "4send", "foundation", "vendored-crates",
     "tokio 1.53.1 (rustc 1.95.0) broadcast Sender<Ev>::send: tail lock, slot overwrite (old value dropped), notify_rx" + STUB),
    (0x594de60, 225, "13drop_in_place", "4Slot", "node-runtime", "rust-core",
     "core (rustc 1.95.0) drop glue of the tokio broadcast slot buffer Box<[Mutex<Slot<Ev>>]> (0x30-byte slots)" + STUB),
    (0x5956b80, 148, "13drop_in_placeNtCs", "2bc2EvE", "node-runtime", "rust-core",
     "core (rustc 1.95.0) drop glue of the broadcast payload enum: two Arcs (second optional) or one Arc, drop_slow through the GOT" + STUB),
]
EXPECT = [
    ("_Unwind_Resume", 0x63f0a50),
    ("8recv_ref", 0x59640e0),
    ("2bc2EvEBI_", 0x5956b80),
]
FIELDS = []
FIXED = {}

def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(log):
    from elftools.elf.elffile import ELFFile
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0")
        env.pop("RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--bin", "bc", "-q", "--", "-Csave-temps", "-Csymbol-mangling-version=v0"]
        subprocess.run(cmd, cwd=HERE / "harness", env=env, check=True, stderr=subprocess.DEVNULL)
        log.append("$ cd harness; CARGO_INCREMENTAL=0 " + " ".join(cmd))
        funcs = {}
        deps = Path(tmp, "release", "deps")
        for p in sorted(deps.glob("bc-*.rcgu.o")):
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
    out = [(n, v) for n, v in sorted(funcs.items()) if fam in n and key in n and len(v[0]) == size]
    if not out or len(set(v[0] for _, v in out)) != 1:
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
        rec = {"id": "node115-i3924-broadcast-recv-%x" % start, "label": "%s (0x%x)" % (what, start), "component": comp}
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
        for key, va in FIELDS:
            if key in r["symbol"] and t != va:
                raise SystemExit("%s -> 0x%x, expected 0x%x" % (key, t, va))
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
