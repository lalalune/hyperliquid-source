#!/usr/bin/env python3
"""RE-005 #3907: time-boxed rebuild attempt of the #115 TcpGreeting writer 0x2cd8270 (negative result).

Compiles harness/tcp.rs (TcpGreeting: bool, two-variant enum, one-variant enum) against harness/lib_tcp.rs (the
VecWriter encoder model of RE-005-node115-serialization-vec-writer-twins plus the bool, u8 and &T impls) in 22
configurations with rustc 1.95.0 and compares each out-of-line `<&Greeting as Encode>::encode` with the 248-byte
target FDE. No configuration reproduces it; results.json records every length and equal-byte count.

    python3 research/work-items/RE-005-i3907-greeting-writer-rebuild-attempt/rebuild.py          # check
    python3 research/work-items/RE-005-i3907-greeting-writer-rebuild-attempt/rebuild.py --write  # regenerate
"""
import hashlib
import itertools
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TW = ROOT / "research/work-items/RE-005-node115-serialization-vec-writer-twins"
sys.path.insert(0, str(TW))
sys.path.insert(0, str(ROOT / "tools"))
import fde_packet as F  # noqa: E402
import x86_115 as X  # noqa: E402

VA, SIZE = 0x2CD8270, 248
SYMBOL = "8GreetingNtB6_6Encode6encode"  # <&Greeting as Encode>::encode::<Vecer>
RESULTS = HERE / "results.json"


def build(units, cfg, lto):
    c = [x for k in cfg for x in ("--cfg", k)]
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        F.rustc("--crate-type=rlib", "--crate-name=size_model", "-Cembed-bitcode=yes", "-Ccodegen-units=1", *c,
                "-o", tmp / "libsize_model.rlib", HERE / "harness/lib_tcp.rs", cwd=tmp)
        extra = [] if lto == "default" else ["-Clto=" + lto]
        F.rustc("--crate-type=bin", "--crate-name=app", *extra, f"-Ccodegen-units={units}", "-Csave-temps", *c,
                "--extern", f"size_model={tmp}/libsize_model.rlib", "--out-dir", tmp, HERE / "harness/tcp.rs", cwd=tmp)
        return [f for o in sorted(tmp.glob("app.*.rcgu.o")) for f in F.Obj(o.read_bytes()).functions()]


def configs():
    out = []
    for flags in itertools.product(("", "bool_u8"), ("", "cast"), ("", "id_plain"), ("", "vinline")):
        out.append((4, ["take_ref", *[f for f in flags if f]], "thin"))
    for units in (1, 2, 16):
        out.append((units, ["take_ref", "cast", "vinline"], "thin"))
    out.append((4, ["ref_never", "cast", "vinline"], "thin"))
    for lto in ("default", "off"):
        out.append((4, ["take_ref", "cast", "vinline"], lto))
    return out


def main():
    img = X.load_image()
    start, end = img.exact_fde(VA)
    if end - start != SIZE:
        raise SystemExit("target FDE is %d bytes" % (end - start))
    target = bytes(img.blob[img.offset(VA):img.offset(VA) + SIZE])
    rows = []
    for units, cfg, lto in configs():
        hits = [(n, b, r) for n, b, r in build(units, cfg, lto) if SYMBOL in n]
        if len(hits) != 1:
            raise SystemExit("%d candidates for %s" % (len(hits), cfg))
        _, body, rel = hits[0]
        mask = {o for r in rel for o in range(r["offset"], r["offset"] + 4)}
        span = min(len(body), SIZE)
        rows.append({"units": units, "lto": lto, "cfg": cfg, "bytes": len(body),
                     "equal_non_relocation_bytes": sum(1 for i in range(span) if i not in mask and body[i] == target[i]),
                     "non_relocation_bytes": span - len([m for m in mask if m < span]),
                     "relocations": len(rel), "sha256": hashlib.sha256(body).hexdigest()})
    match = [r for r in rows if r["bytes"] == SIZE and r["equal_non_relocation_bytes"] == r["non_relocation_bytes"]]
    doc = {"target": {"va": "%#x" % VA, "bytes": SIZE, "sha256": hashlib.sha256(target).hexdigest(),
                      "binary_sha256": X.SHA256},
           "rustc": "1.95.0", "builds": rows, "matching_builds": len(match)}
    text = json.dumps(doc, indent=1) + "\n"
    if "--write" in sys.argv:
        RESULTS.write_text(text, encoding="utf-8")
    elif RESULTS.read_text(encoding="utf-8") != text:
        print("MISMATCH: results.json differs from the rebuilt candidates", file=sys.stderr)
        return 1
    lengths = sorted({r["bytes"] for r in rows})
    print("%d builds, lengths %s, %d reproduce the %d-byte target 0x2cd8270" % (len(rows), lengths, len(match), SIZE))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
