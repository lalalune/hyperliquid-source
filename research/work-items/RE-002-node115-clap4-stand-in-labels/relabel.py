"""Mark windows whose label names clap 4 types as layout stand-ins: #115 links only clap 2.x (MIT).

  python3 relabel.py            print the evidence and every affected window; check that labels carry PREFIX
  python3 relabel.py --write    prepend PREFIX to the labels in research/byte-windows.json and its shards

Evidence printed: counts of clap-related strings in the target. Its clap panic paths are z_vendor/clap/src/app/...
and src/args/arg_builder/... (clap 2.x layout); clap_builder, clap_lex and clap_derive occur nowhere.
"""
import glob, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / "artifacts/node/115/hl-node"
PREFIX = ("layout-equivalent stand-in, concrete type not established; clap 4 is not linked in #115 (its clap is "
          "z_vendor/clap 2.x, no clap_builder or clap_lex): ")
PAT = re.compile(r"clap_builder|clap_lex")


def files():
    return ["research/byte-windows.json"] + sorted(p.relative_to(ROOT).as_posix()
                                                   for p in (ROOT / "research/byte-windows").glob("*.json"))


def main(write):
    data = TARGET.read_bytes()
    for s in (b"clap_builder", b"clap_lex", b"clap_derive", b"z_vendor/clap/src/app/parser.rs",
              b"z_vendor/clap/src/args/arg_builder/option.rs"):
        print("string %-45s %d" % (s.decode(), data.count(s)))
    paths = sorted(set(m.group().decode() for m in re.finditer(rb"z_vendor/clap/src/[a-z_/]+\.rs", data)))
    print("z_vendor/clap paths: %d, e.g. %s" % (len(paths), " ".join(paths[:4])))
    total = missing = 0
    for f in files():
        doc = json.loads((ROOT / f).read_text())
        changed = 0
        for w in doc.get("windows", []):
            if w.get("target") != "node115" or not PAT.search(w["label"]):
                continue
            total += 1
            ok = w["label"].startswith(PREFIX)
            print("%s %#x %4d B %s %s" % ("ok " if ok else "OLD", w["start"], w["end"] - w["start"], f.split("/")[-1],
                                         w["label"][len(PREFIX) if ok else 0:][:90]))
            if not ok:
                missing += 1
                if write:
                    w["label"] = PREFIX + w["label"]
                    changed += 1
        if changed:
            (ROOT / f).write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    print("%d windows name clap_builder or clap_lex; %d without the stand-in prefix%s" % (
        total, missing, " (now written)" if write else ""))
    return 1 if missing and not write else 0


if __name__ == "__main__":
    sys.exit(main("--write" in sys.argv[1:]))
