#!/usr/bin/env python3
"""Class the licence of every crate directory #115 links (#11389 item 4).

Offline. Inputs: the #11387 crate version table (directory -> candidate releases) and crates-io.json
(licence field per release, written by fetch.py). Writes licences.tsv and prints a summary.
With --local, also compares the license field of any candidate release unpacked in the local cargo
registry (~/.cargo/registry/src) and prints the comparison; that check needs no network either.
"""
import glob, json, os, pathlib, re, sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TABLE = ROOT / "research/work-items/RE-002-i11387-crate-version-table/table.json"
CRATES = HERE / "crates-io.json"
OUT = HERE / "licences.tsv"

PERMISSIVE = {
    "MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib", "Unlicense",
    "CC0-1.0", "0BSD", "Unicode-3.0", "Unicode-DFS-2016", "BSL-1.0", "CDLA-Permissive-2.0",
    "Apache-2.0 WITH LLVM-exception",
}
WEAK = {"MPL-2.0", "LGPL-2.1", "LGPL-3.0", "LGPL-2.1-or-later", "LGPL-3.0-or-later"}


def alternatives(expr):
    """Split an SPDX expression into OR alternatives, each a set of AND terms (no nesting beyond one level)."""
    e = expr.replace("/", " OR ").replace("(", " ").replace(")", " ")
    alts = []
    for alt in re.split(r"\s+OR\s+", e.strip()):
        terms = {t.strip() for t in re.split(r"\s+AND\s+", alt.strip()) if t.strip()}
        alts.append(terms)
    return alts


def klass(expr):
    if not expr:
        return "missing"
    if "WITH" in expr:
        expr = expr.replace("Apache-2.0 WITH LLVM-exception", "Apache-2.0")
    best = None
    for terms in alternatives(expr):
        if terms <= PERMISSIVE:
            return "permissive"
        if terms <= PERMISSIVE | WEAK:
            best = "weak-copyleft"
        elif best is None:
            best = "review"
    return best


def main():
    rows = json.loads(TABLE.read_text(encoding="utf-8"))["rows"]
    lic = json.loads(CRATES.read_text(encoding="utf-8"))
    out = ["directory\tcrate\tstatus\tcandidates\tlicences\tclass\tsame_across_candidates"]
    count = {}
    for r in sorted(rows, key=lambda r: r["directory"]):
        vals = [lic.get(f"{r['crate']} {v}", {}) for v in r["versions"]]
        names = sorted({v.get("license") or ("ERROR" if "error" in v else "-") for v in vals})
        classes = sorted({klass(v.get("license")) for v in vals})
        c = classes[0] if len(classes) == 1 else "mixed:" + "+".join(classes)
        count[c] = count.get(c, 0) + 1
        out.append("\t".join([r["directory"], r["crate"], r["status"], " ".join(r["versions"]),
                              " | ".join(names), c, "yes" if len(names) == 1 else "no"]))
    OUT.write_text("\n".join(out) + "\n", encoding="utf-8")
    print("directories", len(rows), "releases", sum(len(r["versions"]) for r in rows))
    for k in sorted(count):
        print("class", k, count[k])
    for line in out[1:]:
        f = line.split("\t")
        if f[5] != "permissive" or f[6] != "yes":
            print("note", line)
    if "--local" in sys.argv:
        src = glob.glob(os.path.expanduser("~/.cargo/registry/src/*/"))
        agree = differ = 0
        for key, v in sorted(lic.items()):
            crate, ver = key.split(" ")
            for s in src:
                toml = pathlib.Path(s) / f"{crate}-{ver}" / "Cargo.toml"
                if toml.exists():
                    m = re.search(r"^license\s*=\s*\"([^\"]*)\"", toml.read_text(errors="replace", encoding="utf-8"), re.M)
                    local = m.group(1) if m else None
                    if local == v.get("license"):
                        agree += 1
                    else:
                        differ += 1
                        print("local-differs", key, repr(local), repr(v.get("license")))
                    break
        print("local Cargo.toml agree", agree, "differ", differ)


if __name__ == "__main__":
    main()
