#!/usr/bin/env python3
"""Negative controls: rebuild a scratch copy of the harness with one change each and compare every record.
Usage: controls.py SCRATCH_DIR. The packet sources are never modified. MIT."""
import os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import match  # noqa: E402

CONTROLS = [
    ("unmodified", []),
    ("no-company-modules", [("src/main.rs", "    r += s_u64::run(n);\n", ""), ("src/main.rs", "    r += s_nonzero::run(n);\n", ""), ("src/main.rs", "    r += s_raw_ptr::run(n);\n", ""), ("src/main.rs", "    r += s_opt_ref::run(n);\n", ""), ("src/main.rs", "    r += s_usize::run(n);\n", ""), ("src/main.rs", "    r += s_array_tail::run(n);\n", ""), ("src/main.rs", "    r += s_ptr_tail::run(n);\n", "")]),
    ("real-ref-without-wrapper", [("src/main.rs", "pub mod real_ref {\n    use super::*;\n    pub type U = ([u8; 20], &'static u64);\n    pub type T = ((A, &'static u64), (u64, u64));\n    #[inline(never)]\n    pub fn f1(v: Vec<T>) -> Vec<U> {\n        v.into_iter().map(|((a, b), _): T| (a.0, b)).collect()\n    }\n    pub fn run(n: usize) -> usize {\n        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);\n        f((0..n).map(|_| ((A([1; 20]), &Z), (1, 2))).collect()).len()", "pub mod real_ref {\n    use super::*;\n    pub type U = ([u8; 20], &'static u64);\n    pub type T = (([u8; 20], &'static u64), (u64, u64));\n    #[inline(never)]\n    pub fn f1(v: Vec<T>) -> Vec<U> {\n        v.into_iter().map(|((a, b), _): T| (a, b)).collect()\n    }\n    pub fn run(n: usize) -> usize {\n        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);\n        f((0..n).map(|_| (([1; 20], &Z), (1, 2))).collect()).len()")]),
]


def main():
    scratch = os.path.abspath(sys.argv[1])
    ws, out = os.path.join(scratch, "ws"), os.path.join(scratch, "target")
    data = open(match.TARGET, "rb").read()
    text = next(s for s in match.sections(data) if s["name"] == ".text")
    for cname, edits in CONTROLS:
        shutil.rmtree(ws, ignore_errors=True)
        os.makedirs(os.path.join(ws, "src"))
        for f in ("build.sh", "Cargo.lock", "Cargo.toml", "src/main.rs"):
            shutil.copy(os.path.join(HERE, f), os.path.join(ws, f))
        for path, old, new in edits:
            p = os.path.join(ws, path)
            s = open(p).read()
            assert s.count(old) == 1, (cname, old)
            open(p, "w").write(s.replace(old, new))
        deps = subprocess.run(["bash", os.path.join(ws, "build.sh"), out], capture_output=True, text=True)
        if deps.returncode:
            raise SystemExit(deps.stderr[-2000:])
        deps = deps.stdout.strip()
        objs = list(match.objects(deps))
        res = []
        for name, pat, start, end in match.FUNCS:
            tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
            cands = [o for o in objs if "in_place_collect18from_iter_in_place" in o[0]]
            res.append("%s %s/%d" % (hex(start), sorted(len(o[1]) for o in cands),
                                     sum(match.unmasked_equal(o[1], tgt, o[2]) for o in cands)))
        print("control %s: %s" % (cname, "; ".join(res)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
