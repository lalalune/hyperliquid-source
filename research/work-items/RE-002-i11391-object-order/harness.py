#!/usr/bin/env python3
"""Controls for objects.py on builds whose objects are known (nothing is executed).

    python3 harness.py --build OUT                      # module probe at 8, 16, 32, 64 units
    python3 harness.py [--write] OUT [REQUESTS=UNITS ...]

The probe is a generated std-only crate of 80 modules with generic collection code, so
that every tested codegen-units value is a binding cap. REQUESTS roots are builds of the
requests harness by RE-002-i11391-codegen-units-sweep/cgu_build.sh (35 modules at most).
Truth: a function of the linked, unstripped executable belongs to the post-ThinLTO object
that defines its symbol. The label model repeats the state of #115: 47 % of the functions
get no name, a named one gets the name of a random function with the same masked body, and
10 % of the names are replaced by an unrelated one (#115 has 5 to 11 % misfits).
"""
import bisect
import collections
import glob
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import objects as O

HERE = Path(__file__).resolve().parent
MODULES, UNITS = 80, (8, 16, 32, 64)
NOISE = 0.10
FIELDS = ["u8", "u16", "u32", "u64", "i64", "f64", "String", "Vec<u32>", "Option<Box<u64>>", "(u64, u32)", "[u16; 5]"]


def source():
    out = ["use std::hint::black_box;"]
    for i in range(MODULES):
        f = [FIELDS[(i * 7 + j * (3 + i % 5)) % len(FIELDS)] for j in range(3 + i % 4)]
        decl = ", ".join(f"pub f{j}: {t}" for j, t in enumerate(f))
        out.append(f"""pub mod m{i:02} {{
    use std::collections::{{BTreeMap, HashMap, VecDeque}};
    #[derive(Debug, Clone, PartialEq, Default)]
    pub struct Row {{ pub key: u64, {decl} }}
    #[derive(Debug, Clone, PartialEq)]
    pub enum Event {{ Add(Row), Many(Vec<Row>), Tag(String, u{8 << (i % 4)}), Stop }}
    #[derive(Debug)]
    pub struct Error {{ pub at: usize, pub text: String }}
    impl std::fmt::Display for Error {{
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{ write!(f, "m{i} {{}} {{}}", self.at, self.text) }}
    }}
    impl std::error::Error for Error {{}}
    #[inline(never)]
    pub fn sort(v: &mut Vec<Row>) {{ v.sort_by_key(|r| r.key.wrapping_mul({2 * i + 3})); v.dedup(); }}
    #[inline(never)]
    pub fn index(v: Vec<Row>) -> BTreeMap<u64, Row> {{ v.into_iter().map(|r| (r.key ^ {i}, r)).collect() }}
    #[inline(never)]
    pub fn take(m: &mut BTreeMap<u64, Row>, k: u64) -> Option<Event> {{ m.remove(&k).map(Event::Add) }}
    #[inline(never)]
    pub fn hash(v: &[Row]) -> HashMap<String, Row> {{ v.iter().map(|r| (format!("{{:?}}", r), r.clone())).collect() }}
    #[inline(never)]
    pub fn queue(q: &mut VecDeque<Event>, e: &Event) -> Result<usize, Box<dyn std::error::Error>> {{
        if q.len() > {100 + i} {{ return Err(Box::new(Error {{ at: q.len(), text: format!("{{:?}}", e) }})); }}
        q.push_back(e.clone());
        Ok(q.iter().filter(|x| *x == e).count())
    }}
    pub fn run(n: u64) {{
        let mut v: Vec<Row> = (0..n).map(|k| Row {{ key: k, ..Default::default() }}).collect();
        sort(&mut v);
        let h = hash(&v);
        let mut m = index(v);
        let mut q = VecDeque::new();
        while let Some(e) = take(&mut m, n) {{ let _ = queue(&mut q, &e).map_err(|x| println!("{{}}", x)); }}
        super::black_box((h, m, q));
    }}
}}""")
    out.append("fn main() { let n = std::env::args().count() as u64;")
    out += [f"    m{i:02}::run(n);" for i in range(MODULES)]
    return "\n".join(out + ["}", ""])


def build(out):
    src = Path(out, "probe")
    (src / "src").mkdir(parents=True)
    (src / "Cargo.toml").write_text('[package]\nname = "requests"\nversion = "0.0.0"\nedition = "2021"\n[workspace]\n'
                                    '[profile.release]\nopt-level = 3\nlto = "thin"\noverflow-checks = true\n')
    (src / "src/main.rs").write_text(source())
    for u in UNITS:
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_INCREMENTAL="0",
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(u), CARGO_TARGET_DIR=str(Path(out, str(u)).resolve()))
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--manifest-path", str(src / "Cargo.toml")],
                       check=True, env=env)


def nm(path):
    for line in subprocess.run(["nm", "--defined-only", path], check=True, capture_output=True, text=True).stdout.splitlines():
        a, t, n = line.split(maxsplit=2)
        if t in "tTwW":
            yield int(a, 16), n


def own_crate(p):
    """crate of requests-<h>[.<crate>-<h>].<crate>.<h>-cgu.N..."""
    return re.match(r"requests-[0-9a-f]+\.([^.]+?)(-[0-9a-f]{16})?\.", os.path.basename(p))[1]


def control(root, units, crate):
    objs = sorted(glob.glob(os.path.join(root, "release/deps/requests-*-cgu.*.rcgu.o")))
    objs = sorted(p for p in objs if p + ".rcgu.o" not in objs)
    owner = collections.defaultdict(set)
    for k, p in enumerate(objs):
        for _, n in nm(p):
            owner[n].add(k)
    exe = Path(root, "release/requests")
    b, at = exe.read_bytes(), collections.defaultdict(list)
    for a, n in nm(str(exe)):
        at[a].append(n)
    fns = [(a, z) for a, z in O.functions(b) if a in at]
    truth = []
    for a, _ in fns:
        k = set().union(*(owner.get(n, set()) for n in at[a]))
        truth.append(next(iter(k)) if len(k) == 1 else None)
    known = [t for t in truth if t is not None]
    descents = sum(x > y for x, y in zip(known, known[1:]))
    last = None
    for i, t in enumerate(truth):           # a symbol defined in several objects: its neighbours decide
        last = truth[i] = t if t is not None else last
    mine = {k for k, p in enumerate(objs) if own_crate(p) == crate}
    sel = [i for i, t in enumerate(truth) if t in mine]
    lo, hi = sel[0], sel[-1] + 1
    s = O.C.sections(b)
    _, ta, to, _ = s[".text"]
    names = [O.coarse(at[a][0]) for a, _ in fns[lo:hi]]
    dig = [O.body(b[a - ta + to:a - ta + to + z], a) for a, z in fns[lo:hi]]
    t = truth[lo:hi]
    inv = sum(x > y and p == q for x, y, p, q in zip(names, names[1:], t, t[1:]))
    edge = [i for i in range(1, len(t)) if t[i] != t[i - 1]]
    by = collections.defaultdict(list)
    for k, h in zip(names, dig):
        if O.usable(k):
            by[h].append(k)
    pool = [k for v in by.values() for k in v]
    rows = {}
    for lam in O.LAMS:
        got = []
        for seed in (1, 2, 3):
            rnd = random.Random(seed)
            lab = [rnd.choice(by[h]) if O.usable(k) and rnd.random() >= .47 else None for k, h in zip(names, dig)]
            lab = [rnd.choice(pool) if k and rnd.random() < NOISE else k for k in lab]
            cand = O.candidates(lab, dig)
            pos = [i for i, c in enumerate(cand) if c]
            starts = O.passes(cand, lam)[0][1:]
            # a start is true if an object begins within 5 named functions of it
            got.append([len(starts) + 1, sum(any(pos[max(0, bisect.bisect_left(pos, x) - 5)] < e <= pos[min(
                len(pos) - 1, bisect.bisect_left(pos, x) + 5)] for e in edge) for x in starts)])
        rows[str(lam)] = got
    size = sorted(collections.Counter(t).values())
    return {"crate": crate, "units": units, "objects_in_link": len(set(t)), "functions": len(t),
            "smallest_objects": size[:6], "text_object_order_descents": descents,
            "name_order_inversions_inside_objects": inv, "passes_and_true_starts": rows}


def main(argv):
    if argv[0] == "--build":
        return build(argv[1])
    args = [a for a in argv if not a.startswith("--")]
    doc = [control(os.path.join(args[0], str(u)), u, "requests") for u in UNITS]
    doc += [control(r, int(u), "deps_requests") for r, u in (a.rsplit("=", 1) for a in args[1:])]
    for d in doc:
        print(f"{d['crate']:13s} units {d['units']:3d}: objects {d['objects_in_link']}, functions {d['functions']}, "
              f"smallest {d['smallest_objects']}, object-order descents {d['text_object_order_descents']}, "
              f"name inversions {d['name_order_inversions_inside_objects']}")
        for lam, g in d["passes_and_true_starts"].items():
            print(f"    lam {lam:>2s}: passes " + ", ".join(f"{n} ({ok} of {n - 1} starts true)" for n, ok in g))
    if "--write" in argv:
        (HERE / "harness.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    return doc


if __name__ == "__main__":
    main(sys.argv[1:])
