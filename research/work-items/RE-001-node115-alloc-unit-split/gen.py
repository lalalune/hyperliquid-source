#!/usr/bin/env python3
"""Write src/bin/<job>.rs for every job in jobs.json (deterministic; --check fails if a file differs).

A job lists row types (key, value) and the operations whose standard-library code it should make rustc emit. Every
operation gets two callers inside mod ballast, the largest codegen unit, so the generic code it calls is compiled in
the other unit and keeps external linkage. others = false leaves out the second element layout of the reserve helper.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OPS = {
    "ring": "(d: VecDeque<%R>) -> Vec<%R> { %Z d.into_iter().collect() }",
    "tree": "(d: BTreeMap<%K, %V>) -> Vec<(%K, %V)> { %Z d.into_iter().collect() }",
    "vtree": "(d: Vec<(%K, %V)>) -> BTreeMap<%K, %V> { %Z d.into_iter().collect() }",
    "rtree": "(d: VecDeque<(%K, %V)>) -> BTreeMap<%K, %V> { %Z d.into_iter().collect() }",
    "ctree": "(d: &BTreeMap<%K, %V>) -> BTreeMap<%K, %V> { %Z d.clone() }",
    "crows": "(d: &Vec<%R>) -> Vec<%R> { %Z d.clone() }",
    "cring": "(d: &VecDeque<%R>) -> VecDeque<%R> { %Z d.clone() }",
    "drows": "(d: &mut Vec<%R>, e: Vec<%R>) { %Z *d = e }",
    "dring": "(d: &mut VecDeque<%R>, e: VecDeque<%R>) { %Z *d = e }",
    "dtree": "(d: &mut BTreeMap<%K, %V>, e: BTreeMap<%K, %V>) { %Z *d = e }",
    "trows": "(d: &BTreeMap<%K, %V>) -> Vec<(%K, %V)> { %Z d.iter().map(|(k, v)| (k.clone(), v.clone())).collect() }",
}
WEIGHT = 48
NL = chr(10)
HASH = chr(35)


def program(job):
    out, calls = [], []
    for i, (key, value) in enumerate(job["types"]):
        row = "(%s, %s)" % (key, value)
        for op in job["ops"]:
            body = OPS[op].replace("%R", row).replace("%K", key).replace("%V", value)
            for tag, mark in (("a", ""), ("b", "b(1u8);")):
                name = "%s%d%s" % (op, i, tag)
                out.append("    pub fn %s%s" % (name, body.replace("%Z ", mark)))
                calls.append("b(ballast::%s as *const ());" % name)
    weight = " ".join("w%d %d;" % (i, i + 1) for i in range(WEIGHT))
    calls += ["b(ballast::w%d as fn(u64, u64) -> u64);" % i for i in range(WEIGHT)]
    if job["others"]:
        calls += ["b(other_tree as fn(_) -> _);", "b(other_words as fn(_) -> _);"]
    head = [HASH + "![allow(dead_code, unused)]", HASH + '[path = "../common.rs"]', "mod common;", "use common::*;", "",
            "mod ballast {", "    use crate::common::*;"]
    tail = ["    crate::common::weight! { %s }" % weight, "}", "", "fn main() {"] + ["    " + c for c in calls] + ["}", ""]
    return NL.join(head + out + tail)


def main():
    jobs = json.loads((HERE / "jobs.json").read_text())
    bad = []
    for job in jobs:
        path = HERE / "src/bin" / (job["name"] + ".rs")
        text = program(job)
        if "--check" in sys.argv:
            if not path.exists() or path.read_text() != text:
                bad.append(path.name)
        else:
            path.write_text(text)
    if bad:
        raise SystemExit("stale: " + " ".join(bad))
    print(len(jobs), "programs")


if __name__ == "__main__":
    main()
