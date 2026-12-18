#!/usr/bin/env python3
"""Write one probe program per job of jobs.json into src/bin. --check fails when a file there is stale.

A job names element rows (key and value types, or a row type and null) and operations. Every operation is a small
public function, emitted twice (the second copy starts with b(1u8)), inside mod ballast together with BALLAST plain
integer functions, so that mod ballast is the largest codegen unit and the standard-library generics land in the
other one (Cargo.toml: codegen-units = 2). others = true adds other_tree and other_words, second users of the shared
reserve helpers. The programs are compiled, never run.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
H = chr(35)
PRE = H + '''![allow(dead_code, unused)]
''' + H + '''[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box as b;
type A16 = [u8; 16];
type A20 = [u8; 20];
type A32 = [u8; 32];
''' + H + '''[repr(C)]
pub struct Item([u64; 8]);
unsafe extern "Rust" {
    fn opaque(p: *mut Item);
}
''' + H + '''[unsafe(no_mangle)]
''' + H + '''[inline(never)]
pub extern "C" fn release_item(p: *mut Item) { unsafe { opaque(p) } }
impl Drop for Item {
    fn drop(&mut self) { release_item(self) }
}
'''
OTHERS = H + '''[inline(never)]
pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> { d.into_iter().collect() }
''' + H + '''[inline(never)]
pub fn other_words(d: &[u32]) -> Vec<u32> { d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect() }
'''
OPS = {
    "ring": "(d: VecDeque<%R>) -> Vec<%R> { d.into_iter().collect() }",
    "tree": "(d: BTreeMap<%K, %V>) -> Vec<(%K, %V)> { d.into_iter().collect() }",
    "vtree": "(d: Vec<(%K, %V)>) -> BTreeMap<%K, %V> { d.into_iter().collect() }",
    "rtree": "(d: VecDeque<(%K, %V)>) -> BTreeMap<%K, %V> { d.into_iter().collect() }",
    "ctree": "(d: &BTreeMap<%K, %V>) -> BTreeMap<%K, %V> { d.clone() }",
    "crows": "(d: &Vec<%R>) -> Vec<%R> { d.clone() }",
    "cring": "(d: &VecDeque<%R>) -> VecDeque<%R> { d.clone() }",
    "trows": "(d: &BTreeMap<%K, %V>) -> Vec<(%K, %V)> { d.iter().map(|(k, v)| (k.clone(), v.clone())).collect() }",
    "drows": "(d: &mut Vec<%R>, e: Vec<%R>) { *d = e }",
}
BALLAST = 40


def program(job):
    out, calls = [], []
    for i, (key, value) in enumerate(job["rows"]):
        row = "(%s, %s)" % (key, value) if value is not None else key
        for op in job["ops"]:
            if value is None and "%V" in OPS[op]:
                continue
            body = OPS[op].replace("%R", row).replace("%K", key).replace("%V", value or "")
            for extra in ("", "b(1u8); "):
                name = "%s%d%s" % (op, i, "b" if extra else "a")
                out.append("pub fn " + name + body.replace("{ ", "{ " + extra, 1))
                calls.append("b(ballast::%s as *const ());" % name)
    for i in range(BALLAST):
        steps = "".join("x ^= y.rotate_left(%d); x = x.wrapping_mul(%d); " % (j % 63 + 1, 2 * j + 3 + i) for j in range(700))
        out.append("pub fn f%d(mut x: u64, y: u64) -> u64 { %sx }" % (i, steps))
        calls.append("b(ballast::f%d as *const ());" % i)
    text = PRE + (OTHERS if job["others"] else "")
    if job["others"]:
        calls += ["b(other_tree as fn(_) -> _);", "b(other_words as fn(_) -> _);"]
    nl = chr(10)
    return text + "mod ballast {" + nl + "    use super::*;" + nl + nl.join("    " + f for f in out) + nl + "}" + nl + "fn main() { " + " ".join(calls) + " }" + nl


def main():
    jobs = json.loads((HERE / "jobs.json").read_text())
    stale = []
    for job in jobs:
        path = HERE / "src/bin" / (job["name"] + ".rs")
        text = program(job)
        if "--check" in sys.argv:
            if not path.exists() or path.read_text() != text:
                stale.append(path.name)
        else:
            path.write_text(text)
    if stale:
        sys.exit("stale: " + " ".join(stale))
    print(len(jobs), "programs")


if __name__ == "__main__":
    main()
