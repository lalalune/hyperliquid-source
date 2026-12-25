#!/usr/bin/env python3
"""Append a deterministic CGU-steering filler to pc/src/lib.rs.

filler.py <pc/src/lib.rs> none|boxed|module

boxed:  70 methods of `impl Big for Box<Fill>` (rustc places trait-impl methods in the
        initial CGU of their self type, so they join Box::<ByteStr>::new_uninit_in).
module: 80 free functions in `pc::filler` (their own initial CGU).
The filler only changes CGU sizes; it does not touch hyper code.
"""
import random
import sys

path, kind = sys.argv[1], sys.argv[2]
src = open(path).read().split("\n// FILLER\n")[0]
rng = random.Random(1)


def bodies(n, sig, base):
    out = []
    for m in range(n):
        out.append(f"#[inline(never)] fn m{m}({sig}, k: u64) -> u64 {{ let x = {base}; let mut a = k;")
        for i in range(600):
            j, c = rng.randrange(64), rng.randrange(1, 1 << 30)
            out.append(f"  a = a.wrapping_mul({c}).rotate_left({i % 63 + 1}) ^ x[{j}]; x[{(j + 7) % 64}] = a.wrapping_add({c});")
        out.append("  a }")
    return out


call, out = "", []
if kind == "boxed":
    n = 70
    out = ["pub struct Fill(pub [u64; 64]);",
           "pub trait Big {" + "".join(f" fn m{m}(&mut self, k: u64) -> u64;" for m in range(n)) + " }",
           "impl Big for Box<Fill> {"] + bodies(n, "&mut self", "&mut self.0") + ["}",
           "#[inline(never)] pub fn fill(n: u64) -> u64 { let mut b: Box<Fill> = Box::new(Fill([n; 64])); let mut s = 0;"
           + "".join(f" s ^= b.m{m}(s);" for m in range(n)) + " s }"]
    call = "std::hint::black_box(fill(n as u64));"
elif kind == "module":
    n = 80
    out = ["pub mod filler {"] + [l.replace("#[inline(never)] fn", "#[inline(never)] pub fn") for l in
                                 bodies(n, "x: &mut [u64; 64]", "x")] + [
        "#[inline(never)] pub fn fill(n: u64) -> u64 { let mut x = [n; 64]; let mut s = 0;"
        + "".join(f" s ^= m{m}(&mut x, s);" for m in range(n)) + " s }", "}"]
    call = "std::hint::black_box(filler::fill(n as u64));"
elif kind != "none":
    sys.exit("kind must be none, boxed or module")
src = src.replace("// FILLER-CALL", "// FILLER-CALL\n    " + call if call else "// FILLER-CALL", 1)
open(path, "w").write(src + "\n// FILLER\n" + "\n".join(out) + ("\n" if out else ""))
