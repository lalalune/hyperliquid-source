//! Unused. rustc merges the smallest units of a crate first; modules of this number and size make it put the
//! helpers of `Vec` in another unit than `build_mode`, as in the far larger crate of the node. Not recovered source.
macro_rules! unit {
    ($($name:ident $i:literal)*) => { $(pub mod $name {
        unit!(@ $i, f0 0 "q0", f1 1 "q1", f2 2 "q2", f3 3 "q3", f4 4 "q4", f5 5 "q5");
    })* };
    (@ $i:literal, $($f:ident $j:literal $q:literal),*) => { $(pub fn $f(s: &str, n: usize) -> String {
        let mut v: Vec<u8> = Vec::new();
        for b in s.bytes().take(n + $j) {
            v.push(b ^ ($i * 5 + $j));
        }
        let t = format!("{}-{}-{:?}", s, n, v);
        if t.contains($q) {
            t[1..].to_owned()
        } else {
            t
        }
    })* };
}

unit!(z0 0 z1 1 z2 2 z3 3 z4 4 z5 5 z6 6 z7 7 z8 8 z9 9 z10 10 z11 11 z12 12 z13 13 z14 14 z15 15 z16 16 z17 17
      z18 18 z19 19 z20 20 z21 21 z22 22 z23 23);
