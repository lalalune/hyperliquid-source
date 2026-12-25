#!/usr/bin/env python3
"""Rebuild source variants of the harness and compare 0x22f6090 (negative results for the README)."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

S, E = "l1/src/side_sz.rs", "ext/src/lib.rs"
VARIANTS = {
    "as committed": [],
    "taker: &bool, side flipped with if": [
        (S, "taker: &Side", "taker: &bool"),
        (S, "let s = if *taker == s { Side::A } else { Side::B };", "let s = if *taker { match s { Side::A => Side::B, Side::B => Side::A } } else { s };"),
    ],
    "at read inside the call arguments": [(S, "        let m = &*m;\n        let at = *at;\n        let v = user_sz(m, user, at);", "        let v = user_sz(m, user, *at);")],
    "at bound before the call, m not reborrowed": [(S, "        let m = &*m;\n", "")],
    "user passed by reference": [(E, "user: [u8; 20], at: u64", "user: &[u8; 20], at: u64"), (S, "user_sz(m, user, at)", "user_sz(m, &user, at)")],
    "Walk repr(C) in offset order": [(S, "pub struct Walk {\n    pub user: [u8; 20],\n    pub diff: Option<i64>,\n    pub val: u64,\n    pub b: Option<u64>,\n    pub cloid: Option<[u8; 16]>,\n    pub e: Option<E>,\n    pub d: D,\n    pub c: Option<u64>,\n}", "#[repr(C)]\npub struct Walk {\n    pub diff: Option<i64>,\n    pub b: Option<u64>,\n    pub c: Option<u64>,\n    pub d: D,\n    pub e: Option<E>,\n    pub val: u64,\n    pub user: [u8; 20],\n    pub cloid: Option<[u8; 16]>,\n}")],
}


def main():
    target = verify.Target()
    va = 0x22f6090
    want = target.body(va)
    for name, edits in VARIANTS.items():
        with tempfile.TemporaryDirectory() as tmp:
            h = Path(tmp) / "harness"
            shutil.copytree(verify.HARNESS, h)
            for f, a, b in edits:
                p = h / f
                text = p.read_text()
                if a not in text:
                    raise SystemExit("variant %r: text not found in %s" % (name, f))
                p.write_text(text.replace(a, b))
            verify.HARNESS = h
            built = verify.build()
            verify.HARNESS = PACKET / "harness"
            hits = [n for n in built if "10both_sides" in n]
            body, rels = built[hits[0]]
            if len(body) == len(want):
                d = len(verify.compare(body, want, rels)["non_relocation_difference_offsets"])
                print("%-50s %4d B  %3d differing bytes outside relocations" % (name, len(body), d))
            else:
                print("%-50s %4d B  (target %d B)" % (name, len(body), len(want)))


if __name__ == "__main__":
    main()
