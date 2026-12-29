# SPDX-License-Identifier: MIT
"""Check the actual Rust history projection against #115, including both split exits."""

import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
PACKET = ITEMS / "RE-009-i3923-catchup-cleanup"
EARLIER = ITEMS / "RE-009-node115-abci-catchup-transition"
INPUT = "b774c5480804ae95d6bb81c57937d52084f7af4a62c78def863bc2e351920412"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Rust receives only the three scalar input columns. It emits every key and
# identifies the inserted digest after checking the other 32-byte values.
DRIVER = r"""
use std::{collections::VecDeque, io::BufRead};

fn sample<T>(wrap: fn([u8;32]) -> T, get: fn(&T) -> [u8;32], marker: u8,
             count: usize, tree: bool, height: u64) -> String {
    let mut ring = VecDeque::with_capacity(count + 3);
    for k in [4, 2] {
        ring.push_front((k, wrap([k as u8;32])));
    }
    for i in 3..=count {
        ring.push_back((2*i as u64, wrap([(2*i) as u8;32])));
    }
    assert_eq!(ring.as_slices().0.len(), 2);
    let mut h = engine::History(if tree {
        L1Map::Large(ring.into_iter().collect())
    } else {
        L1Map::Small(ring)
    });
    h.record(height, wrap([marker;32]));
    let rows: Iter<'_, u64, T> = h.0.iter();
    rows.map(|(&k, v)| {
        if get(v) == [marker;32] {
            format!("{k}*")
        } else {
            assert!(k < 256);
            assert_eq!(get(v), [k as u8;32]);
            k.to_string()
        }
    }).collect::<Vec<_>>().join(",")
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace();
        let n = f.next().unwrap().parse().unwrap();
        let tree = f.next().unwrap() == "1";
        let height = f.next().unwrap().parse().unwrap();
        assert!(f.next().is_none());
        let raw = sample(Raw, |r| r.0, 0xcd, n, tree, height);
        let linked = sample(Linked, |r| r.0, 0xfe, n, tree, height);
        println!("{raw}|{linked}");
    }
}
"""


class CatchupHistory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The older probes import sibling modules by short names. Isolate
        # these imports from other discovery tests in the same process.
        with patch.dict(sys.modules), patch.object(sys, "path", [str(PACKET), str(EARLIER), *sys.path]):
            for name in ("build", "layout_build", "layout_backend", "layout_schedule",
                         "thread_probe", "check_catchup", "check_selector", "x86_115"):
                sys.modules.pop(name, None)
            import layout_build
            import check_selector as reference

            source, cls.model = layout_build.projection()
            start = source.index("mod l1_map;")
            stop = source.index("#[repr(C)]\n// Opaque spans", start)
            cls.history = source[start:stop]
            if "unsafe" in cls.history or "extern " in cls.history:
                raise AssertionError("expected only the stand-alone history module")
            image = reference.x.load_image(expected=NODE)
            table = EARLIER / "selector.tsv"
            if hashlib.sha256(table.read_bytes()).hexdigest() != INPUT:
                raise AssertionError("changed #115 fixture")
            cls.rows = {}
            for row in csv.DictReader(table.read_text().splitlines(), delimiter="\t"):
                if int(row["size"]):
                    data = (int(row["size"]), int(row["tree"]), int(row["height"]))
                    cls.rows[row["name"]] = (data, row["observed"].split("|")[-2:])
            cls.calls = {}
            # With 50 retained, the discarded prefix has 31 or 32 keys.
            for n in (80, 81):
                case = reference.SelectorCase(f"prefix-{n-49}", height=10000, size=n, tree=1)
                machine = reference.Selector(image, case)
                result = machine.sample()
                cls.rows[case.name] = ((n, 1, case.height), result.split("|")[-2:])
                cls.calls[case.name] = machine.seen.intersection(
                    {0x2D26200, 0x2D2628C, 0x2D26F46, 0x2D27004})

    @classmethod
    def observe(cls, source):
        # Only safe, independent Rust is built and run. Neither the ELF nor
        # the compile-only selector with external operations is linked here.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "l1_map.rs").write_text(cls.model)
            program = folder / "history.rs"
            program.write_text("#![forbid(unsafe_code)]\n#![allow(dead_code)]\n" + source + DRIVER)
            out = folder / "history"
            subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Coverflow-checks=yes",
                            program, "-o", out], check=True, cwd=folder)
            inputs = "".join(f"{n} {tree} {height}\n" for (n, tree, height), _ in cls.rows.values())
            rows = subprocess.check_output([out], text=True, input=inputs, cwd=folder).splitlines()
            return {k: line.split("|") for k, line in zip(cls.rows, rows, strict=True)}

    def test_retained_keys_and_both_cleanup_branches(self):
        self.assertEqual(len(self.rows), 15)
        self.assertEqual(self.calls["prefix-31"], {0x2D2628C, 0x2D27004})
        self.assertEqual(self.calls["prefix-32"], {0x2D26200, 0x2D26F46})
        actual = self.observe(self.history)
        for name, (_, expected) in self.rows.items():
            with self.subTest(name=name):
                self.assertEqual(actual[name], expected)

    def test_wrong_rank_and_missing_transfers(self):
        self.assertEqual(self.history.count(".nth(49)"), 1)
        changed = self.observe(self.history.replace(".nth(49)", ".nth(48)"))
        self.assertEqual(changed["exactly-fifty"], self.rows["exactly-fifty"][1])
        self.assertEqual([len(t.split(",")) for t in changed["prune"]], [49, 49])
        self.assertEqual([len(t.split(",")) for t in self.rows["prune"][1]], [50, 50])
        parts = self.history.split("self.0 = tail;")
        self.assertEqual(len(parts), 3)
        for small, name, other in ((True, "prefix-31", "prefix-32"), (False, "prefix-32", "prefix-31")):
            first, second = ("drop(tail);", "self.0 = tail;")
            if not small:
                first, second = second, first
            actual = self.observe(parts[0] + first + parts[1] + second + parts[2])
            self.assertEqual(actual[other], self.rows[other][1])
            for got, expected in zip(actual[name], self.rows[name][1], strict=True):
                self.assertNotEqual(got, expected)
                self.assertEqual(len(got.split(",")), 31 if small else 32)


if __name__ == "__main__":
    unittest.main()
