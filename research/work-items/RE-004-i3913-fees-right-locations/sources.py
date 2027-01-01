#!/usr/bin/env python3
"""Copies of committed fees sources whose reports and checks sit at the first-party Locations of node #115. sources.py OUT [NAME...]

Only places move. A checked operation, or the `Location::caller()` of a report, goes unchanged into an inline(always) function in a file with the
path, line and column that #115 records (blank lines and spaces keep it there), and the old place calls that function. In
fees-update-triplets the source already has these files; blank lines alone move its three lines.
"""
import re
import shutil
import sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "research/byte-windows.json").is_file())
W, FEES = ROOT / "research/work-items", ROOT / "src/node115-fees"
NTL, WEI, MOD = "l1/src/qtys/impl_ntl.rs", "l1/src/qtys/impl_wei.rs", "l1/src/qtys/mod.rs"
SCALED, RAW, ENTRY, COMPUTE = "l1/src/scaled_vlm.rs", "l1/src/raw_vlm.rs", "base/src/l1_map/entry.rs", "l1/src/fees/compute.rs"
AT = "pub fn {name}() -> &'static std::panic::Location<'static>"
HERE_ = "std::panic::Location::caller()"
ROW = ("pub fn {name}<K, V>(map: &mut std::collections::VecDeque<(K, V)>, idx: usize) -> &mut (K, V)", "map.get_mut(idx).", 'expect("Out of bounds access")')
SIGNED = ("pub fn {name}(x: u64) -> i64", "i64::try_from(x).", "unwrap()")


def place(root, module_file, spots, visible="pub(crate)"):
    """Write the files of `spots` below ROOT and declare them as modules `at_*` in MODULE_FILE, which must be a crate root in ROOT."""
    files = {}
    for path, line, col, name, signature, before, call in spots:
        files.setdefault(path, []).append((line, col, name, signature, before, call))
    names = []
    for path, rows in files.items():
        lines = ["// The blank lines keep a call at the place that #115 records."]
        for line, col, name, signature, before, call in sorted(rows):
            head = ["#[inline(always)]", signature.format(name=name) + " {"] + ([before] if before else [])
            assert len(lines) + len(head) < line, (path, line)
            lines += [""] * (line - 1 - len(head) - len(lines)) + head + [" " * (col - 1) + call, "}"]
            assert lines[line - 1][col - 1:] == call
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text("\n".join(lines) + "\n")
        name = "at_" + re.sub(r"\W", "_", path[:-3])
        names.append('#[path = "%s"]\n%s mod %s;\n' % (path, visible, name))
    text = (root / module_file).read_text()
    # the declarations go last: inner attributes and documentation stay first
    (root / module_file).write_text(text.rstrip("\n") + "\n" + "".join(names))


def edit(path, *edits):
    text = path.read_text()
    for old, new, count in edits:
        assert text.count(old) == count, (path.name, old, text.count(old))
        text = text.replace(old, new)
    path.write_text(text)


def spot(path, line, col, name, signature, before="", call=HERE_):
    return path, line, col, name, signature, before, call


def tree(packet, out, sub=""):
    shutil.copytree(W / packet / sub, out, ignore=shutil.ignore_patterns("target", "*.json", "*.hex", "*.log", "*.bin", "*.txt", "*.py", "*.sh", "*.md", "MANIFEST*"))
    manifests(out)


# Releases that are on this machine, for two crates that give no code to the compared functions: cc builds nothing (build.sh overrides
# the build script of jemalloc) and libc only names C types for the allocator.
PINS = {
    "cc": ("1.15.0", "6bcc41d6ea6a5a81790848dd0b869637a838ca83a3947105d9d9e415cb25f915",
        "1.14.0", "e2c83b047f9bcb5587644e37662f4d130495e397921920a78a9f7508bb9f9fc9"),
    "libc": ("0.2.192", "8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308",
        "0.2.191", "65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a"),
}


def manifests(out):
    """Absolute paths and the releases of PINS."""
    for path in sorted(out.rglob("Cargo.lock")):
        blocks = path.read_text().split("[[package]]")
        for name, (old, old_sum, new, new_sum) in PINS.items():
            blocks = [b.replace('version = "%s"' % old, 'version = "%s"' % new).replace(old_sum, new_sum) if 'name = "%s"\n' % name in b else b for b in blocks]
        path.write_text("[[package]]".join(blocks))
    for path in sorted(out.rglob("Cargo.toml")):
        path.write_text(re.sub(r'"(?:\.\./)+src/', '"%s/src/' % ROOT, path.read_text()))


P = "crate::at_l1_src_"
ADD = "pub fn {name}(a: u64, b: u64) -> u64"
REPORT = "pub fn {name}(kind: u8)"


def volume_folds(out):
    out.mkdir(parents=True)
    shutil.copy(FEES / "src/volume_fold.rs", out / "lib.rs")
    edit(out / "lib.rs", ("    add(a, b)\n}\n\n#[inline(always)]\nfn fold", "    %sqtys_impl_ntl::ntl(a, b)\n}\n\n#[inline(always)]\nfn fold" % P, 1),
         ("    (add(scaled, a), add(raw, b))\n", "    ({0}scaled_vlm::scaled(scaled, a), {0}raw_vlm::raw(raw, b))\n".format(P), 1),
         ("    add(seed, scaled)\n", "    %sqtys_impl_ntl::ntl(seed, scaled)\n" % P, 1))
    volume_spots(out, "lib.rs")


def volume_spots(out, name):
    place(out, name, [spot(NTL, 682, 1, "ntl", ADD, call="crate::add(a, b)"), spot(SCALED, 16, 21, "scaled", ADD, call="crate::add(a, b)"),
                      spot(RAW, 17, 21, "raw", ADD, call="crate::add(a, b)")])


def schedule_request(out):
    tree("RE-004-node115-schedule-request", out)
    edit(out / "src/lib.rs", ("    add(a, b)\n}\n", "    %sqtys_impl_ntl::ntl(a, b)\n}\n" % P, 1),
         ("    (add(total.0, a), add(total.1, b))\n", "    ({0}scaled_vlm::scaled(total.0, a), {0}raw_vlm::raw(total.1, b))\n".format(P), 1))
    volume_spots(out / "src", "lib.rs")


def referral_total(out):
    out.mkdir(parents=True)
    shutil.copy(FEES / "src/referral_total.rs", out / "lib.rs")
    edit(out / "lib.rs", ("                    report_overflow(0);\n", "                    %sqtys_impl_ntl::report(0);\n" % P, 1))
    place(out, "lib.rs", [spot(NTL, 682, 1, "report", REPORT, call="crate::report_overflow(kind)")])


def probe(out, packet, names, where, line):
    out.mkdir(parents=True)
    text = (W / packet / "probe.rs").read_text()
    (out / "lib.rs").write_text(text.replace("../../../src/node115-fees/src/", ""))
    for name in names:
        shutil.copy(FEES / "src" / name, out / name)
    module = "at_" + re.sub(r"\W", "_", where[:-3])
    sites = 0
    for name in names[1:]:
        text = (out / name).read_text()
        new = re.sub(r"(?m)^( +)(?:volume_fold::)?report_overflow\(0\);$", r"\1crate::%s::report(0);" % module, text)
        sites += new != text
        (out / name).write_text(re.sub(r"(?m)^use super::volume_fold::report_overflow;\n", "", new))
    assert sites
    place(out, "lib.rs", [spot(where, line, 1, "report", REPORT, call="crate::volume_fold::report_overflow(kind)")])


def referral_volume(out):
    probe(out, "RE-004-node115-referral-volume", ["volume_fold.rs", "referral_volume.rs"], NTL, 682)


def stake_delta(out):
    probe(out, "RE-004-node115-stake-delta", ["volume_fold.rs", "referral_volume.rs", "stake_delta.rs"], NTL, 682)


def reward_claim(out):
    probe(out, "RE-004-node115-reward-writer", ["volume_fold.rs", "reward_rows.rs", "reward_claim.rs"], MOD, 835)


def window(packet):
    def build(out):
        tree(packet, out)
        edit(out / "l1_map/src/lib.rs", (HERE_, P + "qtys_impl_ntl::at()", 1))
        place(out / "l1_map/src", "lib.rs", [spot(NTL, 682, 1, "at", AT)])
    return build


def indexed_credit(out):
    shutil.copytree(FEES / "indexed-credit", out, ignore=shutil.ignore_patterns("target", "vendor"))
    path = out / "Cargo.toml"
    text = path.read_text().replace('"vendor/', '"%s/indexed-credit/vendor/' % FEES).replace('path = ".."', 'path = "%s"' % FEES)
    path.write_text(re.sub(r'"\.\./\.\./', '"%s/src/' % ROOT, text))
    dest = "pub fn {name}(dest: &mut u64, amount: u64)"
    edit(out / "src/lib.rs", ("        add(&mut cell.extra, amount);\n", "        %sqtys_impl_ntl::ntl(&mut cell.extra, amount);\n" % P, 1),
         ("        add(&mut cell.credited, amount);\n", "        %sqtys_mod::wei(&mut cell.credited, amount);\n" % P, 1),
         ("        add(ensure(entry(tokens, token)), amount);\n", "        %sqtys_mod::wei(ensure(entry(tokens, token)), amount);\n" % P, 1))
    place(out / "src", "lib.rs", [spot(NTL, 682, 1, "ntl", dest, call="crate::add(dest, amount)"), spot(MOD, 835, 1, "wei", dest, call="crate::add(dest, amount)")])


def distribution(out):
    tree("RE-004-node115-fees-distribution", out, "harness")
    edit(out / "src/wei.rs", ("                overflow(0, Location::caller());\n                old.", "                overflow(0, %sqtys_mod::at());\n                old." % P, 1),
         ("Location::caller()", P + "qtys_impl_wei::at()", 1), ("    panic::Location,\n", "", 1))
    place(out / "src", "main.rs", [spot(MOD, 835, 1, "at", AT), spot(WEI, 6, 1, "at", AT)])


def rows(packet, sub=""):
    def build(out):
        tree(packet, out, sub)
        edit(out / "src/l1_map.rs", ('map.get_mut(idx).expect("Out of bounds access").1', "crate::at_base_src_l1_map_entry::row(map, idx).1", 1))
        spots = [spot(ENTRY, 64, 17, "row", *ROW)]
        if (out / "src/referral_total.rs").is_file():
            edit(out / "src/referral_total.rs", ("                    report_overflow(0);\n", "                    %sqtys_impl_ntl::report(0);\n" % P, 1))
            spots.append(spot(NTL, 682, 1, "report", REPORT, call="crate::referral_total::report_overflow(kind)"))
        place(out / "src", "lib.rs", spots)
    return build


def quote(kind):
    def build(out):
        tree("RE-004-node115-fees-%s-quote-exact" % kind, out, "harness")
        src = out / "fees/src"
        edit(src / "discounts.rs", ("Location::caller()", P + "qtys_impl_ntl::at_682()", 2), ("use std::panic::Location;\n", "", 1))
        edit(src / "quote.rs", ("    i64::try_from(x).unwrap()\n", "    %sqtys_mod::signed(x)\n" % P, 1),
             ("            report_overflow(0, Location::caller());\n            debit", "            report_overflow(0, %sqtys_mod::at_833());\n            debit" % P, 1),
             ("report_overflow(0, Location::caller());", "report_overflow(0, %sqtys_impl_ntl::at_70());" % P, 1), ("use std::panic::Location;\n", "", 1))
        place(src, "lib.rs", [spot(NTL, 682, 1, "at_682", AT), spot(NTL, 70, 1, "at_70", AT), spot(MOD, 833, 1, "at_833", AT), spot(MOD, 847, 1, "signed", *SIGNED)])
    return build


def update_triplets(out):
    tree("RE-004-fees-update-triplets", out, "harness")
    path = out / "Cargo.toml"  # indexmap 2.10.0 and its hash table from the copies in this repository
    vendor = ROOT / "src/node115-risk-spot-hold-release/vendor"
    path.write_text(path.read_text().replace("[patch.crates-io]\n", '[patch.crates-io]\nindexmap = { path = "%s/indexmap-2.10.0" }\n' % vendor))
    for path, text, line in (("l1/src/qtys/impl_ntl.rs", "add_assign!(Ntl);", 682), ("l1/src/qtys/mod.rs", "sums!(Wei);", 835),
                             ("l1/src/scaled_vlm.rs", "        let total = self.cross + self.add;", 16)):
        lines = (out / path).read_text().split("\n")
        now = lines.index(text)
        # above the item that holds the line: rustc 1.95.0 does not see blank lines
        top = next(i for i in range(now, -1, -1) if i == now and text.endswith("!(Ntl);") or i == now and text.startswith("sums") or lines[i].startswith("impl Vlm"))
        lines[top:top] = [""] * (line - 1 - now)
        assert lines[line - 1] == text
        (out / path).write_text("\n".join(lines))


def reassess(out):
    tree("RE-004-node115-fees-reassess", out, "harness")
    text = (out / "src/wei.rs").read_text()
    head, tail = text.split("/// Notional amount.\n")
    assert (head.count("Location::caller()"), tail.count("Location::caller()")) == (2, 1)
    text = head.replace("Location::caller()", P + "qtys_mod::at()") + "/// Notional amount.\n" + tail.replace("Location::caller()", P + "qtys_impl_ntl::at()")
    (out / "src/wei.rs").write_text(text.replace("use std::{ops::AddAssign, panic::Location};", "use std::ops::AddAssign;"))
    place(out / "src", "main.rs", [spot(NTL, 682, 1, "at", AT), spot(MOD, 835, 1, "at", AT)])


def volume_writer(out):
    tree("RE-004-node115-fees-volume-writer", out, "harness")
    path = out / "src/wei.rs"
    edit(path, ("                overflow(0, Location::caller());\n                old.", "                overflow(0, @);\n                old.", 2),
         ("Location::caller()", P + "qtys_impl_wei::at()", 1), ("    panic::Location,\n", "", 1),
         ("        i64::try_from(self.0).unwrap()\n", "        %sqtys_mod::signed(self.0)\n" % P, 1))
    head, tail = path.read_text().split("/// Notional amount.\n")
    path.write_text(head.replace("@", P + "qtys_mod::at()") + "/// Notional amount.\n" + tail.replace("@", P + "qtys_impl_ntl::at()"))
    place(out / "src", "main.rs", [spot(NTL, 682, 1, "at", AT), spot(MOD, 835, 1, "at", AT), spot(MOD, 847, 1, "signed", *SIGNED), spot(WEI, 6, 1, "at", AT)])


def solvency(out):
    tree("RE-004-node115-fees-solvency-leaf", out, "harness")
    path = out / "src/solvency.rs"
    text = path.read_text()
    parts = text.split("Location::caller()")
    assert len(parts) == 4
    path.write_text(parts[0] + P + "qtys_impl_ntl::at_16()" + parts[1] + P + "qtys_impl_ntl::at_16()" + parts[2] + P + "qtys_impl_ntl::at_6()" + parts[3])
    edit(path, ("use std::panic::Location;\n", "", 1), ("n.0.try_into().unwrap()", P + "qtys_mod::signed(n.0)", 1))
    place(out / "src", "main.rs", [spot(NTL, 16, 1, "at_16", AT), spot(NTL, 6, 1, "at_6", AT), spot(MOD, 847, 1, "signed", *SIGNED)])


def stake_gate(out):
    tree("RE-004-node115-fees-stake-gate", out, "harness")
    edit(out / "src/state.rs", ("    ($name:ident) => {", "    ($name:ident, $at:expr) => {", 1), ("Location::caller()", "$at", 1), ("    panic::Location,\n", "", 1),
         ("quantity!(Ntl);", "quantity!(Ntl, %sqtys_impl_ntl::at());" % P, 1), ("quantity!(Wei);", "quantity!(Wei, %sqtys_mod::at());" % P, 1))
    place(out / "src", "main.rs", [spot(NTL, 682, 1, "at", AT), spot(MOD, 835, 1, "at", AT)])


def debug_args(out):
    """No change: this committed source has the field types behind the four Debug vtables of 0x36ccc20."""
    out.mkdir(parents=True)
    shutil.copy(W / "RE-004-node115-fees-data-objects/harness/main.rs", out / "main.rs")


def owned_scaling(out):
    tree("RE-004-node115-owned-fee-scaling", out)
    shutil.copy(FEES / "src/owned_scaling.rs", out / "owned_scaling.rs")
    edit(out / "main.rs", ("../../../src/node115-fees/src/owned_scaling.rs", "owned_scaling.rs", 1))
    edit(out / "owned_scaling.rs", ("Scaled(x.0.checked_mul(100).unwrap())", "Scaled(%sfees_compute::scaled(x.0))" % P, 1))
    place(out, "main.rs", [spot(COMPUTE, 45, 42, "scaled", "pub fn {name}(x: u64) -> u64", "x.checked_mul(100).", "unwrap()")])


ALL = {
    "volume-folds": volume_folds, "schedule-request": schedule_request, "referral-total": referral_total, "referral-volume": referral_volume,
    "stake-delta": stake_delta, "reward-claim": reward_claim, "rolling-pair": window("RE-004-fees-rolling-pair"),
    "rolling-twins": window("RE-004-node115-rolling-window-twins"), "indexed-credit": indexed_credit, "distribution": distribution,
    "approve-builder": rows("RE-004-node115-approve-builder-fee"), "set-referrer": rows("RE-004-node115-set-referrer"),
    "register-referrer": rows("RE-004-node115-fees-register-referrer-exact", "harness"), "perp-quote": quote("perp"), "spot-quote": quote("spot"),
    "update-triplets": update_triplets, "reassess": reassess, "volume-writer": volume_writer, "solvency": solvency, "owned-scaling": owned_scaling,
    "stake-gate-timed": stake_gate, "stake-gate-central": stake_gate, "debug-args": debug_args,
}

if __name__ == "__main__":
    out = Path(sys.argv[1]).resolve()
    for name in sys.argv[2:] or ALL:
        shutil.rmtree(out / name, ignore_errors=True)
        ALL[name](out / name)
        print(name)
