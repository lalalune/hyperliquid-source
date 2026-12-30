# SPDX-License-Identifier: MIT
"""Relink the same RPC task with additional users of the shared destructors."""
import csv
import io
import os
import subprocess

import cache_release as release
from stage import HERE, need, one
from links import Probe, relative, refused, changed, same_text

DISPLAY = 0x1457050
FORMAT = 0x1456AE0
REFERENCE = 0x1455E50
# Only follow a reference from a complete fixed-byte and unwind match.
# All children, including the differing tree iterators, remain in the report.
EXPAND = (DISPLAY, FORMAT, REFERENCE, release.ROOT, release.TREE, release.SLICE,
          0x51BD520, 0x57D6C60, release.HEAD, release.TAIL, release.BYTES,
          release.PARENT, release.OPTIONAL, release.TIMEOUT, 0x5A4C300, 0x5A54600, 0x5A44710)
OPEN = {release.NEXT, release.QC_NEXT, release.TC_TREE}
USERS = (
    "pub fn drop_iter(it: std::collections::btree_map::IntoIter<u64, Split>) { drop(it) }",
    "pub fn signature_rows(m: BTreeMap<Address, Signature>, f: fn((Address, Signature))) { for row in m { f(row); } }",
    "pub fn signatures(v: Vec<Qc>){drop(v)}",
)


def build(out, v, cache, display):
    """Modify only the private harness after the original comparison."""
    graph = out / "harness"
    manifest = graph / "Cargo.toml"
    lib = graph / "node/lib.rs"
    model = graph / "node/messages.rs"
    saved = {p: p.read_text() for p in (manifest, lib, model)}
    env = {k: val for k, val in os.environ.items()
           if not k.startswith(("CARGO_PROFILE", "CARGO_ENCODED", "RUSTFLAGS"))}
    env.update(CARGO_HOME=str(out / "home"), CARGO_NET_OFFLINE="true",
               CARGO_INCREMENTAL="0", RUSTFLAGS=v.RUSTFLAGS)
    triple = "x86_64-unknown-linux-gnu"
    args = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
            "--manifest-path", str(manifest), "--target", triple,
            "--target-dir", str(out / "target"), "--message-format", "short",
            "--bin", "gossip-rpc", "--", f"-Clink-arg={out / 'unit.o'}"]
    try:
        if display:
            manifest.write_text(saved[manifest] + "\n[profile.release.package.anyhow]\ncodegen-units = 8\n")
        if cache:
            roots = ["messages::signatures", "std::ptr::drop_in_place::<messages::Tc>",
                     "messages::signature_rows", "messages::drop_iter"]
            uses = "".join(f"\n    black_box({f} as *const ());" for f in roots)
            lib.write_text(one(saved[lib], "table::keep();", "table::keep();" + uses))
            model.write_text(saved[model] + "".join(f"\n#[inline(never)]\n{s}\n" for s in USERS))
        subprocess.run(args, check=True, env=env)
        return v.Elf(out / "target" / triple / "release" / v.CRATE)
    finally:
        for path, text in saved.items():
            if path.read_text() != text:
                path.write_text(text)


def control(out, v, target, native, cache):
    """Change the formatter profile or the ownership uses separately."""
    elf = build(out, v, cache, not cache)
    p = Probe(v, elf, target, native)
    direct = p.direct(False)
    list(p.children(0x5A4C110))
    root = p.measure(p.nodes[release.ROOT], release.ROOT)
    wrapper = direct[DISPLAY]
    need(root.matched == cache and wrapper.matched != cache, "control matched the wrong owner")
    expected = (381, 311) if cache else (299, 8)
    need((root.length, wrapper.length) == expected, "owner control extents")
    print("cache only" if cache else "formatter only", *expected)


def equal(row):
    return row["fixed"] != "-" and row["fixed"] == row["fixed_equal"]


def rows(table):
    values = list(csv.DictReader(io.StringIO(table.decode()), delimiter="\t"))
    index = {int(row["target"], 16): row for row in values}
    need(len(index) == len(values), "repeated address")
    return index


def compare(first, second):
    old, new = rows(first), rows(second)
    need(len(old) == 59 and len(new) == 75 and old.keys() <= new.keys(), "owner graph")
    plus = {DISPLAY, release.ROOT}
    before = {va for va, row in old.items() if equal(row)}
    after = {va for va, row in new.items() if equal(row)}
    need(len(before) == 48 and (after & old.keys()) == before | plus, "shared subset")
    need(len(after) == 63 and (new.keys() - old.keys()) - after == OPEN, "new subset")
    for va, original in old.items():
        current = new[va]
        need(current["target_length"] == original["target_length"], "extent")
        need(current["sites"].split(",")[:len(original["sites"].split(","))] == original["sites"].split(","),
             "lost an existing call")
        if va in before:
            need(all(current[k] == original[k] for k in ("length", "fixed_equal", "fixed", "unwind")),
                 "previous match drift")
    need(all(new[va]["unwind"] == "equal" for va in after), "owner unwind")
    print("same 59", len(before), "->", len(after & old.keys()), "extended", len(after), "of", len(new))


def inspect(p, checked_import):
    found = set()
    text_controls = slots = alloc = 0
    sections = {
        (release.HEAD, 37): release.PARENT,
        (release.HEAD, 49): release.OPTIONAL,
        (release.HEAD, 113): release.OPTIONAL,
        (release.PARENT, 115): release.TIMEOUT,
        (release.PARENT, 425): 0x5A54600,
        (release.OPTIONAL, 48): release.PARENT,
        (release.OPTIONAL, 265): 0x5A4C300,
        (release.TIMEOUT, 254): 0x5A44710,
    }
    checked = set()
    expected_text = {69: (0x43B857, 2), 195: (0x430400, 5), 274: (0x430400, 5)}
    for va in EXPAND:
        start = p.nodes[va]
        body = p.measure(start, va)
        need(body.matched and body.unwind == "equal", f"owner mismatch {va:x}")
        found.update(p.children(va))
        for off, kind in p.fields(start, body.length):
            at = start + off
            _, symbol, add = p.refs[at]
            linked = relative(p.elf, at)
            target = relative(p.native, va + off)
            if kind in p.v.GOT:
                target = p.actual[target]
            if (va, off) in sections:
                # GNU ld retains these PLT32 fields relative to the text
                # section. Verify S + A + 4 against both the instruction
                # and the exact STT_FUNC that the comparison identified.
                need(kind == 4 and symbol[1:3] == (3, p.text)
                     and target == sections[va, off] and p.local(at) == p.nodes[target], "section operand")
                saved = p.refs[at]
                try:
                    p.refs[at] = (kind, symbol, add + 1)
                    refused(p.local, at)
                finally:
                    p.refs[at] = saved
                checked.add((va, off))
            else:
                need(add == -4, "symbol displacement")
            if va == FORMAT and off in expected_text:
                address, size = expected_text[off]
                need(kind == 2 and target == address and linked == symbol[3], "format literal")
                have = p.elf.read(linked, size)
                want = p.native.read(address, size)
                same_text(have, want)
                for bad in changed(have):
                    refused(same_text, bad, want)
                    text_controls += 1
            elif target == release.FREE:
                need(kind in p.v.GOT and symbol[0] == "_rjem_sdallocx" and not symbol[2]
                     and linked not in p.slots, "allocator symbol")
                alloc += 1
            elif target == 0x63F0A50:
                need(kind == 4 and symbol[0] == "_Unwind_Resume", "resume target")
                checked_import(p.elf, linked)
            else:
                need(target in p.nodes and p.local(at) == p.nodes[target], "owner link")
                if kind in p.v.GOT:
                    saved = p.slots.pop(linked)
                    try:
                        refused(p.local, at)
                    finally:
                        p.slots[linked] = saved
                    slots += 1
    need(checked == sections.keys(), "owner section references")
    need((slots, text_controls, alloc) == (27, 12, 19), "owner field coverage")
    print("additional fields", len(checked), "addend controls", slots, "slot controls", text_controls, "literal controls", alloc, "allocator sites")
    release.check(p)
    release.mutations(p)
    return found
