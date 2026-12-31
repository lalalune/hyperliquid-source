#!/usr/bin/env python3
"""RE-010. Isolated margin, strict top-up and leverage in the three #115 switches."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

ORACLE = importlib.util.spec_from_file_location("margin_prefix", HERE / "oracle.py")
oracle = importlib.util.module_from_spec(ORACLE)
ORACLE.loader.exec_module(oracle)

ARMS = (37, 38, 39)
CRATES = ("ad_val_ref", "timed_ref")
RESOLVER_ARGS = ["--crate-name", "resolver", "--edition", "2021", "--crate-type", "rlib",
             "-Copt-level=3", "-Coverflow-checks=yes", "resolver.rs", "-o", "libresolver.rlib"]
FLAGS = ["--crate-type", "bin", "--edition", "2021",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]


def inputs():
    return {name: (HERE / name).read_bytes() for name in ("main.rs", "resolver.rs")}


def roots():
    for crate, family in zip(CRATES, ("direct", "timed"), strict=True):
        for index in ARMS:
            yield crate, family, index, f"inner_{index}"


def compile_handlers():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    args = ["rustc", "+1.95.0", *FLAGS]
    found = {}
    for crate in CRATES:
        families = [name for c, _, _, name in roots() if c == crate]
        with tempfile.TemporaryDirectory(dir=work) as temp:
            out = Path(temp)
            for name, blob in inputs().items():
                (out / name).write_bytes(blob)
            subprocess.run(["rustc", "+1.95.0", *RESOLVER_ARGS], cwd=out, check=True)
            subprocess.run([*args, "--extern", "resolver=libresolver.rlib", "--crate-name", crate, "main.rs"],
                           cwd=out, check=True)
            for path in sorted(out.glob(f"{crate}.{crate}.*.rcgu.o")):
                obj = d.Object(path.read_bytes())
                for symbol, idx, value, size in obj.functions:
                    for name in families:
                        if not symbol.startswith(f"_ZN{len(crate)}{crate}{len(name)}{name}17h"):
                            continue
                        section = obj.sections[idx]["name"]
                        body = obj.data[section]
                        require(section == ".text." + symbol and value == 0 and size == len(body),
                                "function extent")
                        rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                               for off, kind, label, addend in obj.relocations(section)]
                        require((crate, name) not in found, "duplicate root")
                        found[crate, name] = symbol, body, rel
    require(found.keys() == {(c, n) for c, _, _, n in roots()}, "missing Rust root")
    return found


def expected(crate, family, index):
    prefix = f".text._ZN{len(crate)}{crate}"
    def local(name, direct, timed=None):
        addr = timed if family == "timed" else direct
        return (f"{prefix}{len(name)}{name}17h", 4, addr)

    calls = [("_ZN8resolver6market17h", 9, 0x64e5b38)]
    if index == 37:
        return calls + [local("margin", 0x2c2d6f0, 0x556b3a0)]
    if index == 39:
        return calls + [local("leverage", 0x2c2cf50, 0x556ab20)]
    require(index == 38, "unexpected arm")
    return calls + [("_ZN8resolver5parse17h", 9, 0x64e4e60),
                    ("_ZN8resolver7convert17h", 9, 0x64e4e68),
                    ("drop_in_place$LT$resolver..ActionError$GT$", 4, 0x42320d0),
                    local("top_up", 0x2c2f930, 0x556fdf0)]


def operands(code, base):
    fields = {}
    for ins in d.decode(code, base).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            fields[ins.address + ins.size - 4 - base] = (kind, d.dest(ins))
    return fields


def check(crate, family, index, start, body, target, rel, bindings):
    differs = index == 38
    if differs:
        require((len(body), len(target)) == (669, 668), "top-up extent")
    else:
        require(len(body) == len(target), "wrong extent")
    linked = operands(target, start)
    source = operands(body, 0)
    wanted = expected(crate, family, index)
    require(len(linked) == len(wanted) == len(rel) == len(source), "operand count")
    for (at, linked_value), field, (marker, kind, address) in zip(
            linked.items(), rel, wanted, strict=True):
        pos, label = field["offset"], field["symbol"]
        require(marker in label and field["width"] == 4 and field["kind"] == kind
                and field["addend"] == -4 and body[pos:pos+4] == bytes(4)
                and source[pos][0] == kind, "object relocation")
        require(linked_value == (kind, address), "linked operand")
        require(bindings.setdefault(label, address) == address, f"inconsistent symbol {label}")
        if not differs:
            require(pos == at, "relocation offset")
    if differs:
        return dict(relocation_qualified=False, status="extent-mismatch",
                    source_bytes=len(body), target_bytes=len(target))
    metrics = d.compare(body, target, rel)
    require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics


def slots(relative):
    resolved = {0x64e5b38: 0x46aac00, 0x64e4e60: 0x43099f0, 0x64e4e68: 0x5c44b40,
                0x64e95c0: 0x5c44210, 0x64e0048: 0x16876b0}
    for slot, target in resolved.items():
        require(relative.get(slot) == target, "wrong relative slot")
    return {hex(k): hex(v) for k, v in resolved.items()}


def function(image, start):
    _, end = image.exact_fde(start)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def paired(image, start, timed, changes):
    # Compare two native bodies, including unchanged import and data destinations.
    a, b = function(image, start), function(image, timed)
    left, right = operands(a, start), operands(b, timed)
    require(len(a) == len(b) and left.keys() == right.keys(), "paired extents")
    require(set(changes) <= {dst for _, dst in left.values()}, "unused binding")
    mask = set()
    for at, (kind, dst) in left.items():
        require(right[at] == (kind, changes.get(dst, dst)), "timed destination")
        mask.update(range(at, at+4))
    require(all(x == y or i in mask for i, (x, y) in enumerate(zip(a, b, strict=True))),
            "paired instructions")
    return dict(start=start, timed=timed, direct_operands=left, timed_operands=right)


def check_sites(image, entry):
    tables, wanted = {}, {}
    with (HERE / "sites.tsv").open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            start, at = int(row["fde"], 0), int(row["address"], 0)
            sites = wanted.setdefault(start, {})
            require(at not in sites, "duplicate site")
            sites[at] = row["instruction"]
    starts = {va for va, _, _ in entry.values()}
    for start in sorted(starts | wanted.keys()):
        body = function(image, start)
        ops = d.decode(body, start)
        sites = wanted.get(start, {})
        for at, text in sites.items():
            ins = ops[at]
            require(f"{ins.mnemonic} {ins.op_str}".strip() == text, f"site {at:#x}")
        tables[hex(start)] = dict(end=start+len(body), sha256=d.digest(body), site_count=len(sites))
    return tables


def entries(image):
    arms = (SWITCH / "arms.tsv").read_text().splitlines()
    rows = {}
    for row in csv.DictReader(arms, delimiter="\t"):
        kind, index = row["switch"], int(row["index"])
        if index not in ARMS:
            continue
        call, va = int(row["call_va"], 0), int(row["callee_va"], 0)
        off = image.offset(call)
        ins = d.decode(image.blob[off:off+5], call)[call]
        require(ins.mnemonic == "call" and d.dest(ins) == va, "switch handler")
        rows[kind, index] = va, call, row["variant"]
    return rows


def verify(write=False, rebuild=False):
    image = d.read_target(d.NODE.read_bytes())
    relative = image.relative()
    dynamic = slots(relative)
    entry = entries(image)
    require(set(entry) == {(f, i) for f in ("central", "direct", "timed") for i in ARMS}, "arms")
    sites = check_sites(image, entry)
    pairs = []
    for index, dests in [(37, {0x2c2d6f0: 0x556b3a0}), (38, {0x2c2f930: 0x556fdf0}),
                         (39, {0x2c2cf50: 0x556ab20})]:
        direct, timed = entry["direct", index][0], entry["timed", index][0]
        central = entry["central", index][0]
        require(list(operands(function(image, central), central).values()).count((4, direct)) == 1,
                "central inner call")
        pairs.append(paired(image, direct, timed, dests))
    wrappers = [(start, dest, set(d.decode(function(image, start), start)))
                for start, dest in [(0x285e890, 0x2c2f930), (0x51533e0, 0x556fdf0)]]
    traces = oracle.verify(image.blob, wrappers)
    for va, row in traces.items():
        print(va, len(row["cases"]), "paths checked across", row["instructions"], "instructions")
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild:
        objects = compile_handlers()
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["crate"], r["root"]] = (r["source_symbol"],
                                               blob[pos:pos+r["source_bytes"]], r["relocations"])
    raw, records, bindings = bytearray(), [], {}
    for crate, family, index, root in roots():
        symbol, body, rel = objects[crate, root]
        va, call, variant = entry[family, index]
        name = family + "_" + variant
        _, end = image.exact_fde(va)
        target = image.blob[image.offset(va):image.offset(va)+end-va]
        metrics = check(crate, family, index, va, body, target, rel, bindings)
        records.append(dict(crate=crate, family=family, index=index, name=name, root=root,
                            switch_call=call, start=va, end=end, file_offset=image.offset(va),
                            target_body_sha256=d.digest(target), source_symbol=symbol,
                            source_body_sha256=d.digest(body), source_offset=len(raw),
                            source_bytes=len(body), relocations=rel,
                            linked_operands=[a for _, _, a in expected(crate, family, index)],
                            target_offsets=list(operands(target, va)),
                            comparison=metrics))
        if metrics["relocation_qualified"]:
            print(f"{name:46} {va:#x} raw {metrics['raw_equal_bytes']}/{len(body)}, "
                  f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        else:
            print(name, hex(va), len(body), len(target), "extent mismatch, no credit")
        raw.extend(body)
    qualified = [r["comparison"] for r in records if r["comparison"]["relocation_qualified"]]
    totals = {k: sum(r[k] for r in qualified) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(qualified), "qualified bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, resolver_args=RESOLVER_ARGS, crate_names=list(CRATES),
                  source_sha256={p: d.digest(b) for p, b in inputs().items()},
                  capstone=d.capstone.__version__, dynamic=dynamic, checked_sites=sites,
                  sites_sha256=d.digest((HERE / "sites.tsv").read_bytes()),
                  paired_wrappers=pairs, top_up=traces, totals=totals, records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2, sort_keys=True) + "\n"),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    verify(args.write, args.rebuild)
