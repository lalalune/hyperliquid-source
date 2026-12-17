#!/usr/bin/env python3
"""#115. Rebuild the resolver and its direct helper, then replay both storage modes."""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import oracle

HERE = Path(__file__).resolve().parent
ADMISSION = HERE.parent / "RE-010-node115-dispatch-admission"
spec = importlib.util.spec_from_file_location("admission", ADMISSION / "verify.py")
ad = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ad)
require, digest = ad.require, ad.digest
RUST = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
FLAGS = ["-Ccodegen-units=16", "-Clinker-plugin-lto", "--emit=obj"]
LINK = ["-flavor", "gnu", "-r", "--lto-O3", "--thinlto-jobs=3", "--save-temps"]
PIPE = ("--lto-newpm-passes=cgscc(inline,function(jump-threading,loop(indvars),gvn,"
        "instcombine<no-verify-fixpoint>,jump-threading,adce,memcpyopt,dse,"
        "simplifycfg<hoist-common-insts;sink-common-insts>,instcombine<no-verify-fixpoint>))")
SHORT = PIPE.replace("instcombine<no-verify-fixpoint>,jump-threading,adce,memcpyopt,dse,", "")
ROOTS = {
    "resolve": (0x2a8ab70, 741, "4main7resolve17h"),
    "locate": (0x24cd450, 477, "16binary_search_by17h"),
}
MEMCMP = 0x64dfb50


def lld():
    path = subprocess.check_output(RUST[:2] + ["--print", "sysroot"], text=True).strip()
    return Path(path) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"


def build(pipeline):
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        shutil.copyfile(HERE / "main.rs", folder / "main.rs")
        subprocess.run([*RUST, *FLAGS, "main.rs"], cwd=tmp, check=True)
        inputs = sorted(folder.glob("main.main.*.rcgu.o"))
        require(len(inputs) > 1, "missing bitcode")
        subprocess.run([lld(), *LINK, *pipeline, *inputs, "-o", "full.o"], cwd=tmp, check=True)
        result = {}
        for file in folder.glob("full.o.lto.main.main.*.rcgu.o"):
            obj = file.read_bytes()
            for names, body, fields in ad.object_functions(obj):
                for key, (_, _, marker) in ROOTS.items():
                    for symbol in (name for name in names if marker in name):
                        rel = ad.symbols(obj, symbol)
                        require(key not in result and fields == [r[:3] for r in rel], symbol)
                        result[key] = symbol, body, rel
        require(result.keys() == ROOTS.keys(), "ELF functions")
        return result


def bindings(image, md):
    strings = ad.part(image.blob, image.named[".dynstr"])
    symbols = list(struct.iter_unpack("<IBBHQQ", ad.part(image.blob, image.named[".dynsym"])))
    (_, info, addend), = [r for r in struct.iter_unpack(
        "<QQq", ad.part(image.blob, image.named[".rela.dyn"])) if r[0] == MEMCMP]
    require(info & 0xffffffff == 6 and addend == 0 and
            ad.string(strings, symbols[info >> 32][0]) == "memcmp", "GLOB_DAT import")
    entries = json.loads((ad.CLOSURE / "records.json").read_text())["router_handler_fdes"]
    require([row["index"] for row in entries] == list(range(92)), "handler set")
    callers = []
    for row in entries:
        start, end = image.exact_fde(int(row["start"], 16))
        require(end == int(row["end"], 16), "wrapper extent")
        raw = ad.read(image, start, end-start)
        ops = list(md.disasm(raw, start))
        require(sum(i.size for i in ops) == len(raw), "wrapper coverage")
        calls = [i for i in ops if i.mnemonic == "call"]
        hits = [i for i in calls if i.op_str == hex(oracle.START)]
        require(hits == [calls[0]], ("first call", row["index"]))
        callers.append(dict(arm=row["index"], start=hex(start), call=hex(calls[0].address)))
    return callers


def replay(image):
    seen, data = oracle.run(image.blob)
    require((HERE / "vectors.tsv").read_bytes() == data.encode(), "static trace drift")
    rows = [line.split("\t") for line in data.splitlines()[1:]]
    require(len(rows) == 1126, "resolver vectors")
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "lookup-tests"
        subprocess.run([*RUST, "--test", "main.rs", "-o", path], cwd=HERE, check=True)
        subprocess.run([path, "--test-threads=1"], check=True)
    counts = collections.Counter((r[0] if r[1] == "0" else "wrapped") for r in rows)
    require(counts == {"tree": 389, "ring": 389, "wrapped": 348}, counts)
    return seen, dict(layouts=counts, cases=len(rows), comparisons=sum(int(r[8]) for r in rows),
                      misses=sum(r[6] == "-" for r in rows), vectors_sha256=digest(data.encode()))


def window(md, image, key, units, seen):
    start, size, _ = ROOTS[key]
    require(image.exact_fde(start) == (start, start+size), "FDE")
    symbol, body, fields = units[key]
    raw = ad.read(image, start, size)
    ops = list(md.disasm(raw, start))
    require(len(body) == sum(i.size for i in ops) == size and
            [i.size for i in md.disasm(body, start)] == [i.size for i in ops], "extent")
    rel = []
    for off, kind, addend, name in fields:
        op, = [i for i in ops if i.address + i.size == start + off + 4]
        if name == "memcmp":
            require("rip" in op.op_str and (kind, op.mnemonic) ==
                    ((42, "mov") if key == "resolve" else (41, "call")), "import")
            expected = MEMCMP
        else:
            require(key == "resolve" and name == units["locate"][0]
                    and (kind, op.mnemonic, op.size) == (4, "call", 5), "ring symbol")
            expected = oracle.LOCATE
        require(addend == -4 and ad.signed_target(start, raw, off) == expected, "binding")
        rel.append(dict(offset=off, width=4, kind=kind, addend=addend,
                        symbol=name, destination=hex(expected)))
    require([r["kind"] for r in rel] == ([42, 4, 4] if key == "resolve" else [41]*5), "kinds")
    if key == "resolve":
        require([(i.address-start, i.op_str) for i in ops if i.mnemonic == "call"] ==
                [(0xb1, "rbp"), (0x116, hex(oracle.LOCATE)), (0x1a3, "rbp"),
                 (0x262, hex(oracle.LOCATE))], "call sequence")
    result = ad.compare(body, raw, rel)
    require(result["relocation_qualified"] and not result["raw_equal"], "body comparison")
    mask = {r["offset"] + i: r for r in rel for i in range(4)}
    for pos in range(size):
        altered = ad.mutate(raw, pos)
        require(ad.compare(body, altered, rel)["relocation_qualified"] == (pos in mask), pos)
        if pos in mask:
            r = mask[pos]
            require(hex(ad.signed_target(start, altered, r["offset"])) != r["destination"], pos)
    missing = [hex(i.address) for i in ops if i.address not in seen]
    print(f'{key} {start:#x}..{start+size:#x} raw={result["raw_equal_bytes"]}/{size} '
          f'fields={len(rel)} residual={result["non_relocation_difference_offsets"]} '
          f'mutations={size} unvisited={missing}')
    return dict(name=key, symbol=symbol, start=start, end=start+size, length=size,
                source_body_sha256=digest(body), target_sha256=digest(raw), comparison=result,
                relocations=rel, instructions=len(ops), unvisited=missing, mutations=size)


def audit():
    image = ad.load_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    units = build([PIPE])
    require(units == build([PIPE]), "independent temporary builds")
    shorter, defaults = build([SHORT]), build([])
    seen, traces = replay(image)
    root, helper = [window(md, image, key, units, seen) for key in ROOTS]
    previous = json.loads((ADMISSION / "records.json").read_text())["builds"]
    old = {row["name"]: row for row in previous}
    require(old["resolve"]["length"] == 728 and
            old["resolve"]["target_sha256"] == root["target_sha256"], "prior extent")
    require(old["locate"]["source_body_sha256"] == helper["source_body_sha256"]
            and units["locate"] == shorter["locate"] == defaults["locate"], "prior ring")
    rebuilt = units["resolve"][1]
    _, short_body, fields = shorter["resolve"]
    require(fields == units["resolve"][2], "shorter pipeline fields")
    negative = ad.compare(short_body, ad.read(image, oracle.START, 741), root["relocations"])
    require(len(negative["non_relocation_difference_offsets"]) == 19, "tree increment order")
    _, default, default_fields = defaults["resolve"]
    require(len(default) == 738, "default extent")
    callers = bindings(image, md)
    print(f'callers={len(callers)} cases={traces["cases"]} comparisons={traces["comparisons"]} '
          f'default={len(default)} short={negative["non_relocation_difference_offsets"]}')
    report = dict(sha256=ad.SHA256, builds=[root], previously_counted=helper,
                  callers=callers, replay=traces, rust=RUST + FLAGS, link=LINK + [PIPE],
                  rustc=subprocess.check_output(RUST[:2]+["-Vv"], text=True).splitlines(),
                  linker=subprocess.check_output([lld(), "-flavor", "gnu", "--version"], text=True).strip(),
                  capstone=capstone.__version__, prior_extent=old["resolve"]["length"],
                  shorter=dict(link=LINK+[SHORT], sha256=digest(short_body), comparison=negative),
                  default=dict(link=LINK, length=len(default), sha256=digest(default),
                               relocations=default_fields))
    return {"records.json": json.dumps(report, indent=2)+"\n", "rebuilt.hex": rebuilt.hex()+"\n",
            "shorter.hex": short_body.hex()+"\n", "default.hex": default.hex()+"\n"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in audit().items():
        path = HERE / name
        if args.write:
            path.write_text(data)
        require(path.read_bytes() == data.encode(), name)

