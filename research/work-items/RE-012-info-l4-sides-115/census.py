"""RE-012 #3921. Rebuild the shared L4 snapshot array destructor on #115."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT / "research/work-items"
prior = runpy.run_path(str(PACKETS / "RE-012-info-perp-collect-115/census.py"))
base, q, relocs, dex = (prior[k] for k in ("base", "q", "relocs", "dex"))
require, sha = q["require"], q["sha"]
WINDOW_PREFIX = "node115-info-l4-sides-"
PAIR, VECTOR, ROW = 0x242AFF0, 0x243ACD0, 0x230AF10
item = ("ptr30drop_in_place", 4, ROW)
side = ("ptr130drop_in_place", 4, VECTOR)
free, resume, panic = base["FREE"], base["RESUME"], prior["PANIC"]
PLAN = [item, free] * 3 + [side, resume, panic, panic]
CALLERS = [
    (0x23DC4E0, 0x22EF790, 0x23DC509, 0x23DC52B, 0x23DCBE4, 0x23DCD53, 0x23DCD68),
    (0x23DCD80, 0x22EF4C0, 0x23DCDA9, 0x23DCDC8, 0x23DD49E, 0x23DD62A, 0x23DD63F),
]


def lookup(folder):
    objects = {}
    for path in sorted(folder.glob("rows.rows.*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = elf.get_section(sym["st_shndx"])
            require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size
                    and sec.name == ".text." + sym.name, "function extent")
            require(sym.name not in objects, "ambiguous definition")
            objects[sym.name] = (elf, sec)
    owner, fn = objects["sides"]
    (r,) = relocs(owner, fn.name)
    require(r[:2] == (3, 2) and "ptr151drop_in_place" in r[2] and r[3] == -4, "array anchor")
    return objects, objects[r[2].removeprefix(".text.")]


def route(node):
    elf = ELFFile(io.BytesIO(node.data))
    text = elf.get_section_by_name(".text")
    start, data = text["sh_addr"], text.data()
    calls = [start + m.start() for m in re.finditer(b"\xe8", data)
             if m.start()+5 <= len(data) and
             start + m.start()+5 + struct.unpack_from("<i", data, m.start()+1)[0] == PAIR]
    require(calls == [r[-1] for r in CALLERS], "direct callers")
    slots = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    require(PAIR not in slots.values() and slots[panic[2]] == 0x1680CAB
            and slots[0x64EFA28] == 0x5CAD7B0, "relative references")
    edges = []
    for caller, collect, first, second, render, pad, site in CALLERS:
        ins = {i.address: i for i in node.instructions(caller)}
        sites = node.sites(caller)[0]
        for addr, operand in [(caller+26, "rcx, [rsi + 0xa8]"), (first+5, "rcx, [r15 + 0xc8]")]:
            require((ins[addr].mnemonic, ins[addr].op_str) == ("lea", operand), "side offset")
        require(ins[render].op_str == ("0x23e02c0" if collect == 0x22EF790 else "0x23de9f0"),
                "trigger branch")
        require(ins[first-8].op_str == "rdi, [rsp + 0x1b0]" and
                ins[first+12].op_str == "rdi, [rsp + 0xe0]", "vector results")
        require(base["landing"](sites, render - caller) == (pad - caller, 0), "render unwind")
        require(base["landing"](sites, second - caller) == (pad - 54 - caller, 0), "second side unwind")
        for addr, target in [(first, collect), (second, collect), (pad-43, 0x2314E30),
                             (site-13, VECTOR), (site, PAIR), (site+8, resume[2])]:
            require((ins[addr].mnemonic, ins[addr].op_str) == ("call", hex(target)), hex(addr))
        require((ins[site-8].mnemonic, ins[site-8].op_str) == ("lea", "rdi, [rsp + 0x90]"), "pair base")
        edges.append(dict(frame=node.frame(caller), sites=sites, first=first, second=second, render=render,
                          cleanup=node.read(pad, site+13-pad, ".text").hex(), call=site))
    return dict(edges=edges, imports=base["bindings"](node), personality=slots[0x64EFA28],
                panic=slots[panic[2]])


def census(build):
    node = q["Image"](q["NODE"])
    objects, (e, s) = lookup(build / "2")
    control = lookup(build / "3")[1][1].data()
    require(len(control) == 654, "three-unit control")
    pair = prior["compare"](node, e, s, PAIR, 364, PLAN, 0)
    pads = [base["landing"](node.sites(PAIR)[0], pos) for pos in (51, 143, 284, 339)]
    require(pads == [(220, 0), (215, 0), (358, 1), (352, 1)], "cleanup landing pads")
    refs = list(relocs(e, s.name))
    require(refs[0][2] == refs[2][2] == refs[4][2], "same row symbol")
    vec = objects[refs[6][2].removeprefix(".text.")]
    row = objects[refs[0][2]]
    helpers = []
    for (owner, section), va, size, plan in [
        (vec, VECTOR, 194, [item, free] * 2 + [resume, panic]),
        (row, ROW, 297, [free, free, item] * 2 + [resume, free, free, resume, panic]),
    ]:
        for rel, op in zip(relocs(owner, section.name), plan, strict=True):
            if op == item:
                require(rel[2].removeprefix(".text.") == refs[0][2], "recursive symbol")
        result = base["compare"](node, owner, section, va, (size, section.name, plan))
        result["exceptions"] = dex["exact_frame"](node, owner, section, va)
        helpers.append(result)
    lock = PACKETS / "RE-015-node115-info-api-identity-batch-10/harness"
    sources = [lock/"Cargo.lock", lock/"Cargo.toml", PACKETS/"RE-006-i3915-perp-rows/row.rs"]
    sources.extend(Path(m["__file__"]) for m in (prior, dex, base, q, base["timing"]))
    doc = dict(target_sha256=q["SHA"], records=[pair], uncredited=helpers, route=route(node),
               control=control.hex(), sources={str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in sources})
    return (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode(), s.data()


def build_delta(records, bodies_sha, census_sha):
    (row,) = records
    require(row["start"] == PAIR and row["matches"] == [PAIR], "registration")
    path = HERE.relative_to(ROOT).as_posix()
    source, evidence = path+"/bodies.bin", path+"/census.json"
    w = dict(id=WINDOW_PREFIX+"242aff0", component="info-api", dependency="rust-core",
             label="Drop both L4 snapshot side vectors on trigger collection unwind",
             target="node115", start=PAIR, end=PAIR+364, evidence=evidence,
             target_body_sha256=row["target_sha256"], source_kind="Rust 1.95.0 array drop glue",
             boundary_basis="Full node #115 FDE, post-ThinLTO symbol, callers, CFI and LSDA",
             source=dict(path=source, encoding="binary", offset=0, body_sha256=bodies_sha),
             relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, raw = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", raw)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
