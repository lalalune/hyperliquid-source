"""RE-012 #3921. Compile the vault cache record projection for Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
p = runpy.run_path(str(HERE.parent / "RE-012-info-borrow-lend-rows-115/census.py"))
base, margin, q, relocs, resolve, sha, require = (
    p[k] for k in ("base", "prior", "q", "relocs", "resolve", "sha", "require"))
WINDOW_PREFIX = "node115-info-vault-record-"
ROW, CLONE, EQUITY = 0x2ED78C0, 0x2F0BE20, 0x44AAD40
ROOTS = {ROW: "Build one vaultSummaries cache row from a borrowed vault and equity context"}
ALLOC, ERROR, FREE, RESUME, COPY = (margin[k] for k in ("ALLOC", "ERROR", "FREE", "RESUME", "COPY"))
UNWRAP = ("unwrap_failed", 9, 0x64DF830)
SUBTREE = ("clone_subtree", 4, CLONE)
PANIC = ("panicking5panic", 9, 0x64DF730)
OOM = ("handle_alloc_error", 9, 0x64DF490)
DROP = ("4drop17", 4, 0x2F0C9D0)
PLAN = {
    ROW: (582, "summary", [
        ALLOC, COPY, ("vault_equity", 9, 0x64E7920), SUBTREE,
        (".LCPI", 2, 0x4599A0), ("anon.", 2, 0x6461750), UNWRAP, ERROR, FREE, RESUME]),
    CLONE: (968, SUBTREE[0], [
        SUBTREE, ALLOC, SUBTREE, ALLOC, ALLOC,
        ("anon.", 2, 0x6460C68), ("anon.", 2, 0x640A0A), ("anon.", 2, 0x4585C0),
        ("anon.", 2, 0x6460C80), PANIC, ("anon.", 2, 0x4585C0), ("anon.", 2, 0x6460C50), PANIC,
        OOM, ("anon.", 2, 0x6461738), UNWRAP, OOM, ("anon.", 2, 0x6460C98), UNWRAP, OOM,
        FREE, DROP, DROP, RESUME, ("panic_in_cleanup", 9, 0x64DF4C0)]),
}


def trace(node):
    sites = {}
    for i in node.instructions(0x2382FA0):
        if i.address in (0x238308C, 0x2383409):
            require(i.mnemonic == "call" and i.address+i.size+i.disp == 0x64E5098, "builder call")
            sites[hex(i.address)] = i.bytes.hex()
    require(len(sites) == 2, "both paths")
    ins = {i.address-ROW: i for i in node.instructions(ROW)}
    for pc, op, args in [
        (0x17, "movzx", "r12d, byte ptr [rsi + 0xb4]"),
        (0x26, "je", hex(ROW+0x53)), (0x6B, "cmp", "r13, 2"),
        (0x76, "je", hex(ROW+0x9B)), (0x7F, "je", hex(ROW+0x20A)), (0x91, "call", hex(CLONE)),
        (0xCB, "mov", "esi, dword ptr [r15 + 0x80]"),
        (0xD2, "mov", "ecx, dword ptr [r15 + 0x84]"),
        (0xD9, "mov", "edx, dword ptr [r15 + 0x88]"),
        (0x174, "imul", "rdx, rsi, 0x3e8"), (0x183, "cmovg", "rcx, rdx"),
        (0x187, "cvtsi2sd", "xmm0, rax"),
        (0x1D4, "movsd", "qword ptr [r14 + 0x38], xmm0"),
        (0x1F4, "mov", "qword ptr [r14 + 0x40], rcx"),
    ]:
        i = ins[pc]
        require((i.mnemonic, i.op_str) == (op, args), hex(i.address))
        sites[hex(i.address)] = [i.bytes.hex(), op, args]
    return dict(sites=sites, caller=node.frame(0x2382FA0), equity=node.frame(EQUITY))


def data(node, obj, rows):
    slots = {0x64E5098: ROW, 0x64E7920: EQUITY, 0x64DF830: 0x1680C10,
             0x64DF730: 0x1680E60, 0x64DF490: 0x141E251, 0x64DF4C0: 0x1680CAB,
             0x6461738: 0x4449E9, 0x6461750: 0x4449E9,
             **dict.fromkeys((0x6460C50, 0x6460C68, 0x6460C80, 0x6460C98), 0x4344F8)}
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "relative slots")
    evidence = {}
    for va, row in rows.items():
        elf, sec = resolve(obj, row["symbol"])
        for (_, kind, name, _, ref), (_, _, addr) in zip(relocs(elf, sec.name), PLAN[va][2], strict=True):
            if kind != 2:
                continue
            if addr == 0x4599A0:
                raw = elf.get_section(ref["st_shndx"]).data()[ref["st_value"]:][:8]
                require(raw == node.read(addr, 8, ".rodata") == struct.pack("<d", 1e6), "TVL divisor")
                evidence[hex(addr)] = raw.hex()
                continue
            if isinstance(ref["st_shndx"], int):
                require(ref["st_value"] == 0, "local literal offset")
                e, section = elf, elf.get_section(ref["st_shndx"])
            else:
                e, section = resolve(obj, name, elf)
            raw = section.data()
            if addr not in slots:
                require(raw == node.read(addr, len(raw), ".rodata") and raw.startswith(b"assertion failed"),
                        "assertion text")
                evidence[hex(addr)] = raw.hex()
                continue
            require(raw == node.read(addr, 24, ".data.rel.ro"), "panic location")
            (off, k, _, add, path), = relocs(e, section.name)
            require((off, k, add) == (0, 1, 0), "location edge")
            n = int.from_bytes(raw[8:16], "little")
            text = e.get_section(path["st_shndx"]).data()[path["st_value"]:][:n]
            require(text == node.read(slots[addr], n, ".rodata"), "path")
            evidence[hex(addr)] = [raw.hex(), text.decode()]
    return dict(slots=slots, pool=evidence, runtime=base["bindings"](node))


def census(build):
    node = q["Image"](q["NODE"])
    obj = p["objects"](build / "rows")
    rows = {}
    name = "summary"
    for va, plan in PLAN.items():
        elf, sec = resolve(obj, name)
        row = base["compare"](node, elf, sec, va, plan)
        rows[va] = dict(row, symbol=name)
        name = row["fields"][3]["symbol"]
    clone = rows[CLONE]
    require(all(clone["fields"][i]["symbol"] == clone["symbol"] for i in (0, 2)), "recursion")
    links = data(node, obj, rows)
    row = rows.pop(ROW)
    raw = bytes.fromhex(row["raw"])
    mask = {f["offset"]+j for f in row["fields"] for j in range(4)}
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"]-a == len(raw)]
    matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                      enumerate(zip(node.code(a), raw, strict=True)))]
    require(matches == [ROW], "builder uniqueness")
    print(hex(ROW), "unique of", len(spans), "same-size single-start FDEs")
    e, sec = resolve(p["objects"](build / "utc"), "summary")
    require(len(sec.data()) != len(raw), "UTC control")
    print(hex(ROW), "UTC control", len(sec.data()), "vs", len(raw))
    control = dict(raw=sec.data().hex(), references=[r[:4] for r in relocs(e, sec.name)])
    row.update(start=ROW, end=ROW+len(raw), label=ROOTS[ROW], source_offset=0,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
               examined=len(spans), matches=matches)
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             ROOT / "src/node-runtime/Cargo.lock", ROOT / "src/node-runtime/Cargo.toml",
             ROOT / "src/node115-base/vendor/chrono-0.4.38/src/naive/datetime/mod.rs",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=[row], helpers=rows, control=control, trace=trace(node),
               data=links, sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), raw


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            source_kind="Rust vault summary cache projection",
                            boundary_basis="Full #115 FDE, two vault cache call sites, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
