"""Static RE-006 #3915 comparison. Only the separate Rust fixture model runs."""
import argparse
import bisect
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/i3915-step2-a"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "73eb63e2fdfedda0ee6f19f0279163ceaad502af"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
LIB = RUST + ["-Cembed-bitcode=yes", "-Ccodegen-units=16", "--crate-type=rlib",
              "-Crelocation-model=pie", "side.rs"]
DRIVER = RUST + ["-Cembed-bitcode=yes", "--extern", "side=libside.rlib", "-Clto=thin",
                 "-Csave-temps", "--emit=obj,link", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "main.rs"]
MODEL = RUST + ["--cfg", "model", "side.rs", "-o", "fixtures"]
# Rust quote symbol, engine xref, maker step, both side calls, side FDE,
# independent resting-priority and error-drop xrefs.
PATHS = [
    ("quote", 0x5902f5b, 0x5911dd0, (0x591241b, 0x5912435), 0x50bdcd0, 0x556c9f8, 0x55cd4ca),
    ("quote_shifted", 0x590acbb, 0x5912740, (0x5912d8b, 0x5912da5), 0x50be0f0, 0x556c538, 0x55cd4ca),
    ("quote_central", 0x23ecf75, 0x23f5460, (0x23f5aa2, 0x23f5ac1), 0x22efec0, 0x2c2e18b, 0x22efcb9),
]
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def one(items):
    item, = items
    return item


def run(cmd, directory):
    return subprocess.check_output(cmd, cwd=directory)


def build(before=False):
    # Do not depend on sibling workers' Cargo outputs or the current registry.
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        d = Path(tmp)
        for src in ("side.rs", "main.rs", "construct.rs"):
            (d / src).write_bytes((HERE / src).read_bytes())
        if before:
            path = d / "construct.rs"
            original = path.read_text(encoding="utf-8")
            first = original.index("let priority = ")
            last = original.index("(*c.oid", first)
            path.write_text(original[:first] + (HERE / "before.inc").read_text(encoding="utf-8") + original[last:], encoding="utf-8")
        for cmd in (LIB, DRIVER):
            run(cmd, d)
        symbols = {}
        for obj in sorted([*d.glob("main.side.*.rcgu.o"), *d.glob("main.main.*.rcgu.o")]):
            with obj.open("rb") as stream:
                elf = ELFFile(stream)
                require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    name = sym.name
                    if sym["st_info"]["type"] != "STT_FUNC" or not any(
                        s in name for s in ("5build17", "6charge17", "side..Error")
                    ):
                        continue
                    index = sym["st_shndx"]
                    sec = elf.get_section(index)
                    code = sec.data()
                    require(sym["st_value"] == 0 and len(code) == sym["st_size"]
                            and sec["sh_flags"] & 4 and name not in symbols, "whole symbol")
                    rela = elf.get_section_by_name(".rela" + sec.name)
                    require(rela["sh_info"] == index and rela.is_RELA(), "section relocations")
                    table = elf.get_section(rela["sh_link"])
                    rows = []
                    for rel in rela.iter_relocations():
                        ref = table.get_symbol(rel["r_info_sym"])
                        label = ref.name or elf.get_section(ref["st_shndx"]).name
                        rows.append(dict(offset=rel["r_offset"], width=4, kind=rel["r_info_type"],
                                         addend=rel["r_addend"], symbol=label))
                    symbols[name] = dict(section=sec.name, size=len(code), raw=code.hex(), relocations=rows,
                                         object=obj.name, object_sha256=sha(obj.read_bytes()))
        builds = {}
        for name, obj in symbols.items():
            if "5build17" not in name:
                continue
            for row in obj["relocations"]:
                label = row["symbol"].removeprefix(".text.")
                if label in symbols:
                    label = one(symbols[label]["relocations"])["symbol"]
                if "raw_vec12handle_error" in label:
                    label = "handle_error"
                row["binding"] = label
            owner = one(r["binding"] for r in obj["relocations"] if r["binding"].startswith("quote"))
            require(owner not in builds, "duplicate instantiation")
            builds[owner] = name
        require(set(builds) == {p[0] for p in PATHS}, "owners")
        return symbols, builds


def code_at(image, start, end):
    p = image.offset(start)
    return image.blob[p:p+end-start]


def boundary(image, pc):
    start, end = image.fde(pc)
    sec = image.named[".text"]
    require(sec["address"] <= start < end <= sec["address"] + sec["size"], "text range")
    # The actual .eh_frame records are parsed by x.Image. Also check the header link.
    head = image.named[".eh_frame_hdr"]
    pos = head["offset"]
    require(image.blob[pos:pos+4] == bytes.fromhex("011b033b"), "header format")
    n = struct.unpack_from("<I", image.blob, pos+8)[0]
    key = lambda i: head["address"] + struct.unpack_from("<i", image.blob, pos+12+i*8)[0]
    i = bisect.bisect_left(range(n), start, key=key)
    require(key(i) == start, "header start")
    fde = head["address"] + struct.unpack_from("<i", image.blob, pos+16+i*8)[0]
    size, delta, off, length = struct.unpack_from("<IIii", image.blob, image.offset(fde))
    require(fde+8+off == start and length == end-start, "FDE range")
    return dict(start=start, end=end, file_offset=image.offset(start), fde=fde, cie=fde+4-delta,
                frame=code_at(image, fde, fde+4+size).hex(), sha256=sha(code_at(image, start, end)))


def decoded(code, start):
    rows = list(CS.disasm(code, start))
    require(sum(r.size for r in rows) == len(code), "incomplete disassembly")
    return rows


def xref(image, pc):
    f = boundary(image, pc)
    instructions = decoded(code_at(image, f["start"], f["end"]), f["start"])
    ins = one(i for i in instructions if i.address == pc)
    require(ins.mnemonic == "call" and ins.operands[0].type == capstone.CS_OP_IMM, "direct call")
    return dict(caller=f, site=pc, raw=ins.bytes.hex(), destination=ins.operands[0].imm)


def dynamic(image):
    known = {0x44895f0: "position", 0x6355830: "_rjem_malloc", 0x141e264: "handle_error"}
    got = image.named[".got"]
    base = image.named[".rela.dyn"]["offset"]
    data = {}
    for i, (slot, kind, addend, symbol) in enumerate(image.relocations()):
        if not got["address"] <= slot < got["address"] + got["size"]:
            continue
        if kind == 8 and addend in known:
            label = known[addend]
        elif kind == 6 and addend == 0:
            name = struct.unpack_from("<I", image.blob, image.named[".dynsym"]["offset"]+24*symbol)[0]
            at = image.named[".dynstr"]["offset"]+name
            if image.blob[at:at+7] != b"memcpy\0":
                continue
            label = "memcpy"
        else:
            continue
        require(label not in data, "ambiguous GOT slot")
        pos = base+24*i
        data[label] = dict(slot=slot, kind=kind, addend=addend, symbol=symbol, file_offset=pos,
                           raw=image.blob[pos:pos+24].hex(), callee=boundary(image, addend) if addend else None)
    require(set(data) == set(known.values()) | {"memcpy"}, "GOT coverage")
    return data


def place(src, va, relocs, bindings):
    buf = bytearray(src)
    for r in relocs:
        off, label = r["offset"], r["binding"]
        require(r["addend"] == -4 and r["width"] == 4 and buf[off:off+4] == bytes(4), "RELA input")
        require(r["kind"] == (4 if label.startswith("quote") or label == "dispose" else 9), "RELA type")
        struct.pack_into("<i", buf, off, bindings[label] + r["addend"] - (va+off))
    return bytes(buf)


def inspect(image, dynamic_rows, path, obj):
    owner, engine, step, sites, va, priority, error = path
    edges = [xref(image, s) for s in (engine, *sites, priority, error)]
    require(edges[0]["destination"] == step and all(e["caller"]["start"] == step
            and e["destination"] == va for e in edges[1:3]), "step edges")
    dest = {k: v["slot"] for k, v in dynamic_rows.items()}
    dest.update({owner: edges[3]["destination"], "dispose": edges[4]["destination"]})
    require(set(dest) == {r["binding"] for r in obj["relocations"]}, "all symbols bound")
    for name in (owner, "dispose"):
        image.exact_fde(dest[name])
    start, end = image.exact_fde(va)
    target = code_at(image, start, end)
    src = bytes.fromhex(obj["raw"])
    rels = obj["relocations"]
    raw = compare(src, target, rels)
    placed = place(src, va, rels, dest)
    require(placed == target and raw["relocation_qualified"] and not raw["raw_equal"], "identity")
    instructions = decoded(target, va)
    pcs = {r.address for r in instructions}
    jumps = [r for r in instructions if r.group(capstone.CS_GRP_JUMP)]
    require(all(r.operands[0].type == capstone.CS_OP_IMM and r.operands[0].imm in pcs for r in jumps),
            "branch outside function or into operand")
    calls = []
    for ins, rel in zip((r for r in instructions if r.mnemonic == "call"), rels, strict=True):
        op = ins.operands[0]
        if op.type == capstone.CS_OP_IMM:
            dst, field = op.imm, ins.imm_offset
        else:
            require(op.mem.base == capstone.x86.X86_REG_RIP, "unexpected call")
            dst, field = ins.address + ins.size + op.mem.disp, ins.disp_offset
        require(dst == dest[rel["binding"]] and ins.address + field == va + rel["offset"], "call field")
        calls.append(dict(pc=ins.address, raw=ins.bytes.hex(), dst=dst, label=rel["binding"]))
    # Corrupt even the placeholders that an unchecked placement would silently overwrite.
    for i in range(len(src)):
        bad = bytearray(src)
        bad[i] ^= 1
        try:
            corrupted = place(bad, va, rels, dest)
        except ValueError:
            continue
        require(corrupted != target, "missed corruption")
    for i, r in enumerate(rels):
        wrong = [*rels]
        wrong[i] = dict(r, addend=-3)
        try:
            place(src, va, wrong, dest)
        except ValueError:
            continue
        raise ValueError("bad addend accepted")
    for label in dest:
        require(place(src, va, rels, {**dest, label:dest[label]+8}) != target, "wrong binding")
    for wrong in (src[:-1], src+b"\x00"):
        try:
            compare(wrong, target, rels)
        except ValueError:
            continue
        raise ValueError("wrong extent accepted")
    print(f"{step:#x} -> {va:#x}  raw {raw['raw_equal_bytes']}/{len(src)}  "
          f"outside RELA {raw['equal_non_relocation_bytes']}/{raw['non_relocation_bytes']}  "
          f"placed {len(src)}/{len(src)}  calls {len(calls)}  instructions {len(instructions)}")
    return dict(fde=boundary(image, va), edges=edges, bindings=dest, priority=boundary(image, dest[owner]),
                disposal=boundary(image, dest["dispose"]), calls=calls, target=target.hex(),
                instructions=len(instructions), internal_jumps=len(jumps), placed=placed.hex(),
                metrics=raw, relocations=rels, controls=dict(single_bit=len(src), wrong_addend=len(rels),
                                                           shifted_binding=len(dest), wrong_extent=2))


def prior_comparison(before, current, row):
    # Pinned unlinked digest and residual from the two participant records in
    # RE-006-i3915-makers/results.json (ef5ffa40241e14c19befcf8ce8341621b1c19689).
    # Rebuild this code-generation condition locally. Do not require that packet at HEAD.
    src = bytes.fromhex(before["raw"])
    after = bytes.fromhex(current["raw"])
    anchor = "3337afd58015728355332035cb9d655ba5727cbf735412d715393ca874dc0b0a"
    require(sha(src) == anchor and len(src) == len(after), "prior compiler output")
    rels = before["relocations"]
    require(rels == current["relocations"], "changed call fields")
    start = row["fde"]["start"]
    target = bytes.fromhex(row["target"])
    linked = place(src, start, rels, row["bindings"])
    changes = []
    for a, b in zip(decoded(linked, start), decoded(target, start), strict=True):
        if a.bytes == b.bytes:
            continue
        require(a.address == b.address and a.mnemonic == b.mnemonic and a.disp_offset == b.disp_offset == 4
                and abs(a.disp-b.disp) == 112 and all(
                    any(op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RSP
                        for op in inst.operands) for inst in (a,b)), "stack lifetime")
        require(a.bytes[:4] == b.bytes[:4] and a.bytes[8:] == b.bytes[8:], "other instruction difference")
        changes.append([a.address, a.mnemonic, a.op_str, b.op_str, a.bytes.hex(), b.bytes.hex()])
    differences = [i for i,(a,b) in enumerate(zip(linked,target)) if a != b]
    require(len(changes) == 18 and len(differences) == 36, "prior residual")
    print(f"{start:#x}  prior raw SHA-256 {anchor}  placed differences 36 -> 0 (18 stack operands)")
    return dict(symbol_body=before, raw_sha256=anchor, differences=differences,
                placed=linked.hex(), changed_instructions=changes, metrics=compare(src,target,rels))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    WORK.mkdir(exist_ok=True, parents=True)
    os.environ.update(TMPDIR=str(WORK), CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", LC_ALL="C")
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    print(HERE.name, "base", BASE, "target", TARGET)
    print(platform.system(), platform.machine(), "Python", platform.python_version(),
          "Capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(run(["rustc", "+1.95.0", "-vV"], ROOT).decode().strip())
    image = x.load_image(expected=TARGET)
    dynamic_rows = dynamic(image)
    for cmd in (LIB, DRIVER, MODEL):
        print(" ".join(cmd))
    prior, prior_builds = build(before=True)
    symbols, builds = build()
    require((symbols, builds) == build(), "nonreproducible object")
    print("two serial fresh builds, identical selected objects")
    data = bytearray()
    windows = []
    records = []
    rel = HERE.relative_to(ROOT).as_posix()
    for i, path in enumerate(PATHS):
        name = builds[path[0]]
        obj = symbols[name]
        result = inspect(image, dynamic_rows, path, obj)
        if i < 2:
            result["before"] = prior_comparison(prior[prior_builds[path[0]]], obj, result)
        f = result["fde"]
        body = bytes.fromhex(obj["raw"])
        records.append(dict(result, symbol=name, start=f["start"], end=f["end"], source_offset=len(data),
                            source_body_sha256=sha(body), target_body_sha256=f["sha256"]))
        windows.append(dict(id=f"node115-re006-i3915-side-{f['start']:x}", component="orderbook",
            label=f"Per-maker fill side with priority and builder shares ({f['start']:#x})",
            start=f["start"], end=f["end"], target="node115", target_body_sha256=f["sha256"],
            boundary_basis="Complete node #115 .text FDE, decoded direct callers, local branches and full Rust STT_FUNC",
            evidence=rel+"/records.json", source_kind="first-party clean-room rebuild",
            source=dict(path=rel+"/bodies.bin", encoding="binary", offset=len(data), length=len(body),
                        body_sha256=sha(body)), relocations=dict(path=rel+"/records.json",
                                                               pointer=["records",i,"relocations"])))
        data.extend(body)
    doc = dict(target_sha256=TARGET, base=BASE, symbols=symbols, dynamic=dynamic_rows, records=records,
               commands=[LIB, DRIVER, MODEL], bodies_sha256=sha(data),
               inputs={p.name:sha(p.read_bytes()) for p in [*sorted(HERE.glob("*.rs")), HERE / "before.inc"]})
    counts = {key:sum(r["controls"][key] for r in records) for key in records[0]["controls"]}
    print("static controls rejected", counts)
    from replay import replay
    traces = replay(image, records, MODEL, HERE, WORK)
    files = {"records.json":doc, "candidates.json":dict(schema_version=1, windows=windows),
             "traces.json":dict(target_sha256=TARGET, **traces)}
    out = {k:(json.dumps(v, indent=2, sort_keys=True)+"\n").encode() for k, v in files.items()}
    out["bodies.bin"] = bytes(data)
    # Keep the original compiler windows. The alternative rows use only bytes
    # emitted by place() after all 26 bindings were checked against other sites.
    placed = bytearray()
    placed_windows = []
    for window, record in zip(windows, records, strict=True):
        body = bytes.fromhex(record["placed"])
        source = dict(window["source"], path=rel+"/placed.bin", offset=len(placed),
                      length=len(body), body_sha256=sha(body))
        placed_windows.append(dict(window, prior_candidate=window, source=source, relocations=None,
            source_kind="Independent Rust 1.95.0 with PC-relative fields placed from separate callers and GOT evidence"))
        placed.extend(body)
    out["placed.bin"] = bytes(placed)
    pins = {rel+"/"+k:sha(out[k]) for k in ("records.json", "bodies.bin", "placed.bin")}
    proposal = dict(schema_version=1, windows=placed_windows, evidence_sha256=pins)
    out["placed-candidates.json"] = (json.dumps(proposal, indent=2, sort_keys=True)+"\n").encode()
    for name, blob in out.items():
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name+" drift")
        print(name, len(blob), sha(blob))


if __name__ == "__main__":
    main()
