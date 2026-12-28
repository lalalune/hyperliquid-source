"""RE-011 #3922. Static comparison of the shared simulation context drop. MIT."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-011-i3922-call-result")
import check_result as r
from check_result import (ARC, FREE, LOG, PANIC, RESUME, SLOW, byte_progress, digest, direct,
                          measure, name, readers, registry, require, rpc, unwind)

BIN, DOC = HERE / "context.bin", HERE / "records.json"
CACHE, SMALL, CODES, LOGS = 0x29f4eb0, 0x29e7c10, 0x29e86a0, 0x29f0d70
EDGES = {
    CACHE: [ARC, FREE, FREE, ARC, FREE, FREE, FREE, FREE, SMALL, CODES, LOGS, PANIC,
            LOG, FREE, SMALL, RESUME, PANIC],
    SMALL: [FREE], CODES: [ARC, FREE], LOGS: [FREE, FREE, LOG, FREE, RESUME, PANIC],
}
LABELS = {
    "core::ptr::drop_in_place::<"+ty+">": address for ty, address in [
        ("model::Cache", CACHE), ("model::Log", LOG), ("alloc::vec::Vec<model::Log>", LOGS),
        ("std::collections::hash::map::HashMap<[u64; 4], [u64; 4], model::Seed>", SMALL),
        ("std::collections::hash::map::HashMap<[u8; 32], alloc::sync::Arc<model::Code>, model::Seed>",
         CODES)]}
LABELS[r.IMPORTS[ARC][1]] = SLOW


def build(mode="normal"):
    src = (r.PREV / "stage.rs").read_text(encoding="utf-8").split("struct Hook")[0]
    src = src.replace("mod jobs;", "").replace("task::Waker,", "").replace("any::Any,", "")
    src += (r.HERE / "output.rs").read_text(encoding="utf-8").split("type Storage")[0]
    src += (HERE / "context.rs").read_text(encoding="utf-8")
    opts = [arg.replace("threshold=400", "threshold=350") for arg in r.ARGS]
    if mode != "pinned":
        opts += ["--cfg", "movable"]
    if mode == "wide":
        opts += ["--cfg", "wide"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path / "cache.rs").write_text(src, encoding="utf-8")
        subprocess.run([*opts, "cache.rs"], cwd=path, check=True)
        obj = unwind.Object((path / "model.o").read_bytes())
    funcs = {}
    for f in obj.functions():
        key = name(f[0][0])
        if key in LABELS:
            a = LABELS[key]
            require(a not in funcs, "ambiguous symbol")
            funcs[a] = (obj, *f)
    require(set(funcs) == set(LABELS.values()), "missing symbol")
    return funcs, dict(command=[*opts, "cache.rs"], source_sha256=digest(src.encode()))


def bind(image, funcs, row, body, code):
    a = row["start"]
    if a in (SLOW, LOG):
        r.bind(image, funcs, row, code)
        r.place(row, body, code)
        return
    obj, _, sec, pos, _ = funcs[a]
    placed = bytearray(body)
    for field, ref in zip(row["relocations"], EDGES[a], strict=True):
        off = field["offset"]
        kind, idx, add = obj.relocations(sec)[pos+off]
        text, _, sh, val, _ = obj.syms[idx]
        sym = name(obj.text(text))
        dest = ref
        if ref in r.IMPORTS:
            dest = image.relative[ref]
            require(kind == 9 and (dest, sym) == r.IMPORTS[ref], "slot")
        elif ref == RESUME:
            require(kind == 4 and sym == "_Unwind_Resume", "resume")
        else:
            require(kind == 4 and (sh, val) == funcs[ref][2:4], "helper section")
            sym = name(funcs[ref][1][0])
        require(add == -4 and placed[off:off+4] == bytes(4), "RELA")
        field.update(reference=ref, symbol=sym, destination=dest)
        struct.pack_into("<i", placed, off, ref+add-a-off)
    require(placed == code, "placement mismatch")
    row["placed_sha256"] = digest(placed)


def compare(image, target):
    funcs, build_info = build()
    rows = []
    for a in (*EDGES, LOG, SLOW):
        f = funcs[a]
        row, body, code = measure(f, a, image, target)
        bind(image, funcs, row, body, code)
        if row["sites"]:
            elf = rpc.ELFFile(io.BytesIO(f[0].data))
            table = elf.get_section_by_name(".gcc_except_table."+f[1][0]).data()
            require(table == image.read(row["lsda"], len(table), ".gcc_except_table"), "LSDA")
            row["lsda_hex"] = table.hex()
        if a == CACHE:
            blob = body
            fields = row["relocations"]
            for j, field in enumerate(fields):
                require(not byte_progress.compare(body, code, fields[:j]+fields[j+1:])[
                    "relocation_qualified"], "missing field")
                bad = bytearray(code)
                bad[field["offset"]] ^= 1
                require(byte_progress.compare(body, bad, fields)["relocation_qualified"], "mask")
                try:
                    bind(image, funcs, row, body, bad)
                except ValueError as err:
                    require(str(err) == "placement mismatch", "unexpected failure")
                else:
                    raise ValueError("accepted redirect")
        rows.append(row)
    return dict(target_sha256=readers.SHA, build=build_info, records=rows[:1], witnesses=rows[1:]), blob


def controls(blob):
    results = {}
    for mode in ("pinned", "wide"):
        funcs, build_info = build(mode)
        obj, _, sec, pos, n = funcs[CACHE]
        body, fields = obj.body(sec, pos, n)
        delta = None
        if mode == "wide":
            require(n == len(blob) and not any(x <= 27 < x+w for x, w in fields), "wide extent")
            delta = [j for j, (x, y) in enumerate(zip(body, blob)) if x != y]
            require(delta[0] == 27, "stride control")
        else:
            require(n == 873, "pinned extent")
        results[mode] = dict(**build_info, length=n, body_sha256=digest(body), raw_delta=delta)
    return results


def callers(image, target):
    rows = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, offset, sites, pads in [
        (0x2a07040, 0x968, [0x2a074d2, 0x2a07887, 0x2a087f6, 0x2a09369, 0x2a097f9],
         [0x2a097bf]*4+[0x2a098a1]),
        (0x2a098b0, 0x378, [0x2a0a92d, 0x2a0ac72], [0x2a0ab55, 0x2a0acad])]:
        require(direct(image, start, CACHE, len(sites)) == sites, "unexpected xrefs")
        end = image.fdes[start]
        code = image.read(start, end-start, ".text")
        frame = target.frame(start)
        ins = list(md.disasm_lite(code, start))
        for site, pad in zip(sites, pads, strict=True):
            i, = [j for j, item in enumerate(ins) if item[0] == site]
            first = i-1 if ins[i-1][2] == "lea" else i-2
            require(ins[first][2:] == ("lea", f"rdi, [rsp + {offset:#x}]"), "cache argument")
            if first == i-2:
                require(ins[i-1][2:] in [("mov", "bpl, 1"), ("mov", "ebx, dword ptr [rsp + 0x2c]")],
                        "argument changed")
            region, = [s for s in frame["sites"] if s[0] <= site-start < s[0]+s[1]]
            require(start+region[2] == pad and region[3] == int(site == sites[-1]), "landing pad")
            if region[3]:
                raw = image.read(pad, 6, ".text")
                require(raw[:2] == b"\xff\x15" and pad+6+struct.unpack_from("<i", raw, 2)[0]
                        == PANIC and image.relative[PANIC] == 0x1680cab, "double unwind")
            rows.append(dict(start=start, end=end, fde=frame["fde"], lsda=frame["lsda_va"],
                             site=site, offset=offset, region=region, pad=pad,
                             bytes=code[ins[first][0]-start:site-start+5].hex()))
    return rows


def constructors(image):
    slot = 0x64e6f58
    dest = image.relative[slot]
    require(dest == 0x5be62f0 and image.fdes[dest] == 0x5be65e3, "cache default")
    entries = []
    for start, site, offset, middle in [
            (0x2a07301, 0x2a0730e, 0x968, bytes.fromhex("41b701b301")),
            (0x2a098f4, 0x2a098fc, 0x378, b"")]:
        code = image.read(start, site+6-start, ".text")
        lea = b"\x48\x8d\xbc\x24"+struct.pack("<I", offset)
        call = b"\xff\x15"+struct.pack("<i", slot-site-6)
        require(code == lea+middle+call, "constructor output pointer")
        entries.append(dict(start=start, call=site, slot=slot, destination=dest,
                            rsp_offset=offset, bytes=code.hex()))
    return entries


def register(row):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    ident = "node115-i3922-simulation-context-29f4eb0"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and CACHE < w["end"]:
            require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    entry = dict(id=ident, component="evm-rpc", target="node115", start=CACHE, end=row["end"],
                 dependency="vendored-crates", label="Simulation context cleanup (0x29f4eb0)",
                 target_body_sha256=row["target_body_sha256"],
                 source=dict(path=source, encoding="binary", offset=0,
                             body_sha256=row["source_body_sha256"]),
                 source_kind="Unplaced Rust compiler drop glue for simulation context layout",
                 boundary_basis="Full FDE, CFA, LSDA and seven adapter xrefs in rebuild.py",
                 evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([entry], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image, target = readers.Image(), unwind.load_target()
    doc, blob = compare(image, target)
    require((doc, blob) == compare(image, target), "build drift")
    doc.update(controls=controls(blob), callers=callers(image, target),
               constructors=constructors(image), resume=r.check_plt(image))
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        BIN.write_bytes(blob)
        DOC.write_bytes(data)
    require(BIN.read_bytes() == blob and DOC.read_bytes() == data, "packet drift")
    print("RE-011 #3922 node #115", readers.SHA)
    print(*doc["build"]["command"])
    print("two builds agree", digest(blob))
    print("ELF VA end size raw outside fields RELA sites")
    for role in ("records", "witnesses"):
        for r in doc[role]:
            print(role, hex(r["start"]), hex(r["end"]), r["end"]-r["start"], r["raw_equal_bytes"],
                  r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"] or []))
    for ref in doc["constructors"]:
        print("constructor call slot dest", *(hex(ref[k]) for k in ("call", "slot", "destination")))
    for ref in doc["callers"]:
        print("call rsp-offset pad", *(hex(ref[k]) for k in ("site", "offset", "pad")))
    for mode, control in doc["controls"].items():
        print(mode, control["length"], control["body_sha256"], (control["raw_delta"] or [])[:1])
    print("rejected short FDE, opcode, each missing mask and redirect")
    if args.register:
        register(doc["records"][0])
