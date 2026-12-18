"""RE-011 #3922. Compile-only eth_call result cleanup and helper graph. MIT."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PREV = Path("research/work-items/RE-011-i3922-task-stages")
sys.path.insert(0, str(PREV))
from stages import (API, FLAGS, OUT, SLOTS, STAGE, WORK, byte_progress, digest,
                    direct, jobs, measure, name, readers, registry, require, rpc, unwind)

BIN, DOC = HERE / "output.bin", HERE / "records.json"
ARGS = [x.replace("threshold=300", "threshold=400").replace("threshold=100", "threshold=60")
        for x in FLAGS]
LOG, STATE, ACCOUNT, STORAGE, BOX = 0x2309a30, 0x2a03b50, 0x29ec970, 0x29e7250, 0x29e19a0
KEYS = {OUT: "7Outcome", LOG: "3LogE", STATE: "7HashMapAhj14_", ACCOUNT: "7AccountE",
        STORAGE: "7HashMapAyj4_", BOX: "3BoxNt", STAGE: "5StageE", API: "3ApiE", WORK: "4WorkKb1_"}
SLOW, TEXT, LOC, FMT = 0x5bde820, 0x941d5f, 0x64bf0b0, 0x64df6b8
IMPORTS = {**SLOTS, FMT: (0x1680e80, "core::panicking::panic_fmt"), 0x64e4fa8: (0x5bde820, "<alloc::sync::Arc<model::Code>>::drop_slow")}
FREE, PANIC, ARC, RESUME = 0x64df4a0, 0x64df4c0, 0x64e4fa8, 0x63f0a50
EDGES = {
    OUT: [API, *([FREE]*7), ACCOUNT, FREE, LOG, FREE, PANIC, LOG, FREE, PANIC,
          LOG, FREE, STATE, RESUME, PANIC, PANIC, PANIC],
    LOG: [FREE], STATE: [ACCOUNT, FREE], STORAGE: [FREE],
    ACCOUNT: [ARC, FREE, ARC, FREE, FREE, RESUME, STORAGE, BOX, RESUME, PANIC],
    BOX: [ARC, FREE, FREE, RESUME],
    SLOW: [FREE, FREE, TEXT, LOC, FMT, FREE, TEXT, LOC, FMT, PANIC, FREE, RESUME],
}


def build(mode=None):
    template = (PREV / "stage.rs").read_text()
    src = template[:template.index("// Models")] + (HERE / "output.rs").read_text()
    src += template[template.index("enum Api"):].replace("pub fn keep() {", """pub fn keep() {
    black_box(std::ptr::drop_in_place::<Account> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Api> as unsafe fn(_));""")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        (folder / "probe.rs").write_text(src)
        (folder / "jobs.rs").write_bytes(jobs.SOURCE.read_bytes())
        cfg = ["--cfg", mode] if mode else []
        subprocess.run([*ARGS, *cfg, "probe.rs"], cwd=folder, check=True)
        data = (folder / "model.o").read_bytes()
    obj = unwind.Object(data)
    funcs = {}
    for a, key in KEYS.items():
        if mode and a != OUT:
            continue
        candidates = [f for f in obj.functions() if "drop_in_place" in f[0][0] and key in f[0][0]
                      and (a != BOX or "4Info" in f[0][0]) and (a != API or "6Result" not in f[0][0])
                      and (a != ACCOUNT or "7HashMap" not in f[0][0])]
        require(len(candidates) == 1, f"ambiguous {key}: {candidates}")
        funcs[a] = (obj, *candidates[0])
    if not mode:
        arc, = [f for f in obj.functions() if "4Code" in f[0][0] and "drop_slow" in f[0][0]]
        funcs[SLOW] = (obj, *arc)
    return funcs, rpc.ELFFile(io.BytesIO(data)), digest(src.encode())


def bind(image, funcs, row, code):
    a = row["start"]
    obj, _, sec, pos, _ = funcs[a]
    for field, expected in zip(row["relocations"], EDGES[a], strict=True):
        off = field["offset"]
        kind, index, add = obj.relocations(sec)[pos+off]
        ref = a+off+4+struct.unpack_from("<i", code, off)[0]
        require(ref == expected and add == -4, "call destination")
        text, _, section, value, _ = obj.syms[index]
        symbol = name(obj.text(text))
        dest = ref
        if ref in IMPORTS:
            dest = image.relative[ref]
            require(kind == 9 and (dest, symbol) == IMPORTS[ref], "GOT binding")
        elif ref in (TEXT, LOC):
            require(kind == 2, "PC32 constant")
            data = obj.section(section)[value:]
            if ref == TEXT:
                symbol = "Once panic text"
                require(data == b"internal error: entered unreachable code: invalid Once state"
                        == image.read(TEXT, len(data), ".rodata"), "Once panic")
            else:
                symbol = "Once panic location"
                require(data == bytes(8)+struct.pack("<QII", 86, 91, 18)
                        == image.read(LOC, 24, ".data.rel.ro"), "Once location")
                k, sym, delta = obj.relocations(section)[value]
                _, _, sec_id, base, _ = obj.syms[sym]
                path = obj.section(sec_id)[base+delta:base+delta+86]
                require(k == 1 and image.relative[LOC] == 0x442e47 and
                        path == image.read(0x442e47, 86, ".rodata") and
                        path.endswith(b"/std/src/sys/sync/once/futex.rs"), "Once filename")
                field.update(filename=path.decode(), path_va=0x442e47, path_addend=delta)
            field["data_hex"] = data.hex()
        elif ref == RESUME:
            require(kind == 4 and symbol == "_Unwind_Resume", "unwind binding")
        else:
            require(kind == 4 and (section, value) == funcs[ref][2:4], "local binding")
            symbol = name(funcs[ref][1][0])
        field.update(symbol=symbol, reference=ref, destination=dest)


def check_plt(image):
    target = rpc.ELFFile(io.BytesIO(image.data))
    plt = target.get_section_by_name(".plt")
    off = RESUME-plt["sh_addr"]
    op = plt.data()[off:off+6]
    require(op[:2] == b"\xff\x25", "PLT indirect jump")
    slot = RESUME+6+struct.unpack_from("<i", op, 2)[0]
    reloc, = [r for r in target.get_section_by_name(".rela.plt").iter_relocations()
              if r["r_offset"] == slot]
    symbol = target.get_section_by_name(".dynsym").get_symbol(reloc["r_info_sym"]).name
    require((slot, reloc["r_info_type"], symbol) == (0x64ee178, 7, "_Unwind_Resume"), "JUMP_SLOT")
    return dict(plt=RESUME, bytes=op.hex(), slot=slot, symbol=symbol)


def place(row, body, code):
    # Use the expected edge list, independent of the operand readback.
    out = bytearray(body)
    for field, expected in zip(row["relocations"], EDGES[row["start"]], strict=True):
        off = field["offset"]
        require(out[off:off+4] == bytes(4), "RELA placeholder")
        disp = expected + field["addend"] - (row["start"]+off)
        struct.pack_into("<i", out, off, disp)
    require(out == code, "target-informed placement")
    row["placed_sha256"] = digest(out)


def compare(image, target):
    funcs, elf, src = build()
    rows = []
    for a in [*EDGES, STAGE]:
        row, body, code = measure(funcs[a], a, image, target)
        if a == STAGE:
            from stages import bind as stage_bind
            stage_bind(image, funcs, row, code)
        else:
            bind(image, funcs, row, code)
            place(row, body, code)
        if row["sites"]:
            lsda = elf.get_section_by_name(".gcc_except_table." + funcs[a][1][0]).data()
            require(lsda == image.read(row["lsda"], len(lsda), ".gcc_except_table"), "LSDA bytes")
            row.update(lsda_hex=lsda.hex())
        rows.append(row)
        if a == OUT:
            source, captured = body, code
    root = rows[0]
    require(len(source) == 1036 and len(root["sites"]) == 16, "root shape")
    fields = root["relocations"]
    require(not byte_progress.compare(source, captured, fields[1:])["relocation_qualified"],
            "omitted field")
    redirect = bytearray(captured)
    off = fields[8]["offset"]
    struct.pack_into("<i", redirect, off, LOG-OUT-off-4)
    require(byte_progress.compare(source, redirect, fields)["relocation_qualified"], "masked redirect")
    try:
        bind(image, funcs, root, redirect)
    except ValueError as err:
        require(str(err) == "call destination", "redirect rejection")
    else:
        raise ValueError("accepted redirected account cleanup")
    indirect = [0x87, 0xd7, 0x147, 0x1e5, 0x390, 0x3e3]
    for off in indirect:
        require(captured[off:off+3] == (b"\xff\x51\x20" if off == 0x390 else b"\xff\x50\x20"),
                "release dispatch")
        bad = bytearray(captured)
        bad[off+2] = 24
        require(not byte_progress.compare(source, bad, fields)["relocation_qualified"], "vtable change")
    controls = {}
    for mode in ("optional", "wide", "movable"):
        obj, _, sec, pos, size = build(mode)[0][OUT]
        body, mask = obj.body(sec, pos, size)
        r = dict(length=size, sha256=digest(body))
        if mode == "movable":
            require(size == 1101, "movable control")
        else:
            require(size == len(source), "control extent")
            own = [dict(offset=k, kind=obj.relocations(sec)[pos+k][0], addend=-4) for k, _ in mask]
            # The optional probe shifts two fields. Compare only bytes that are
            # instructions in both bodies to diagnose it, never for credit.
            union = {j for f in fields+own for j in range(f["offset"], f["offset"]+4)}
            delta = [j for j in range(size) if j not in union and body[j] != captured[j]]
            require(delta and (mode != "optional" or delta[0] == 0x102), "control unexpectedly equal")
            r.update(fields=own, differences_outside_both=delta)
        controls[mode] = r
    obj, _, sec, pos, length = funcs[API]
    api, _ = obj.body(sec, pos, length)
    size = image.fdes[API]-API
    require((length, size) == (316, 388), "revisit API model")
    gaps = [dict(start=API, target_size=size, target_sha256=digest(image.read(API, size, ".text")),
                 length=length, sha256=digest(api))]
    calls = [dict(caller=a, sites=direct(image, a, OUT, n))
             for a, n in [(0x2b215d0, 2), (0x2b14fd0, 1)]]
    jump = 0x2a977d0
    require(image.read(jump, 5, ".text") == b"\xe9" + struct.pack("<i", OUT-jump-5), "stage tail")
    calls.append(dict(caller=STAGE, sites=[jump], tail=True))
    return dict(target_sha256=readers.SHA, resume=check_plt(image), probe_sha256=src, jobs_sha256=digest(jobs.SOURCE.read_bytes()),
                records=[root], witnesses=rows[1:], controls=controls, unmatched=gaps,
                calls=calls, indirect_offsets=indirect), source


def register(row):
    ident = "node115-i3922-eth-call-result-2aa7cc0"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and OUT < w["end"]:
            require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    window = dict(id=ident, component="evm-rpc", target="node115", dependency="rust-core",
                  start=OUT, end=row["end"], label="eth_call Result drop (0x2aa7cc0)",
                  target_body_sha256=row["target_body_sha256"],
                  source=dict(path=source, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
                  source_kind="Rust result ownership model, unplaced compiler object",
                  boundary_basis="Whole #115 FDE, CFA, LSDA and callers in check_result.py",
                  evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([window], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print("RE-011 #3922 node #115", readers.SHA, *ARGS, "probe.rs")
    image, target = readers.Image(), unwind.load_target()
    doc, body = compare(image, target)
    require((doc, body) == compare(image, target), "build drift")
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    for c in doc["calls"]:
        print(hex(c["caller"]), "->", hex(OUT), *map(hex, c["sites"]))
    print("start end bytes raw non-reloc fields LSDA-rows source-sha256")
    for r in [*doc["records"], *doc["witnesses"]]:
        print(hex(r["start"]), hex(r["end"]), r["bytes"], r["raw_equal_bytes"],
              r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"] or []),
              r["source_body_sha256"])
    print("target-informed placement agrees for", len(EDGES), "functions", doc["resume"])
    for mode, r in doc["controls"].items():
        print(mode, r["length"], r.get("differences_outside_both"))
    for g in doc["unmatched"]:
        print("unmatched", hex(g["start"]), g["length"], g["target_size"])
    print("two builds equal, corruption controls rejected")
    if args.register:
        register(doc["records"][0])
