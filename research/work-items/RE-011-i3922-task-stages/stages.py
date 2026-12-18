"""RE-011 #3922. Rebuild the eth_call and estimateGas tasks, stage and shared trailer. MIT."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-011-i3922-unstarted-call")
from task import WORK, digest, direct, jobs, measure, readers, registry, require, rpc, unwind
from check import byte_progress, name

BIN, DOC = HERE / "tasks.bin", HERE / "records.json"
STAGE, CELL, TAIL, OUT = 0x2a97740, 0x2a98dc0, 0x2ab8fe0, 0x2aa7cc0
EST, ECELL, EWORK, API = 0x2ac9380, 0x2a940a0, 0x2ac5c70, 0x2ab9db0
FLAGS = [*jobs.FLAGS[:-2], "llvm-args=-inline-threshold=300", "-C",
         "llvm-args=-inline-cold-callsite-threshold=100", "--emit=obj"]
SLOTS = {0x64dfdc0: (0x5ce8580, "<alloc::sync::Arc<model::Hook>>::drop_slow"),
         0x64df4c0: (0x1680cab, "core::panicking::panic_in_cleanup"),
         0x64df4a0: (0x635de30, "_rjem_je_sdallocx")}
KEYS = {STAGE: "5StageE", CELL: "4CellE", TAIL: "7TrailerE", WORK: "4WorkKb1_", OUT: "6OutputE"}
EST_KEYS = {EST: "5StageE", ECELL: "4CellE", TAIL: "7TrailerE", EWORK: "8EstimateE", API: "3ApiE"}
CALLS = [(0x2b215d0, CELL, 1), (0x2b215d0, STAGE, 3), (0x2b215d0, OUT, 2),
         (0x2b14fd0, STAGE, 1), (0x2b14fd0, OUT, 1), (0x2b1a8a0, STAGE, 2),
         (0x2b1a8a0, CELL, 1), (CELL, STAGE, 2), (CELL, TAIL, 1),
         (0x2b29f80, ECELL, 1), (0x2b29f80, EST, 3), (0x2b29f80, API, 2),
         (0x2b15a80, EST, 1), (0x2b15a80, API, 1), (0x2b1ad20, EST, 2),
         (0x2b1ad20, ECELL, 1), (ECELL, EST, 2), (ECELL, TAIL, 1)]


def build(estimate=False, extra=False, threshold=300):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        ext = (HERE / "estimate.rs").read_bytes() if estimate else b""
        (root / "jobs.rs").write_bytes(jobs.SOURCE.read_bytes() + ext)
        flags = [f.replace("threshold=300", f"threshold={threshold}") for f in FLAGS]
        if estimate:
            flags += ["--cfg", "estimate"]
        (root / "stage.rs").write_bytes((HERE / "stage.rs").read_bytes())
        subprocess.run([*flags, *(["--cfg", "extra"] if extra else []), "stage.rs"],
                       cwd=root, check=True)
        data = (root / "model.o").read_bytes()
    obj = unwind.Object(data)
    funcs = {}
    for address, key in (EST_KEYS if estimate else KEYS).items():
        f, = [f for f in obj.functions() if any(key in s and "drop_in_place" in s for s in f[0])]
        funcs[address] = (obj, *f)
    return funcs, rpc.ELFFile(io.BytesIO(data))


def bind(image, funcs, row, code):
    a = row["start"]
    obj, _, sec, pos, _ = funcs[a]
    for r in row["relocations"]:
        off = r["offset"]
        kind, idx, add = obj.relocations(sec)[pos+off]
        require(add == -4, "unexpected addend")
        at = a + off + 4 + struct.unpack_from("<i", code, off)[0]
        text, _, section, value, _ = obj.syms[idx]
        symbol = name(obj.text(text))
        dest = at
        if kind == 9:
            dest = image.relative[at]
            require((dest, symbol) == SLOTS[at], "GOT binding")
        elif kind == 2:
            literal = obj.section(section)[value:value+16]
            require(at == 0x452990 and literal == image.read(at, 16, ".rodata")
                    == struct.pack("<QQ", 2, 0), "empty work niche")
            r["literal"] = literal.hex()
        elif at == 0x63f0a50:
            require(kind == 4 and symbol == "_Unwind_Resume", "unwind")
        else:
            require(kind == 4 and at in funcs and (section, value) == funcs[at][2:4],
                    "local callee")
            symbol = name(funcs[at][1][0])
        r.update(reference=at, destination=dest, symbol=symbol)


def reject_redirect(image, funcs, row, body, code):
    work, out = (WORK, OUT) if row["start"] == STAGE else (EWORK, API)
    field, = [r for r in row["relocations"] if r["destination"] == work]
    changed = bytearray(code)
    off = field["offset"]
    struct.pack_into("<i", changed, off, out-row["start"]-off-4)
    require(byte_progress.compare(body, changed, row["relocations"])["relocation_qualified"],
            "redirect must survive masking")
    try:
        bind(image, funcs, row, changed)
    except ValueError as error:
        require(str(error) == "local callee", "unexpected redirect failure")
    else:
        raise ValueError("redirect accepted")


def mismatch(image, target, funcs, a, expected):
    obj, _, sec, pos, size = funcs[a]
    code, _ = obj.body(sec, pos, size)
    length = image.fdes[a] - a
    require(size != length and (size, length) == expected, "unmatched helper")
    return dict(start=a, end=image.fdes[a], compiled_length=size,
                source_sha256=digest(code), target_sha256=digest(target.body(a, length)))


def compare(image, target):
    rows, blob = [], bytearray()
    call, call_elf = build()
    estimate, est_elf = build(True)
    variants = [build(False, True)[0], build(True, True)[0]]
    expanded, _ = build(True, threshold=400)
    gaps = [mismatch(image, target, f, a, e) for f, a, e in [
        (call, OUT, (340, 1036)), (estimate, API, (316, 388)),
        (estimate, EWORK, (216, 480)), (expanded, EWORK, (489, 480))]]
    for a in [STAGE, CELL, EST, ECELL, TAIL, WORK]:
        estimating = a in (EST, ECELL)
        funcs, elf = (estimate, est_elf) if estimating else (call, call_elf)
        alternate = variants[estimating]
        row, body, code = measure(funcs[a], a, image, target)
        if a == WORK:
            require(body == (Path("research/work-items/RE-011-i3922-unstarted-call") /
                             "work.bin").read_bytes(), "prior closure")
            break
        bind(image, funcs, row, code)
        if a in (STAGE, EST):
            reject_redirect(image, funcs, row, body, code)
        fields = row["relocations"]
        require(not byte_progress.compare(body, code, fields[1:])["relocation_qualified"], "missing field")
        symbol = funcs[a][1][0]
        lsda = elf.get_section_by_name(".gcc_except_table." + symbol).data()
        require(lsda == image.read(row["lsda"], len(lsda), ".gcc_except_table"), "raw LSDA")
        obj, _, sec, pos, length = alternate[a]
        other, _ = obj.body(sec, pos, length)
        require(length == len(body), "control length")
        bad = byte_progress.compare(other, code, fields)
        require(not bad["relocation_qualified"], "extra variant / trailer field")
        row.update(lsda_hex=lsda.hex(), extra_sha256=digest(other),
                   extra_offsets=bad["non_relocation_difference_offsets"], source_offset=len(blob))
        if a == ECELL:
            twin = rows[1]
            require(row["source_body_sha256"] == twin["source_body_sha256"] and
                    row["target_body_sha256"] != twin["target_body_sha256"], "cell twins")
            row["source_offset"] = twin["source_offset"]
        else:
            blob.extend(body)
        rows.append(row)
    for table, (run, read, cancel) in [(0x6449ab0, (0x2b215d0, 0x2b14fd0, 0x2b1a8a0)),
                                        (0x644a1e0, (0x2b29f80, 0x2b15a80, 0x2b1ad20))]:
        require([image.relative[table+i] for i in (0, 24, 32)] == [run, read, cancel], "task table")
    return dict(target_sha256=readers.SHA, records=rows[:4], trailer=rows[4], work=row, gaps=gaps,
                calls=[dict(caller=s, target=d, sites=direct(image, s, d, n)) for s, d, n in CALLS]), bytes(blob)


def register(rows):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    windows = []
    existing = registry.load()["windows"]
    for i, row in enumerate(rows):
        a = row["start"]
        ident = f"node115-i3922-call-task-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < row["end"] and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        method = "eth_call" if a in (STAGE, CELL) else "eth_estimateGas"
        label = "stage" if a in (STAGE, EST) else "cell"
        windows.append(dict(id=ident, component="evm-rpc", dependency="vendored-crates",
                            target="node115", start=a, end=row["end"],
                            label=f"{method} task {label} drop ({a:#x})",
                            target_body_sha256=row["target_body_sha256"],
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            source_kind="Rust task ownership model, unplaced compiler object",
                            boundary_basis="Whole #115 FDE, CFA, LSDA and direct callers in stages.py",
                            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print("RE-011 #3922 node #115", readers.SHA, *FLAGS, "stage.rs")
    image, target = readers.Image(), unwind.load_target()
    proof, body = compare(image, target)
    require((proof, body) == compare(image, target), "build drift")
    data = (json.dumps(proof, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    for c in proof["calls"]:
        print(hex(c["caller"]), "->", hex(c["target"]), *map(hex, c["sites"]))
    print("start end size raw non-reloc fields LSDA-rows source-sha256 extra-offsets")
    for r in [*proof["records"], proof["trailer"], proof["work"]]:
        print(hex(r["start"]), hex(r["end"]), r["bytes"], r["raw_equal_bytes"],
              r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"]),
              r["source_body_sha256"], r.get("extra_offsets"))
    print("two builds equal, unmatched helpers", proof["gaps"])
    if args.register:
        register(proof["records"][:3])
