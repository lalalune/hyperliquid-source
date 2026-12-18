"""RE-011 #3922. Compare the simulation stage replacement and TLS guard. MIT."""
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
from stages import (STAGE, EST, byte_progress, digest, direct, jobs, name, readers,
                    registry, require, rpc, unwind)

BIN, DOC = HERE / "consume.bin", HERE / "records.json"
CTX = ["rustc", "+1.95.0", "--edition=2021", "-O", "--crate-type=rlib", "ctx.rs"]
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "--crate-name=model", "-O",
         "-C", "overflow-checks=yes", "-C", "codegen-units=1", "-C", "symbol-mangling-version=v0",
         "-C", "llvm-args=-inline-threshold=225", "-C", "llvm-args=-inline-cold-callsite-threshold=15",
         "--extern", "ctx=libctx.rlib", "-Clto=thin", "-Csave-temps", "full.rs"]
CASES = [(0x2a9aaa0, 0x2b215d0, STAGE), (0x2a965b0, 0x2b29f80, EST)]
GOT = {0x64e0510: (0x5ca0d20, "linux_like::register"), 0x64e18e0: (0x5cf6e20, "Guard as core::ops::drop::Drop>::drop"),
       0x64df4c0: (0x1680cab, "core::panicking::panic_in_cleanup")}


def build(estimate, neighbor=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        (folder / "ctx.rs").write_bytes((HERE / "ctx.rs").read_bytes())
        (folder / "jobs.rs").write_bytes(jobs.SOURCE.read_bytes() + (PREV / "estimate.rs").read_bytes())
        model = (PREV / "stage.rs").read_bytes()
        # The TLS experiment uses the system allocator and does not link jemalloc.
        require(model.count(b"#[global_allocator]") == 1, "allocator boundary")
        (folder / "full.rs").write_bytes(model.replace(b"#[global_allocator]", b"") +
                                         (HERE / "consume.rs").read_bytes())
        options = ["--cfg", "estimate"] if estimate else []
        if neighbor:
            options.extend(["--cfg", "neighbor"])
        subprocess.run(CTX, cwd=folder, check=True)
        subprocess.run([*FLAGS, *options], cwd=folder, check=True)
        path, = folder.glob("model.model.*.rcgu.o")
        data = path.read_bytes()
    o = unwind.Object(data)
    f, = [f for f in o.functions() if "7consume" in f[0][0]]
    return o, f, rpc.ELFFile(io.BytesIO(data))


def bindings(image, o, f, a, code, stage):
    fields = []
    expected = [(22, -0x1130), (2, 0x5cdf410), (9, 0x64e0510), (4, stage), (9, 0x64df508),
                (2, 0x5cdf410), (9, 0x64e0510), (4, stage), (9, 0x64df508), (9, 0x64e18e0),
                (4, 0x63f0a50), (9, 0x64df4c0)]
    for (off, (kind, index, add)), want in zip(sorted(o.relocations(f[1]).items()), expected, strict=True):
        disp, = struct.unpack_from("<i", code, off)
        ref = disp if kind == 22 else a+off+4+disp
        require((kind, ref) == want and add == -4, "target binding")
        text, _, sec, value, _ = o.syms[index]
        symbol = name(o.text(text))
        r = dict(offset=off, kind=kind, addend=add, reference=ref)
        if kind == 22:
            require("ctx::LOCAL" in symbol, "TLS cell")
            r.update(relaxation="gottpoff-ie-le")
        elif kind == 9:
            if ref == 0x64df508:
                require(symbol == "memcpy", "memcpy")
            else:
                dest = image.relative[ref]
                require((dest == GOT[ref][0] and symbol.endswith(GOT[ref][1])), "GOT")
                r.update(destination=dest)
        elif sec:
            child, = [g for g in o.functions() if g[1:3] == (sec, value)]
            symbol = name(child[0][0])
            require(("destroy" in symbol and kind == 2) or ("model::Stage" in symbol and kind == 4),
                    "local symbol")
            r.update(compiled_child_bytes=child[3], target_child_bytes=image.fdes[ref]-ref)
        else:
            require(("eager::destroy" in symbol and kind == 2) or
                    (symbol == "_Unwind_Resume" and kind == 4), "external symbol")
        r.update(symbol=symbol)
        fields.append(r)
    return fields


def compare(image, target, case):
    a, caller, stage = case
    obj, f, elf = build(stage == EST)
    syms, sec, pos, size = f
    body, _ = obj.body(sec, pos, size)
    code = target.body(a, size)
    have, want = obj.frame(sec, pos), target.frame(a)
    require(size == want["range"] == image.fdes[a]-a == 261 and pos == 0, "extent")
    require(not unwind.differences(have, want) and have["sites"] == want["sites"]
            and have["filters"] == want["filters"], "unwind")
    require(unwind.differences(dict(have, range=260), want) == ["range"], "short frame")
    lsda = elf.get_section_by_name(".gcc_except_table." + syms[0]).data()
    require(lsda == image.read(want["lsda_va"], len(lsda), ".gcc_except_table"), "LSDA")
    fields = bindings(image, obj, f, a, code, stage)
    stats = byte_progress.compare(body, code, fields)
    require(stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 210, "comparison")
    require(not byte_progress.compare(body, code, fields[:-1])["relocation_qualified"], "missing")
    for off in (34, 116):
        wrong = bytearray(code)
        wrong[off] ^= 1
        require(byte_progress.compare(body, wrong, fields)["relocation_qualified"], "masked")
        try:
            bindings(image, obj, f, a, wrong, stage)
        except ValueError as exc:
            require(str(exc) == "target binding", "control")
        else:
            raise ValueError("redirect accepted")
    changed = bytearray(code)
    changed[33] ^= 1
    require(byte_progress.relaxation_bytes(body, changed, 34, 22, "gottpoff-ie-le") is None,
            "TLS register")
    return dict(start=a, end=a+size, source_offset=0, symbol=name(syms[0]),
                target_body_sha256=digest(code), source_body_sha256=digest(body),
                fde=want["fde"], cie=want["cie_va"], lsda=want["lsda_va"], lsda_hex=lsda.hex(),
                sites=want["sites"], filters=want["filters"], caller=caller, calls=direct(image, caller, a, 1),
                stage=stage, drops=direct(image, a, stage, 2), relocations=fields, **stats), body


def register(rows):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    windows = []
    existing = registry.load()["windows"]
    for i, row in enumerate(rows):
        a = row["start"]
        ident = f"node115-i3922-task-consume-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < row["end"] and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        method = "eth_call" if i == 0 else "eth_estimateGas"
        windows.append(dict(id=ident, component="evm-rpc", dependency="vendored-crates",
                            target="node115", start=a, end=row["end"],
                            label=f"{method} task stage consumption ({a:#x})",
                            target_body_sha256=row["target_body_sha256"],
                            source=dict(path=source, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
                            source_kind="Rust task context model, unplaced ThinLTO object",
                            boundary_basis="Whole #115 FDE, LSDA, TLS and direct caller in check_tls.py",
                            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image, target = readers.Image(), unwind.load_target()
    print("RE-011 #3922 node #115", readers.SHA)
    print(*CTX)
    print(*FLAGS)
    relocs = subprocess.check_output(["readelf", "-rW", "artifacts/node/115/hl-node"], text=True)
    line, = [s for s in relocs.splitlines() if s.startswith("00000000064df508 ")]
    require("GLOB_DAT" in line and "memcpy@GLIBC_2.14" in line, "import")
    rows = []
    for case in CASES:
        r, body = compare(image, target, case)
        require((r, body) == compare(image, target, case), "build drift")
        rows.append(r)
        print(hex(r["start"]), hex(r["end"]), r["raw_equal_bytes"], len(r["sites"]),
              *map(hex, r["calls"]), *map(hex, r["drops"]), r["source_body_sha256"])
    require(rows[0]["source_body_sha256"] == rows[1]["source_body_sha256"], "twins")
    obj, f, _ = build(False, True)
    other, _ = obj.body(*f[1:])
    bad = byte_progress.compare(other, target.body(CASES[0][0], 261), rows[0]["relocations"])
    require(not bad["relocation_qualified"], "neighbor")
    print("neighbor offsets", bad["non_relocation_difference_offsets"])
    proof = dict(target_sha256=readers.SHA, records=rows, memcpy=" ".join(line.split()),
                 neighbor_sha256=digest(other), negative=bad)
    data = (json.dumps(proof, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    if args.register:
        register(rows)
