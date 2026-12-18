"""RE-011 #3922. eth_estimateGas worker and cleanup graph. MIT."""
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
from stages import (EST, EWORK, FLAGS, SLOTS, byte_progress, digest, direct, jobs,
                    measure, name, readers, registry, require, rpc, unwind)

BIN, DOC = HERE / "estimate.bin", HERE / "records.json"
ARGS = [x.replace("units=1", "units=16").replace("threshold=300", "threshold=400") for x in FLAGS]
TUPLE, RAW, PERMIT = 0x2aad8f0, 0x2a03780, 0x2abdb30
ACCOUNT, REQUEST = 0x29ef890, 0x2ac0c20
IMPORTS = {**SLOTS, 0x64e6f18: (0x5a8e4c0, "<alloc::sync::Arc<model::jobs::Worker>>::drop_slow"),
           0x64e21f8: (0x5ce88c0, "<alloc::sync::Arc<model::jobs::Pool>>::drop_slow"),
           0x64e01f8: (0x5bb59d0, "model::jobs::slow")}
EDGES = {EWORK: [0x64e6f18, REQUEST, ACCOUNT, 0x64df4a0, 0x5ce5310, 0x64e21f8, 0x64e01f8,
                 TUPLE, 0x64e21f8, 0x64df4c0, RAW, 0x64df4c0, PERMIT, 0x63f0a50, 0x64df4c0],
         TUPLE: [REQUEST, ACCOUNT, 0x64df4a0, RAW, 0x63f0a50, 0x64df4c0],
         RAW: [ACCOUNT, 0x64df4a0],
         PERMIT: [0x5ce5310, 0x64e21f8, 0x64e01f8, 0x64e21f8, 0x63f0a50, 0x64df4c0]}
LABELS = {REQUEST: "<model::jobs::Request<1> as core::ops::drop::Drop>::drop",
          ACCOUNT: "<model::jobs::Account<2> as core::ops::drop::Drop>::drop",
          0x5ce5310: "model::jobs::release::<core::sync::atomic::AtomicU8>",
          0x63f0a50: "_Unwind_Resume"}


def build(control=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        ext = (PREV / "estimate.rs").read_bytes()
        if control == "stride":
            require(ext.count(b"[u64; 24]") == 1, "control input")
            ext = ext.replace(b"[u64; 24]", b"[u64; 25]")
        (root / "jobs.rs").write_bytes(jobs.SOURCE.read_bytes() + ext)
        (root / "stage.rs").write_bytes((PREV / "stage.rs").read_bytes())
        cfg = ["--cfg", "unpinned"] if control == "unpinned" else []
        subprocess.run([*ARGS, "--cfg", "estimate", *cfg, "stage.rs"], cwd=root, check=True)
        objects = [p.read_bytes() for p in sorted(root.glob("*.rcgu.o"))]
    groups = {}
    for index, data in enumerate(objects):
        obj = unwind.Object(data)
        elf = rpc.ELFFile(io.BytesIO(data))
        for f in obj.functions():
            symbol = f[0][0]
            if "8EstimateE" in symbol:
                a = EWORK
            elif control:
                continue
            elif "7Request" in symbol and "7HashMap" in symbol:
                a = TUPLE
            elif "8RawTable" in symbol and "7Account" in symbol:
                a = RAW
            elif "6PermitE" in symbol and "drop_in_place" in symbol:
                a = PERMIT
            elif "5StageE" in symbol:
                a = EST
            else:
                continue
            groups.setdefault(a, []).append((index, (obj, *f), elf))
    return groups


def check_edges(image, row, code, func, local):
    obj, _, sec, pos, _ = func
    for r, expected in zip(row["relocations"], EDGES[row["start"]], strict=True):
        off = r["offset"]
        kind, index, add = obj.relocations(sec)[pos+off]
        text, _, section, value, _ = obj.syms[index]
        at = row["start"] + off + 4 + struct.unpack_from("<i", code, off)[0]
        require(at == expected and add == -4, "destination")
        symbol = obj.text(text)
        dest = at
        if at in IMPORTS:
            dest = image.relative[at]
            require(kind == 9 and (dest, name(symbol)) == IMPORTS[at], "GOT")
        elif at in LABELS:
            require(kind == 4 and name(symbol) == LABELS[at], "call binding")
        else:
            child = local[at]
            if section:
                require(child[0] is obj and child[2:4] == (section, value), "local section")
                symbol = child[1][0]
            require(kind == 4 and symbol in child[1], "helper symbol")
        r.update(symbol=name(symbol), reference=at, destination=dest)


def compare(image, target):
    groups = build()
    require({a: len(v) for a, v in groups.items()} ==
            {EWORK: 2, TUPLE: 2, RAW: 1, PERMIT: 2, EST: 1}, "CGU census")
    records, binary = [], None
    for a in (EWORK, TUPLE, RAW, PERMIT, EST):
        for index, f, elf in groups[a]:
            row, body, code = measure(f, a, image, target)
            row.update(cgu=index)
            if row["lsda"]:
                lsda = elf.get_section_by_name(".gcc_except_table." + f[1][0]).data()
                require(lsda == image.read(row["lsda"], len(lsda), ".gcc_except_table"), "LSDA")
                row["lsda_hex"] = lsda.hex()
            if a == EST:
                edge, = [r for r in row["relocations"] if r["offset"] == 143]
                obj, _, sec, pos, _ = f
                kind, ref, add = obj.relocations(sec)[pos+edge["offset"]]
                worker, = [w for i, w, _ in groups[EWORK] if i == index]
                require((kind, add) == (4, -4) and obj.syms[ref][2:4] == worker[2:4], "stage tail")
            else:
                local = {k: fn for k, v in groups.items() for i, fn, _ in v if i == index or k == RAW}
                check_edges(image, row, code, f, local)
            if a == EWORK:
                require(binary in (None, body) and len(row["sites"]) == 11, "copy")
                binary = body
                fields = row["relocations"]
                require(not byte_progress.compare(body, code, fields[1:])["relocation_qualified"], "missing")
                wrong = bytearray(code)
                struct.pack_into("<i", wrong, 44, ACCOUNT-EWORK-48)
                require(byte_progress.compare(body, wrong, fields)["relocation_qualified"], "redirect")
                try:
                    check_edges(image, row, wrong, f, local)
                except ValueError as e:
                    require(str(e) == "destination", "unexpected control failure")
                else:
                    raise ValueError("redirect accepted")
            records.append(row)
    negatives = []
    for variant in ("unpinned", "stride"):
        for index, (obj, _, sec, pos, size), _ in build(variant)[EWORK]:
            bad, _ = obj.body(sec, pos, size)
            require(size == len(binary), "variant extent")
            stats = byte_progress.compare(bad, target.body(EWORK, size), records[0]["relocations"])
            require(stats["relocation_qualified"] == (variant == "unpinned"), "control")
            negatives.append(dict(control=variant, cgu=index, size=size, sha256=digest(bad),
                                  offsets=stats["non_relocation_difference_offsets"]))
    require(len(negatives) == 4, "control copies")
    calls = [dict(caller=s, target=d, sites=direct(image, s, d, 1)) for s, d in
             [(0x2a225c0, 0x2b3a8c0), (0x2b3a8c0, EWORK), *[(EWORK, a) for a in
              [REQUEST, ACCOUNT, TUPLE, RAW, PERMIT, 0x5ce5310]]]]
    require(image.read(0x2ac940e, 1, ".text") == b"\xe9" and
            0x2ac9413+struct.unpack("<i", image.read(0x2ac940f, 4, ".text"))[0] == EWORK, "tail")
    return dict(target_sha256=readers.SHA, records=records, negative=negatives, calls=calls), binary


def register(row):
    key = "node115-i3922-estimate-worker-2ac5c70"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and EWORK < w["end"]:
            require(w["id"] == key and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    window = dict(id=key, target="node115", component="evm-rpc", start=EWORK, end=row["end"],
                  label="Unstarted eth_estimateGas worker drop (0x2ac5c70)",
                  target_body_sha256=row["target_body_sha256"],
                  source=dict(path=source, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
                  source_kind="Rust estimate worker, unplaced compiler object",
                  boundary_basis="Whole #115 FDE, factory, stage and 11 LSDA rows in worker.py",
                  evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([window], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image, target = readers.Image(), unwind.load_target()
    print("RE-011 #3922 node #115", readers.SHA, *ARGS, "--cfg estimate stage.rs")
    proof, body = compare(image, target)
    require((proof, body) == compare(image, target), "build drift")
    data = (json.dumps(proof, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    for c in proof["calls"]:
        print(hex(c["caller"]), "->", hex(c["target"]), *map(hex, c["sites"]))
    for r in proof["records"]:
        print(hex(r["start"]), hex(r["end"]), r["cgu"], r["bytes"], r["raw_equal_bytes"],
              r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"] or []),
              r["source_body_sha256"])
    print("two builds equal, controls", proof["negative"])
    if args.register:
        register(proof["records"][0])
