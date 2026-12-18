"""RE-011 #3922 · Unstarted eth_call closure release paths. MIT."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-011-i3922-eth-call-visitor")
from check import digest, direct, measure, readers, registry, require, unwind

sys.modules.pop("verify", None)
PREV = Path("research/work-items/RE-011-i3922-simulation-jobs")
spec = importlib.util.spec_from_file_location("jobs", PREV / "verify.py")
jobs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jobs)
chain, rpc = jobs.chain, jobs.rpc
WORK, PERMIT = 0x2a93550, 0x2abdb30
EDGE = {**jobs.SHARED, "6InputsKb1_": 0x2aad690,
        "6WorkerE9drop_slow": 0x64e6f18, "6PermitE": PERMIT}
BIN, DOC = HERE / "work.bin", HERE / "records.json"


def build(negative=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_bytes(jobs.SOURCE.read_bytes() + (HERE / "retain.rs").read_bytes())
        cfg = ["--cfg", "unpinned"] if negative else []
        subprocess.run([*jobs.FLAGS, *cfg, "probe.rs"], cwd=path, check=True)
        data = (path / "model.o").read_bytes()
    obj = unwind.Object(data)
    elf = rpc.ELFFile(io.BytesIO(data))
    out = {}
    for key in ["4WorkKb1_", "6PermitE"]:
        f, = [f for f in obj.functions() if any(key in s and "drop_in_place" in s for s in f[0])]
        symbol = f[0][0]
        code, _ = obj.body(*f[1:])
        refs = rpc.references(data, symbol)
        lsda = elf.get_section_by_name(".gcc_except_table." + symbol).data()
        out[key] = (obj, *f), (code, refs, lsda)
    return out


def compare(image, target, read, fdes, ptr):
    objs = build()
    forward, reverse = {}, {}
    records = []
    for key, address, destinations in [("6PermitE", PERMIT, jobs.SHARED), ("4WorkKb1_", WORK, EDGE)]:
        f, built = objs[key]
        row, body, _ = measure(f, address, image, target)
        linked = chain.verify_body(read, fdes, address, built, destinations, forward, reverse)
        require(row["source_body_sha256"] == linked["source_body_sha256"] and
                row["target_body_sha256"] == linked["target_body_sha256"], "identity")
        for field, r in zip(row["relocations"], linked["relocations"], strict=True):
            require((field["offset"], field["kind"], field["addend"]) ==
                    (r["offset"], r["type"], r["addend"]), "ELF relocation")
            at = int(r["target"], 16)
            field.update(symbol=r["symbol"], reference=at, destination=at)
            if r["type"] == 9:
                require(ptr[at] == image.relative[at] == jobs.SLOTS[at], "GOT")
                field.update(destination=ptr[at])
        row["lsda_hex"] = linked["lsda_hex"]
        records.append(row)
    require(len(body) == 216 and len(row["sites"]) == 9, "work bounds")
    return records, body


def register(row):
    key = "node115-i3922-unstarted-eth-call-2a93550"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and WORK < w["end"]:
            require(w["id"] == key and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    window = dict(id=key, target="node115", component="evm-rpc", start=WORK, end=row["end"],
                  label="Unstarted eth_call worker closure drop (0x2a93550)",
                  target_body_sha256=row["target_body_sha256"],
                  source=dict(path=source, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
                  source_kind="Rust work input and permit model, unplaced object",
                  boundary_basis="Whole #115 FDE, factory and stage cleanup, 9 LSDA rows in task.py",
                  evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([window], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image, target = readers.Image(), unwind.load_target()
    read, fdes, ptr, routes = rpc.target()
    print("RE-011 #3922 node #115", readers.SHA, *jobs.FLAGS, "probe.rs")
    rows, body = compare(image, target, read, fdes, ptr)
    require((rows, body) == compare(image, target, read, fdes, ptr), "second build")
    permit, work = rows
    _, built = build()["4WorkKb1_"]
    _, negative = build(True)["4WorkKb1_"]
    require(len(negative[0]) == 228, "unpinned control")
    crossed = {**EDGE, "6InputsKb1_": PERMIT, "6PermitE": 0x2aad690}
    chain.controls(read, fdes, WORK, built, EDGE, negative, crossed)
    route = rpc.trace(read, fdes, ptr, routes["eth_call"], 0x2d090a2)
    require(route["handler"] == 0x2a2a0e0, "method")
    edges = [jobs.edge(read, fdes, *e) for e in [
        (0x2a2a0e0, 0x2a2a524, 0x2b3c190), (0x2b3c190, 0x2b3c404, WORK),
        (0x2b3c190, 0x2b3c247, 0x6449ab0, b"\x48\x8d\x05"),
        (0x2a98dc0, 0x2a98de4, 0x2a97740), (0x2a98dc0, 0x2a98e37, 0x2a97740),
        (0x2a97740, 0x2a977de, WORK, b"\xe9")]]
    require(ptr[0x6449ab0] == 0x2b215d0, "worker table")
    require(direct(image, WORK, 0x2aad690, 2) == [0x2a93575, 0x2a935e4], "input calls")
    proof = dict(target_sha256=readers.SHA, records=[work], permit=permit, route=route,
                 edges=edges, worker=ptr[0x6449ab0], negative_sha256=digest(negative[0]))
    data = (json.dumps(proof, sort_keys=True, indent=2)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), r["bytes"], r["raw_equal_bytes"],
              r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"]),
              r["source_body_sha256"])
    print("two builds equal, slot and raw exception checks passed")
    if args.register:
        register(work)
