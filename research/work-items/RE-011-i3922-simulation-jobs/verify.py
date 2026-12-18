"""RE-011 #3922. Rebuild and distinguish the two simulation job destructors."""
import argparse
import importlib.util
import io
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PREV = HERE.parent / "RE-011-i3922-chain-id/verify.py"
spec = importlib.util.spec_from_file_location("chain", PREV)
chain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chain)
rpc, require = chain.rpc, chain.require
SOURCE = HERE / "harness.rs"
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--crate-name=model",
         "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=1", "-C",
         "symbol-mangling-version=v0", "-C", "llvm-args=-inline-threshold=500", "--emit=obj"]
# Route, handler table LEA, outer drop, poll, state-3 call, child, input and job cleanup.
ROUTES = [
    ("eth_estimateGas", 0x2d06804, 0x29eadd0, 0x2a225c0, 0x29eadf9, 0x29effc0, 0x29ebee0, 0x29f32d0),
    ("eth_call", 0x2d090a2, 0x29ea680, 0x2a2a0e0, 0x29ea6ac, 0x29f1450, 0x29eba30, 0x29f5440),
]
SHARED = {"4PoolE9drop_slow": 0x64e21f8, "4slow": 0x64e01f8, "7release": 0x5ce5310,
          "panic_in_cleanup": 0x64df4c0, "_Unwind_Resume": 0x63f0a50}
SLOTS = {0x64e21f8: 0x5ce88c0, 0x64e01f8: 0x5bb59d0, 0x64e6f18: 0x5a8e4c0, 0x64df4c0: 0x1680cab}
# Poll cleanup sites, spawn call, factory, table load, table, run, read, drop interest.
TASKS = [
    ((0x2a22c0f, 0x2a2325b), 0x2a229e9, 0x2b3a8c0, 0x2b3a977, 0x644a1e0,
     0x2b29f80, 0x2b15a80, 0x2b1ad20),
    ((0x2a2a7e4, 0x2a2b63a), 0x2a2a524, 0x2b3c190, 0x2b3c247, 0x6449ab0,
     0x2b215d0, 0x2b14fd0, 0x2b1a8a0),
]


def build(cfg=None):
    scratch = chain.ROOT / "work"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        path = Path(tmp)
        (path / SOURCE.name).write_bytes(SOURCE.read_bytes())
        subprocess.run([*FLAGS, *(["--cfg", cfg] if cfg else []), SOURCE.name],
                       cwd=path, check=True)
        data = (path / "model.o").read_bytes()
    obj = rpc.ELFFile(io.BytesIO(data))
    result = {}
    for names, code, _ in rpc.batch6.object_functions(data):
        name = names[0]
        if "drop_in_place" not in name:
            continue
        for key in ("6submitKb0_", "6submitKb1_", "6PermitE"):
            if key in name:
                require(key not in result, "duplicate drop")
                lsda = obj.get_section_by_name(".gcc_except_table." + name)
                result[key] = name, (code, rpc.references(data, name), lsda.data())
    require(len(result) == 3, "incomplete build")
    return result


def edge(read, fdes, owner, site, expected, opcode=b"\xe8"):
    end = site + len(opcode) + 4
    require(owner <= site and end <= fdes[owner]["end"], "outside FDE")
    raw = read(site, end - site)
    require(raw.startswith(opcode) and end + struct.unpack("<i", raw[-4:])[0] == expected,
            f"wrong edge at {site:#x}")
    return dict(owner=owner, site=site, instruction=raw.hex(), destination=expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="also the default")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(HERE.name, rpc.SHA, " ".join(FLAGS), SOURCE.name)
    funcs, variant, other = build(), build("unpinned"), build("changed_state")
    read, fdes, ptr, routes = rpc.target()
    records, bodies, forward, reverse = [], bytearray(), {}, {}
    for slot, function in SLOTS.items():
        require(ptr[slot] == function and function in fdes, "indirect callee")
    name, built = funcs["6PermitE"]
    permit = chain.verify_body(read, fdes, 0x29f1770, built, SHARED, forward, reverse)
    permit.update(symbol=name)
    print("Permit witness", hex(permit["start"]), len(built[0]), "bytes, LSDA", len(built[2]))
    for i, (method, lea, outer, poll, call, child, inputs, job) in enumerate(ROUTES):
        route = rpc.trace(read, fdes, ptr, routes[method], lea)
        require((route["drop"], route["handler"]) == (outer, poll), "handler table")
        sites, spawn, factory, load, table, run, reader, cancel = TASKS[i]
        edges = [edge(read, fdes, outer, call, child), edge(read, fdes, child, child+0x27, job),
                 edge(read, fdes, poll, spawn, factory),
                 edge(read, fdes, factory, load, table, b"\x48\x8d\x05")]
        edges.extend(edge(read, fdes, poll, site, job) for site in sites)
        require(read(child+0x20, 7) == bytes.fromhex("488dbb50020000") and
                read(spawn+5, 7) == bytes.fromhex("48898390060000") and
                read(load+7, 8) == bytes.fromhex("4889842490000000"), "frame or task layout")
        for off, fn in [(0, run), (24, reader), (32, cancel)]:
            require(ptr[table+off] == fn and fn in fdes, "task entry")
        key = f"6submitKb{i}_"
        name, built = funcs[key]
        input_symbol = f"6InputsKb{i}_"
        dest = {**SHARED, input_symbol: inputs, "6WorkerE9drop_slow": 0x64e6f18, "6PermitE": 0x29f1770}
        row = chain.verify_body(read, fdes, job, built, dest, forward, reverse)
        require(len(row["relocations"]) == 11 and len(built[0]) == 271, "extent or edges")
        row.update(method=method, symbol=name, route=route, edges=edges, source_offset=len(bodies),
                   task=dict(table=table, run=run, reader=reader, cancel=cancel),
                   slots={hex(k): hex(v) for k, v in SLOTS.items()})
        if not i:
            row["permit_witness"] = permit
        records.append(row)
        bodies.extend(built[0])
        print(method, hex(job), "raw", row["comparison"]["raw_equal_bytes"], "LSDA", len(built[2]))
        changed = other[key][1]
        require(changed[1:] == built[1:] and len(changed[0]) == len(built[0]) and
                [j for j, (a, b) in enumerate(zip(changed[0], built[0])) if a != b] == [0x24],
                "join state control")
        try:
            chain.verify_body(read, fdes, job, changed, dest, {}, {})
        except ValueError as exc:
            print("changed_state rejected", exc)
        else:
            raise ValueError("changed join state accepted")
        chain.controls(read, fdes, job, built, dest, variant[key][1],
                       {**dest, input_symbol: ROUTES[1-i][-2]})
    require(len(forward) == len(reverse) == 9, "joint symbol map")
    print("Joint relocation bindings", len(forward))
    chain.save(HERE, {"model": [SOURCE]}, records, bodies, args.write, [Path(__file__).resolve()])


if __name__ == "__main__":
    main()
