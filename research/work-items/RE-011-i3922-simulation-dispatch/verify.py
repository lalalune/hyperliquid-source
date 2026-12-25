"""RE-011 #3922. Rebuild and distinguish the two simulation dispatch drops."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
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
         "symbol-mangling-version=v0", "--emit=obj"]
# The compared object is Linux x86-64 ELF. On that host the command is unchanged; a compiler on another host has to be told so,
# or it emits that host's object format and the ELF parse below cannot read it.
CROSS_FLAGS = [] if (sys.platform, platform.machine()) == ("linux", "x86_64") else ["--target=x86_64-unknown-linux-gnu"]
# Route, handler table LEA, outer drop, poll, state-3 call, child, input and job cleanup.
ROUTES = [
    ("eth_estimateGas", 0x2d06804, 0x29eadd0, 0x2a225c0, 0x29eadf9, 0x29effc0, 0x29ebee0, 0x29f32d0),
    ("eth_call", 0x2d090a2, 0x29ea680, 0x2a2a0e0, 0x29ea6ac, 0x29f1450, 0x29eba30, 0x29f5440),
]
SHARED = {"7Acquire": 0x29f5390, "7Waiting": 0x29e4430, "_Unwind_Resume": 0x63f0a50}


def build(short=False):
    scratch = chain.ROOT / "work"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        path = Path(tmp)
        (path / SOURCE.name).write_bytes(SOURCE.read_bytes())
        subprocess.run([*FLAGS, *CROSS_FLAGS, *(["--cfg", "short_wait"] if short else []), SOURCE.name],
                       cwd=path, check=True)
        data = (path / "model.o").read_bytes()
    obj = rpc.ELFFile(io.BytesIO(data))
    result = {}
    for names, code, _ in rpc.batch6.object_functions(data):
        name = names[0]
        if "drop_in_place" not in name:
            continue
        for key in ("8dispatchKb0_", "8dispatchKb1_", "7limited0", "7reserve0"):
            if key in name:
                require(key not in result, "duplicate drop")
                lsda = obj.get_section_by_name(".gcc_except_table." + name)
                result[key] = name, (code, rpc.references(data, name), lsda.data())
    require(len(result) == 4, "incomplete build")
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
    funcs, variant = build(), build(True)
    read, fdes, ptr, routes = rpc.target()
    records, bodies, forward, reverse = [], bytearray(), {}, {}
    # The limiter unwind gives independent checks on the two base/src/lu.rs layers.
    witnesses = []
    for key, va, site, line, location, ref in [
        ("7reserve0", 0x29ea4e0, 0x2a045f3, 33, 0x6443d40, 0x2a0456a),
        ("7limited0", 0x29ead60, 0x2a04603, 24, 0x6443d88, 0x2a04542),
    ]:
        name, built = funcs[key]
        owner = 0x2a04070
        edges = [edge(read, fdes, owner, site, va),
                 edge(read, fdes, owner, ref, location, b"\x48\x8d\x3d")]
        path = b"base/src/lu.rs"
        require(read(ptr[location], len(path), ".rodata") == path and
                read(location+8, 16, ".data.rel.ro") == struct.pack("<QII", len(path), line, 16),
                "limiter source")
        row = chain.verify_body(read, fdes, va, built, SHARED, forward, reverse)
        row.update(symbol=name, edges=edges, source_line=line)
        witnesses.append(row)
        print("base witness", hex(va), len(built[0]), "bytes, LSDA", len(built[2]))
    for i, (method, lea, outer, poll, call, va, inputs, job) in enumerate(ROUTES):
        route = rpc.trace(read, fdes, ptr, routes[method], lea)
        require((route["drop"], route["handler"]) == (outer, poll), "handler table")
        require(read(call-7, 7) == bytes.fromhex("498dbfe0010000" if i == 0 else "488dbbe0010000"),
                "child frame offset")
        edges = [edge(read, fdes, outer, call, va)]
        # Normal and exceptional job teardown must release the same input type.
        edges.extend(edge(read, fdes, job, job + off, inputs) for off in (0x5d, 0xcb))
        edges.extend(edge(read, fdes, poll, site, va) for site in
                     ((0x2a22d3e, 0x2a232b8), (0x2a2a9a8, 0x2a2b699))[i])
        key = f"8dispatchKb{i}_"
        name, built = funcs[key]
        input_symbol, job_symbol = f"6InputsKb{i}_", f"3JobKb{i}_"
        dest = {**SHARED, input_symbol: inputs, job_symbol: job, "panic_in_cleanup": 0x64df4c0}
        row = chain.verify_body(read, fdes, va, built, dest, forward, reverse)
        require(len(row["relocations"]) == 9 and len(built[0]) == 294, "extent or edges")
        row.update(method=method, symbol=name, route=route, edges=edges, source_offset=len(bodies))
        if not i:
            row["base_witnesses"] = witnesses
        records.append(row)
        bodies.extend(built[0])
        print(method, hex(va), "raw", row["comparison"]["raw_equal_bytes"], "LSDA", len(built[2]))
        other_inputs, other_job = ROUTES[1-i][-2:]
        chain.controls(read, fdes, va, built, dest, variant[key][1],
                       {**dest, input_symbol: other_inputs, job_symbol: other_job})
    require(len(forward) == len(reverse) == 8, "joint symbol map")
    print("Joint relocation bindings", len(forward))
    chain.save(HERE, {"model": [SOURCE]}, records, bodies, args.write, [Path(__file__).resolve()])


if __name__ == "__main__":
    main()
