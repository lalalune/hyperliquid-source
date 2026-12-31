"""Rebuild nine handler drop paths, including cancellation during a store read."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/evm-rpc/src"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREVIOUS = HERE.parent / "RE-011-node115-evm-rpc-identity-batch-4/records.json"
INPUTS = [SRC / name for name in ("block_query.rs", "block_read.rs", "transaction.rs")]
INPUTS.append(HERE / "harness.rs")
INPUTS.append(ROOT / "src/node115-block-number-text/src/lib.rs")
# Method, Rust wrapper, poll's LEA of the handler table, store poll.
SPECS = [
    ("eth_getBlockByHash", "block_hash", 0x2d04924, 0x2a0b330),
    ("eth_getBlockByNumber", "block_number", 0x2d05c0c, 0x2a0b330),
    ("eth_getBlockTransactionCountByHash", "count_hash", 0x2d03f57, 0x2a0c2d0),
    ("eth_getBlockTransactionCountByNumber", "count_number", 0x2d0a582, 0x2a0c2d0),
    ("eth_getSystemTxsByBlockHash", "system_hash", 0x2d0e2d3, 0x2a0b970),
    ("eth_getSystemTxsByBlockNumber", "system_number", 0x2d05299, 0x2a0b970),
    ("eth_getTransactionByBlockNumberAndIndex", "transaction_number", 0x2d0812a, 0x2a0c920),
    ("eth_getTransactionByHash", "transaction_by_hash", 0x2d0b88a, 0x2a0c920),
    ("eth_getTransactionByBlockHashAndIndex", "transaction_by_block_hash", 0x2d0aefd, 0x2a0c920),
]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
from byte_progress import compare, digest, require, summarize
from census import object_functions
from elf_index import sections
from fde_extents import eh_frame_records


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for src in INPUTS:
            (path / src.name).write_bytes(src.read_bytes())
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "--crate-type=rlib",
                        "--crate-name=node115_block_number_text", "lib.rs"], cwd=path, check=True)
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
                        "--extern", "node115_block_number_text=libnode115_block_number_text.rlib",
                        "-C", "codegen-units=1", "--crate-name", "model", "-C", "lto=thin",
                        "-C", "save-temps", "harness.rs", "-o", "handlers"], cwd=path, check=True)
        obj, = path.glob("handlers.model*.rcgu.o")
        return list(object_functions(obj.read_bytes()))


def measure(code, body, rels):
    result = compare(code, body, rels)
    require(result["relocation_qualified"], "difference outside relocation")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    prior = json.loads(PREVIOUS.read_bytes())
    require(prior["target_sha256"] == SHA, "prior target")
    routes = {r["method"]: int(r["poll"], 16) for r in prior["routes"] if r["tag"]}
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, SHA, compiler)
    funcs = build()
    secs = {s["name"]: s for s in sections(data)}
    fdes = {f["start"]: f for f in eh_frame_records(data)[1]}
    dyn = secs[".rela.dyn"]
    pointers = {a: v for a, kind, v in struct.iter_unpack(
        "<QQq", data[dyn["offset"]:dyn["offset"] + dyn["size"]]) if kind == 8}

    def read(section, va, length):
        sec = secs[section]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - length, f"{va:#x} outside {section}")
        pos = sec["offset"] + delta
        return data[pos:pos + length]

    def call(start, dest):
        body = read(".text", start, fdes[start]["end"] - start)
        site, = [start+i for i in range(len(body)-4) if body[i] == 0xe8 and
                 start+i+5+struct.unpack_from("<i", body, i+1)[0] == dest]
        return hex(site)

    records, bodies = [], bytearray()
    for method, wrapper, lea, store in SPECS:
        poll = routes[method]
        require(poll <= lea <= fdes[poll]["end"] - 7, "outside request poll")
        rex, op, modrm, delta = struct.unpack("<BBBi", read(".text", lea, 7))
        require(rex in (0x48, 0x4c) and op == 0x8d and modrm & 0xc7 == 5, "not RIP LEA")
        vt = lea + 7 + delta
        size, align = struct.unpack("<QQ", read(".data.rel.ro", vt+8, 16))
        start, handler = pointers[vt], pointers[vt+24]
        end = fdes[start]["end"]
        body = read(".text", start, end-start)
        (names, code, rel), = [f for f in funcs if "drop_in_place" in f[0][0]
                               and (".."+wrapper+".." in f[0][0] or ".."+wrapper+"$LT$" in f[0][0])]
        rels = [dict(offset=o, width=4, type=k, addend=a) for o, k, a in rel]
        refs = [start + o + 4 + struct.unpack_from("<i", body, o)[0] for o, _, _ in rel]
        require(refs == [0x29e6c90, 0x29e4c10, 0x29e4c10, 0x63f0a50, 0x64df4c0],
                "nested read / store cleanup")
        result = measure(code, body, rels)
        states = []
        for pos in (4, 16, 25, 34):
            if body[pos:pos+2] not in (b"\x80\xbf", b"\x80\xbb"):
                break
            state, tag = struct.unpack_from("<IB", body, pos+2)
            require(tag == 3 and state < size, "pending test")
            states.append(state)
        require(len(states) in (3, 4) and align == 8, "handler layout")
        for changed, masks in [(code[:10]+bytes([code[10]^1])+code[11:], rels),
                               (code[:-1], rels), (code, rels[1:])]:
            try:
                measure(changed, body, masks)
            except ValueError:
                continue
            raise ValueError("control accepted")
        print(method, hex(start), len(code), states, "raw", result["raw_equal_bytes"],
              "qualified", result["relocation_qualified"])
        records.append(dict(name=method, start=start, end=end, fde=fdes[start], symbol=names[0],
                            request_poll=hex(poll), table_lea=hex(lea), table=hex(vt),
                            handler=hex(handler), frame_size=size, state_offsets=states,
                            store_call=call(handler, store), store_poll=hex(store),
                            read_call=call(store, 0x2a0bf50), target_references=list(map(hex, refs)),
                            source_body_sha256=digest(code), target_body_sha256=digest(body),
                            source_offset=len(bodies), relocations=rels, comparison=result))
        bodies.extend(code)
    print("All pending tag, short extent and missing relocation corruptions rejected.")
    totals = summarize([r["comparison"] for r in records])
    print(totals)
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=SHA,
               compiler=compiler, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                          for p in INPUTS + [PREVIOUS]}, totals=totals, records=records)
    for name, value in [("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, f"rebuild drift: {name}")


if __name__ == "__main__":
    main()
