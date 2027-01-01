"""RE-011 #3922. Verify the four-argument eth_call visitor. MIT."""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MACRO = HERE.parent / "RE-011-i3922-evm-rpc-server-macro"
sys.path.insert(0, str(MACRO))
import extract
from link import load
spec = importlib.util.spec_from_file_location("macro_check", MACRO / "verify.py")
macro = importlib.util.module_from_spec(spec)
spec.loader.exec_module(macro)
sys.path.insert(0, str(HERE.parent / "RE-011-i3922-using-big-blocks"))
from verify import direct, digest, readers, require, unwind
from key import measure, name
import byte_progress
import vaults_registry_i3925 as registry

A, DYING = 0x1f82690, 0x2444fa0
BIN, DOC = HERE / "visitor.bin", HERE / "records.json"


def compare(d, image, target, elf):
    require((d / "Cargo.lock").read_bytes() == (MACRO / "Cargo.lock").read_bytes(), "lock")
    deps = d / "target/release/deps"
    objects = [unwind.Object(p.read_bytes()) for p in sorted(deps.glob(
        "evm_rpc_api-*evm_rpc_api*.rcgu.o.rcgu.o")) if "no-opt" not in p.name]
    funcs = [(obj, *f) for obj in objects for f in obj.functions()]
    root, = [f for f in funcs if f[-1] == 6175 and any(
        "18deserialize_struct" in s and "ParamsObject" in s for s in f[1])]
    row, body, code = measure(root, A, image, target)
    require("BlockOverrides" in row["symbol"] and "TransactionRequest" in row["symbol"], "reader")
    require(len(row["relocations"]) == 130 and len(row["sites"]) == 51, "bounds")
    obj, _, sec, pos, _ = root
    kind, index, add = obj.relocations(sec)[pos+2647]
    sym = obj.text(obj.syms[index][0])
    child, = [f for f in funcs if sym in f[1]]
    require((kind, add) == (4, -4) and "dying_next" in name(sym), "iterator helper")
    co, _, cs, cp, size = child
    helper, _ = co.body(cs, cp, size)
    end = image.fdes[DYING]
    require(size == 942 and end-DYING == 938, "preserve helper mismatch")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        extract.main(str(deps / "evm_rpc_api-*.rcgu.o"), tmp, [A])
        nodes, blob = load(tmp)
        graph = {p.name: digest(p.read_bytes()) for p in sorted(Path(tmp).glob("objects.*"))}
    linked, = macro.rows(elf, nodes, blob, [A])
    require(linked["source_offset"] == 0 and linked["source_body_sha256"] == digest(body)
            and body == blob[:6175] and linked["target_body_sha256"] == digest(code), "graph identity")
    counts = collections.Counter()
    for field, edge in zip(row["relocations"], linked["relocations"], strict=True):
        require(all(field[k] == edge[k] for k in field), "ELF relocation drift")
        field.update(edge)
        counts[field["result"]] += 1
        if field["offset"] == 2647:
            require(field["result"] == "differs" and field["target"] == DYING, "wrong iterator")
    require(counts == {"equal": 96, "open": 19, "differs": 15}, "binding classes")
    require(not byte_progress.compare(body, code, row["relocations"][1:])["relocation_qualified"],
            "omitted relocation")
    for off in (0, 2297, 3116, 5545):
        if off == 0:
            at = 0
        else:
            ref, = [r for r in nodes[0]["relocations"] if r[0] == off]
            at = nodes[ref[4]]["offset"] + (16 if off == 5545 else 0)
        bad = bytearray(blob)
        bad[at] ^= 1
        require(not macro.rows(elf, nodes, bytes(bad), [A]), f"corruption {off}")
    table, = [nodes[r[4]] for r in nodes[0]["relocations"] if r[0] == 555]
    require(len(table["relocations"]) == 5, "switch")
    for r in table["relocations"]:
        r[5] += 1
        require(not macro.rows(elf, nodes, blob, [A]), "wrong switch destination")
        r[5] -= 1
    wrong = bytearray(code)
    struct.pack_into("<i", wrong, 2647, 0x1d75420-A-2651)
    require(byte_progress.compare(body, wrong, row["relocations"])["relocation_qualified"]
            and A+2651+struct.unpack_from("<i", wrong, 2647)[0] != DYING, "redirect")
    return dict(target_sha256=readers.SHA, records=[row], graph=graph, references=dict(counts),
                poll=direct(image, 0x2d087e0, 0x1d74100, 1),
                wrapper=direct(image, 0x1d74100, A, 1), iterator=direct(image, A, DYING, 1),
                cleanup=dict(symbol=name(sym), start=DYING, end=end, compiled_length=size,
                             compiled_sha256=digest(helper),
                             target_sha256=digest(target.body(DYING, end-DYING)))), body


def register(row):
    ident = "node115-fp-i3922-eth-call-visitor-1f82690"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and A < w["end"]:
            require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    w = dict(id=ident, component="evm-rpc", target="node115", start=A, end=row["end"],
             label="eth_call four-field ParamsObject reader (0x1f82690)",
             target_body_sha256=row["target_body_sha256"],
             source=dict(path=source, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
             source_kind="Rust jsonrpsee server expansion, unplaced ThinLTO object",
             boundary_basis="Whole #115 FDE, 51 LSDA rows, caller and jump table in check.py",
             evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([w], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), "distinct builds")
    image, target, elf = readers.Image(), unwind.load_target(), macro.Target()
    proof, body = compare(args.first, image, target, elf)
    require((proof, body) == compare(args.second, image, target, elf), "build drift")
    data = (json.dumps(proof, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    print("RE-011 #3922 node #115", readers.SHA)
    for k in ("poll", "wrapper", "iterator"):
        print(k, *map(hex, proof[k]))
    row, = proof["records"]
    print(hex(A), hex(row["end"]), row["bytes"], row["raw_equal_bytes"],
          row["equal_non_relocation_bytes"], len(row["relocations"]), proof["references"])
    print("FDE CIE LSDA rows", hex(row["fde"]), hex(row["cie"]), hex(row["lsda"]), len(row["sites"]))
    print("source", row["source_body_sha256"], row["symbol"])
    print("unmatched", proof["cleanup"])
    print("two builds equal, rejected short frame, opcode, omitted RELA, field name, vtable, panic line and five switch changes")
    if args.register:
        register(row)
