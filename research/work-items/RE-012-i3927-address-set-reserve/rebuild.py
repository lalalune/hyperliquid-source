"""RE-012 #3927. Rebuild the address-set collector and its reserve path together."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-001-node115-address-set-rebuilds"
WAVE = HERE.parent / "RE-002-i11390-rust-alloc-relocations-wave1"
LINK = HERE.parent / "RE-002-node115-sort-reverse-link"
spec = importlib.util.spec_from_file_location("address_probe", BASE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
START, RESERVE, GROW = 0x22BD170, 0x231E050, 0x231DC90
EXTRA = """    #[repr(align(32))] struct Wide([u8; 2048]);
    black_box(Vec::<Wide>::reserve as fn(&mut Vec<Wide>, usize));
    black_box(Vec::<()>::reserve as fn(&mut Vec<()>, usize));
"""


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(path):
    return json.loads(path.read_bytes())


def pack(obj):
    return dict(body=obj["body"].hex(), fields=obj["rel"], cfi=obj["cfi"].hex(),
                lsda=obj["lsda"].hex(), augmentation=obj["augmentation"])


def called(obj, offset):
    field, = [r for r in obj["fields"] if r["offset"] == offset]
    require(field["kind"] == 4 and field["addend"] == -4, "expected direct call")
    return field["symbol"]


def build():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=work) as temp:
        probe = Path(temp) / "harness"
        shutil.copytree(BASE / "harness", probe, ignore=shutil.ignore_patterns("target"))
        main = probe / "src/main.rs"
        text = main.read_text(encoding="utf-8")
        start = "fn main() {\n"
        require(text.count(start) == 1, "probe entry")
        main.write_text(text.replace(start, start + EXTRA), encoding="utf-8")
        config = v.builds()["mapped"]
        old = config["manifest"]
        try:
            config["manifest"] = str(probe / "Cargo.toml")
            objects = v.rebuild("mapped", work / "addr3927")
        finally:
            config["manifest"] = old
        caller = pack(v.pick(objects, {**v.DOC["cases"][1], "bytes": 993}))
        reserve, = objects[called(caller, 698)]
        grow, = objects[called(pack(reserve), 96)]
        return [caller, pack(reserve), pack(grow)]


def link(node, addr, obj, addresses):
    raw = bytes.fromhex(obj["body"])
    out = bytearray(raw)
    end = 0
    require(len(addresses) == len(obj["fields"]), "field count")
    for field in obj["fields"]:
        pos = field["offset"]
        kind, dest = addresses[pos]
        require((kind, -4) == (field["kind"], field["addend"]), "field type")
        require(pos >= end and raw[pos:pos+4] == bytes(4), "nonzero or overlapping fields")
        end = pos + 4
        struct.pack_into("<i", out, pos, dest - addr - end)
    target, cfi, lsda, aug = node.func(addr, len(bytes.fromhex(obj["lsda"])))
    require((cfi.hex(), lsda.hex(), aug) == (obj["cfi"], obj["lsda"], obj["augmentation"]), "unwind")
    require(out == target, f"body mismatch at {addr:#x}")
    return bytes(out)


def compare(node, objects):
    caller, reserve, grow = objects
    old, raw = v.load()
    v.replay(node, old, raw)
    require(caller["body"] == raw[1]["body"].hex(), "collector object changed")
    def signatures(fields):
        return [(f["offset"], f["kind"], f["addend"], f["symbol"].split(".llvm.")[0]) for f in fields]

    require(signatures(caller["fields"]) == signatures(raw[1]["rel"]), "collector relocations")
    require("do_reserve_and_handle" in called(caller, 698), "reserve symbol")
    require("finish_grow" in called(reserve, 96), "growth symbol")
    require([len(bytes.fromhex(o["body"])) for o in objects] == [993, 142, 233], "body lengths")

    # The sibling compilation uses the same reserve symbol, with a different call PC.
    sibling, = [f for f in old["models"][0]["fields"] if f["offset"] == 698]
    original, = [f for f in old["models"][1]["fields"] if f["offset"] == 698]
    require(sibling["symbol"] == original["symbol"] and sibling["target"] == hex(RESERVE),
            "sibling binding")
    prior = read(WAVE / "comparison.json")["records"][446]
    require(prior["start"] == START and prior["relocations"] == [
        dict(offset=698, addend=-4, kind=4, width=4)], "prior open call")
    fields = {pos: (kind, dst) for pos, kind, add, dst, *_ in prior["fields"] if add == -4}
    prior_body = (WAVE / "placed.bin").read_bytes()[prior["source_offset"]:prior["source_offset"]+993]
    require(v.sha(prior_body) == prior["source_body_sha256"], "prior digest")

    bindings = read(LINK / "linked-comparison.json")
    witness, = [r for r in bindings["records"] if r["id"] == "node115-coll-w12-231e050"]
    require(bindings["target_sha256"] == v.SHA and witness["binding"] == GROW, "growth binding")
    slots = bindings["fixed_bindings"]
    def indirect(obj):
        values = {}
        for f in obj["fields"]:
            if f["kind"] == 9:
                slot = slots[f["symbol"]]
                require(node.rel.get(slot) in node.fde, "allocator slot")
                values[f["offset"]] = (9, slot)
        return values

    growth = link(node, GROW, grow, indirect(grow))
    helper = link(node, RESERVE, reserve, {**indirect(reserve), 96: (4, GROW)})
    require(v.sha(helper) == witness["sha256"], "independent reserve comparison")
    body = link(node, START, caller, {**fields, 698: (4, RESERVE)})
    require(prior_body[:698] + bytes(4) + prior_body[702:] == prior_body and
            body[:698] + bytes(4) + body[702:] == prior_body, "unexpected delta")
    report = dict(target=v.SHA, start=hex(START), field=698, destination=hex(RESERVE),
                  growth=hex(GROW), prior=v.sha(prior_body), raw_before=prior["raw_equal_bytes"],
                  changed=[i for i, (x, y) in enumerate(zip(body, prior_body)) if x != y],
                  linked=[dict(start=hex(a), size=len(b), sha256=v.sha(b)) for a, b in
                          [(START, body), (RESERVE, helper), (GROW, growth)]])
    return body, report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    source = HERE / "objects.json"
    objects = build() if args.rebuild or args.write else read(source)
    body, report = compare(v.Node(), objects)
    for path, data in [(source, objects), (HERE / "comparison.json", report), (HERE / "placed.bin", body)]:
        blob = data if isinstance(data, bytes) else (json.dumps(data, indent=2) + "\n").encode()
        if args.write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, path.name)
    print("RE-012 #3927 Linux x86-64 node #115", v.SHA)
    print("Rebuilt" if args.write or args.rebuild else "Replayed", "three objects")
    print("Changed offsets", report["changed"])
    for record in report["linked"]:
        print(record["start"], record["size"], "raw equal", record["sha256"])


if __name__ == "__main__":
    main()
