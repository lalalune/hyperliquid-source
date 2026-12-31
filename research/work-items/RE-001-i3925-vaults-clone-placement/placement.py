"""RE-001 #3925. Place three independently compiled Vault clones. Never run the target."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VALUE = 0x51D10D0
# (length, L1Map cleanup, overflow Location if present)
BODIES = {0x50F8A80: (1282, 0x50F2380, 0x64A0DC8), VALUE: (818, 0x51C82A0, None),
          0x561DE40: (955, 0x56422A0, 0x64A9878)}
SLOTS = {"_rjem_malloc": 0x64DF480, "memcpy": 0x64DF508, "unwrap_failed": 0x64DF830,
         "panic_const_add_overflow": 0x64DF520, "handle_error": 0x64DF498,
         "panic_in_cleanup": 0x64DF4C0, "_rjem_sdallocx": 0x64DF4A0}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def packet(name, script):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / name / script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def digest(data):
    return hashlib.sha256(data).hexdigest()


def binding(va, r):
    """Map rustc relocation symbols to reviewed link addresses, independent of field bytes."""
    _, cleanup, overflow = BODIES[va]
    name = r["symbol"]
    if r["kind"] == 9:
        label, = [k for k in SLOTS if k in name]
        return label, SLOTS[label]
    if r["kind"] == 2:
        obj = r.get("constant") or r["object"]
        path = obj.get("path") or obj["file"]
        if path.endswith("alloc/src/collections/btree/map.rs"):
            return "btree/map", 0x64A3EB8
        require(overflow and path.endswith("core/src/iter/adapters/enumerate.rs"), path)
        return "iter/enumerate", overflow
    require(r["kind"] == 4, "relocation type")
    if name == "_Unwind_Resume":
        return name, 0x63F0A50
    if "clone_subtree" in name and "SetValZST" in name:
        return "set clone", 0x521B4D0
    require("VaultUserState" in name, name)
    if "drop_in_place" in name and "L1Map" in name:
        return "map cleanup", cleanup
    if "clone_subtree" in name:
        return "map clone", 0x522BC40
    require("VecDeque" in name and "clone" in name, name)
    return "ring clone", 0x582F200


def place(va, code, fields):
    out = bytearray(code)
    links = []
    end = 0
    for r in fields:
        offset = r["offset"]
        require(end <= offset <= len(code)-4 and r["addend"] == -4, "field bounds or addend")
        end = offset + 4
        require(code[offset:end] == bytes(4), "expected zero RELA field")
        label, target = binding(va, r)
        struct.pack_into("<i", out, offset, target + r["addend"] - (va + offset))
        links.append(dict(offset=offset, kind=r["kind"], name=label, address=hex(target)))
    require(len(links) == (18 if va == VALUE else 20), "field count")
    return bytes(out), links


def sources(build):
    value = packet("RE-010-node115-vault-clone-51d10d0", "rebuild.py")
    exchange = packet("RE-010-node115-exchange-state-clones", "verify.py")
    node = exchange.Node()
    require(exchange.SHA == SHA, "node digest")
    if build:
        value.compile_probe(build / "value")
    report, code = value.run(build / "value" if build else None)
    require(report == json.loads((value.HERE / "records.json").read_text()), "value report")
    yield VALUE, code, report["functions"][0]["relocations"], node
    rec, fs = exchange.load()
    for case, model, saved in zip(exchange.DOC["cases"], rec["models"], fs, strict=True):
        va = int(case["address"], 16)
        if va not in BODIES:
            continue
        f = saved
        if build:
            compiled = exchange.rebuild(case["build"], build)
            f = exchange.pick(compiled, dict(case, bytes=BODIES[va][0]))
            require(f["body"] == saved["body"], "compiled object")
        result = exchange.compare(node, case, f)
        for k, v in result.items():
            if k != "fields":
                require(v == model[k], k)
        # The compiler hashes of the local crate and anonymous constants vary by path.
        for a, b in zip(result["fields"], model["fields"], strict=True):
            require(binding(va, a) == binding(va, b), "symbol binding")
            require({**a, "symbol": b["symbol"]} == b, "operand or referent")
        yield va, f["body"], result["fields"], node


def verify(build=None):
    blob = b""
    records = []
    for va, code, fields, node in sources(build):
        n = BODIES[va][0]
        require(len(code) == node.extent(va) == n, "FDE length")
        raw, links = place(va, code, fields)
        target = node.read(va, n)
        require(raw == target, hex(va))
        # Every individual relocation and one non-field instruction byte must matter.
        for off in [0, *(r["offset"] for r in links)]:
            bad = bytearray(raw)
            bad[off] ^= 1
            require(bad != target, "mutation accepted")
        print(hex(va), n, "equal bytes,", len(links), "bindings,", len(links)+1, "changes rejected")
        records.append(dict(start=hex(va), bytes=n, offset=len(blob), object_sha256=digest(code),
                            placed_sha256=digest(raw), bindings=links))
        blob += raw
    require(len(blob) == 3055 and {int(r["start"], 16) for r in records} == BODIES.keys(), "scope")
    return blob, dict(target_sha256=SHA, records=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    blob, doc = verify(args.build.resolve() if args.build else None)
    for name, data in (("placed.bin", blob), ("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)
    print(SHA, len(blob), "bytes after placement, no masks")
