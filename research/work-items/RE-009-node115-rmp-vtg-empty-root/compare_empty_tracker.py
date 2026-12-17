"""Compare the ordinary empty #115 vtg tracker with its raw ABCI subtree."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from types import ModuleType

FIELD = "vtg"
SLOT = 32
KEYS = ("name", "hsc", "i")
DEPENDENCIES = {
    "rmp": ("RE-009-node115-msgpack-context-projection/project.py",
            "77b38608aca44aac753c6440038b5baf2646474846aaba911794ed99f84be3cf"),
    "tree": ("RE-009-node115-context-root-isolation/isolate.py",
             "acb3c71a3c56b42d9614aeb78225cfc90f364e8468db144c0f55e22a175fc3ec"),
}


def load_helpers(folder):
    modules = {}
    for name, (relative, pin) in DEPENDENCIES.items():
        path = folder / relative
        source = path.read_bytes()
        if hashlib.sha256(source).hexdigest() != pin:
            raise ValueError(f"source pin mismatch for {relative}")
        module = ModuleType(f"node115_vtg_{name}")
        exec(compile(source, str(path), "exec"), module.__dict__)
        modules[name] = module
    return modules


def word(value, label):
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError(f"expected unsigned 64-bit {label}")
    return value.to_bytes(8, "little")


def name_leaf_bytes(name):
    """Bytes 0x141a8c0 appends for a UTF-8 name: LE64 byte length, then the bytes."""
    return len(name).to_bytes(8, "little") + name


def read_checkpoint(rmp, path, pin, height):
    import msgpack

    def exchange(u):
        return rmp.select(u, {
            FIELD: lambda obj: rmp.select(obj, dict.fromkeys(KEYS, rmp.read_value)),
            "locus": lambda loc: rmp.require(loc, "ctx", lambda ctx: rmp.require(ctx, "height", rmp.read_value)),
        })

    with path.open("rb") as stream:
        reader = rmp.HashingReader(stream)
        unpacker = msgpack.Unpacker(reader, raw=False)
        try:
            fields = rmp.require(unpacker, "exchange", exchange)
        except msgpack.OutOfData as error:
            raise ValueError("incomplete named checkpoint object") from error
        consumed = unpacker.tell()
        while reader.read(65536):
            pass
        if reader.digest.hexdigest() != pin:
            raise ValueError("checkpoint SHA-256 mismatch")
        if consumed != reader.count:
            raise ValueError("trailing bytes after checkpoint object")
    if type(fields.get("locus")) is not int or fields["locus"] != height:
        raise ValueError("checkpoint Context height mismatch")
    values = fields.get(FIELD, {})
    if set(values) != set(KEYS) or type(values["name"]) is not str:
        raise ValueError("expected vtg name, hsc and i fields")
    if type(values["hsc"]) is not list or values["hsc"]:
        raise ValueError("expected the named empty hsc branch")
    if type(values["i"]) is not list or values["i"]:
        raise ValueError("vtg i must be an empty sequence for this comparison")
    return values["name"].encode("utf-8")


def compare(kit, helper, height, checkpoint, checkpoint_pin, reference, reference_pin):
    word(height, "checkpoint height")
    name = read_checkpoint(kit["rmp"], checkpoint, checkpoint_pin, height)
    tree = kit["tree"]
    digest, ordered = tree.read_export(reference, reference_pin, height)
    if tree.digest(helper, ordered) != digest:
        raise ValueError("reference tree does not reproduce its stated raw ABCI digest")
    if type(ordered) is not tuple:
        raise ValueError("expected raw Exchange branch")

    def leaf(raw):
        output = subprocess.run([helper.resolve()], input=raw, check=True, capture_output=True)
        value = output.stdout.decode("ascii").strip()
        if not tree.DIGEST.fullmatch(value):
            raise ValueError("local helper returned an invalid digest")
        return bytes.fromhex(value[2:])

    expected = ((0, leaf(name_leaf_bytes(name))), (1, ()), (2, ((2, leaf(bytes(8))),)))
    actual = dict(ordered).get(SLOT)
    children = dict(actual) if type(actual) is tuple else {}
    return {"height": height, "reference_raw_digest": digest, "ordered_vtg_slot_matches": actual == expected,
            "fields": {name: children.get(index) == child
                       for (index, child), name in zip(expected, KEYS)}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("helpers", type=Path)
    parser.add_argument("hash_helper", type=Path)
    parser.add_argument("height", type=int)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("checkpoint_sha256")
    parser.add_argument("reference", type=Path)
    parser.add_argument("reference_sha256")
    args = parser.parse_args()
    try:
        result = compare(load_helpers(args.helpers), args.hash_helper, args.height, args.checkpoint,
                         args.checkpoint_sha256, args.reference, args.reference_sha256)
    except (ValueError, OSError, TypeError, RecursionError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ordered_vtg_slot_matches"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
