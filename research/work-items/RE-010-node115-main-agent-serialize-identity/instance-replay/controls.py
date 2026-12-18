"""#3914 negatives on the real post-LTO MainAgent Vec serializer and linked symbol table."""
from copy import deepcopy
from pathlib import Path
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parents[1]
BORROWED = HERE.with_name("RE-010-node115-agent-serialize-borrowed-identity")
probe = runpy.run_path(str(HERE / "verify.py"))
reject = runpy.run_path(str(BORROWED / "linked-replay/controls.py"))["reject"]
from borrowed_object import _symbols, literal_definition


def controls(path):
    body, link, _ = probe["build"](path)
    data = (path / "release/hl_l1s_maser_bin").read_bytes()
    secs = probe["sections"](data)
    name = link["object"]["symbol"]
    obj = probe["save_objects"](HERE / "harness", path, data)[name]
    object_secs = probe["sections"](obj)
    table, = [s for s in object_secs if s["name"] == ".rela.text." + name]

    def validate(code=obj, calls=link, elf=data, root=path):
        probe["check_object"](code, name, body, calls, elf, probe["rows_of"](), root)

    print("linked", probe["digest"](data), name, hex(link["start"]))
    print("member", probe["digest"](obj), "fields", link["object"]["fields"])
    for i, row in enumerate(link["object"]["fields"]):
        changed = bytearray(obj)
        struct.pack_into("<I", changed, table["offset"] + i * 24 + 8, 41 if row["kind"] == 9 else 9)
        reject("RELA field", validate, changed)

    # Changing only the name to another same-address, same-size alias must fail.
    wanted = link["calls"][0xc6]
    aliases = [n for n, kind, _, va, size in _symbols(data, secs)
               if kind == 2 and va == wanted["address"] and size == wanted["size"]]
    print("linked aliases", hex(wanted["address"]), aliases)
    for other in aliases:
        if other == wanted["symbol"]:
            continue
        changed = deepcopy(link)
        changed["calls"][0xc6]["symbol"] = other
        reject("object callee symbol", validate, obj, changed)

    # The PC32 can reference a Time object in a different codegen unit.
    entries = struct.iter_unpack("<QQq", probe["table"](obj, object_secs, ".rela.text." + name))
    index, = [info >> 32 for off, info, _ in entries if off == 0xb3]
    key, _, section, _, _ = _symbols(obj, object_secs)[index]
    if not section:
        provider, ro, start, size = literal_definition(path, key)
        print("external literal", key, probe["digest"](provider), ro["name"], size)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deps = root / "release/deps"
            deps.mkdir(parents=True)
            reject("nonunique literal definition", validate, obj, link, data, root)
            bad = bytearray(provider)
            bad[ro["offset"] + start] ^= 1
            (deps / "hl_l1s_maser_l1-test.o").write_bytes(bad)
            reject("object literal", validate, obj, link, data, root)
            (deps / "hl_l1s_maser_l1-peer.o").write_bytes(provider)
            reject("nonunique literal definition", validate, obj, link, data, root)

    altered = bytearray(data)
    rel, = [s for s in secs if s["name"] == ".rela.dyn"]
    rows = struct.iter_unpack("<QQq", probe["table"](data, secs, ".rela.dyn"))
    pos, = [rel["offset"] + 24 * i for i, r in enumerate(rows) if r[0] == link["data"][0x13d]["address"]]
    altered[pos + 16] ^= 1
    reject("probe GOT relocation", probe["check"], body, link["start"], altered, secs,
           probe["symbols"](data, secs))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        controls(Path(sys.argv[1]) if len(sys.argv) == 2 else Path(tmp))
