"""Associate the new objects with existing compiler records by Rust role and relocation."""
import hashlib
import json
from pathlib import Path
import struct

from placement import require

WORK = Path("research/work-items")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def prior(values):
    out = {}

    def load(name):
        return json.loads((WORK / ("RE-009-i3910-" + name)).read_bytes())

    def use(va, body, fields, assignments):
        require(va not in out, "duplicate consumer")
        by_off = {at: (k, add, symbol) for at, k, add, symbol in fields}
        require(len(by_off) == len(fields), "overlapping input fields")
        for field, (role, blob) in assignments.items():
            require(by_off[field][:2] == (2, -4), "expected PC32 with addend -4")
            require(blob is None or blob == values[role.split("/")[0]], f"prior data drift {role}")
        out[va] = body, by_off, {off: pair[0] for off, pair in assignments.items()}

    def edges(fields):
        return [(x["offset"], x["kind"], x["addend"], x["symbol"]) for x in fields]

    vaults = WORK / "RE-010-node115-vaults-code-pair/compiler.json"
    upper = json.loads(vaults.read_bytes())["0x141d8f0"]
    datum, = [row for row in upper["fields"] if row["offset"] == 77]
    use(0x141d8f0, bytes.fromhex(upper["body"]), edges(upper["fields"]),
        {77: ("uppercase", bytes.fromhex(datum["value"]))})

    shell = load("restore-drops/objects.json")
    for va, wanted in [(0x14ca700, {14: "nul"}), (0x5c66f50, {14: "display"}),
                       (0x5c67050, {1003: "empty", 1169: "mid", 1196: "suffix", 1223: "unreachable"})]:
        obj = shell[hex(va)]
        sections = obj["sections"]
        user = sections[obj["root"]]
        literals = {}
        for f in user["fields"]:
            if f["offset"] in wanted:
                value = sections[f["child"]]
                require(not value["fields"] and f["position"] == 0, "complete shlex input")
                literals[f["offset"]] = wanted[f["offset"]], bytes.fromhex(value["raw"])
        require(set(literals) == set(wanted), "shlex uses")
        use(va, bytes.fromhex(user["raw"]), edges(user["fields"]), literals)

    once = load("value-drops/objects.json")["1056"]
    message = bytes.fromhex(once["diagnostic"]["message"])
    fields = [(off, typ, add, name) for off, name, typ, add in once["fields"]]
    calls = [off for off, _, _, name in fields if name == ".rodata.constant0"]
    require(len(calls) == 6 and once["diagnostic"]["filename"].endswith("/std/src/sys/sync/once/futex.rs"),
            "Once release")
    for i, va in enumerate([0x1768680, 0x176fa90, 0x27785d0, 0x3d59810, 0x4f30850, 0x5626f50, 0x594a500]):
        use(va, bytes.fromhex(once["body"]), fields, {off: (f"once/{i}", message) for off in calls})

    db = load("db-ffi/compiler.json")
    pin, encoded = db["functions"][14:16]
    raw = lambda name: bytes.fromhex(db["literals"][name])
    use(0x2a0d810, bytes.fromhex(pin["raw"]), pin["fields"], {247: ("options/0", raw("pin"))})
    use(0x26e2a80, bytes.fromhex(encoded["raw"]), encoded["fields"],
        {140: ("engine", raw("engine")), 342: ("utf8", raw("utf8"))})

    task, = load("point-task/census.json")["records"]
    code = (WORK / "RE-009-i3910-point-task/bodies.bin").read_bytes()
    require(sha(code) == task["source_body_sha256"], "point task template")
    # Use only unplaced input attributes. Ignore the census's destination column.
    use(0x2b2be60, code, edges(task["relocations"]), {751: ("twice", None)})

    account = load("account-link/compiler.json")
    for name, va, off, purpose in [("contract", 0x3046600, 50, "lengths"), ("pin", 0x3d5e960, 245, "options/1")]:
        obj = account[name]
        symbol, = [ref for pos, _, _, ref in obj["fields"] if pos == off]
        data = bytes.fromhex(obj["values"][symbol]["raw"])
        if name == "contract":
            texts, = [v["texts"] for v in obj["values"].values() if "texts" in v]
            require(struct.unpack("<3Q", data) == tuple(len(s.encode()) for s in texts), "error lengths")
        use(va, bytes.fromhex(obj["raw"]), obj["fields"], {off: (purpose, data)})
    return out
