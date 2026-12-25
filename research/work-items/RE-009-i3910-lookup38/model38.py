"""Project compiler-only inputs. Observed destinations, scores and target bodies are excluded."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
MODELS = ITEMS/"RE-002-node115-elf-rmp-message-readers"
INDEX = ITEMS/"RE-009-i3910-index-reference"
ENTRY = 0x1a17fb0
LENGTH = 5436
sys.path.insert(0, str(INDEX))
from replay import SHA, digest, refs, require


def load(file):
    return json.loads(file.read_bytes())


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"))+"\n").encode()


def key(field):
    if "role" in field:
        return field["role"]
    for k in ("bytes", "location", "words"):
        if k in field:
            return k+"="+json.dumps(field[k], sort_keys=True, separators=(",", ":"))
    require("table" in field, "unknown field type")
    return "table"


def compiler():
    models = load(MODELS/"records.json")["models"]
    reader = models[2468]
    raw = bytes.fromhex(reader["body"])
    require(len(raw) == LENGTH and len(reader["fields"]) == 83, "reader extent")
    require("::EvmTxLookup as Deserialize>::__Visitor" in reader["role"], "type")
    obj = load(HERE/"detached.json")
    require(raw == bytes.fromhex(obj["body"]), "different reader input")
    # Keep only compiler function shapes. No referred name or observed address is needed.
    shapes, relocs = {}, []
    for f, g in zip(reader["fields"], obj["fields"], strict=True):
        off = f["offset"]
        require((off, f["kind"], f["addend"]+4) == (g["offset"], g["kind"], g["delta"])
                and f["addend"] == -4 and raw[off:off+4] == bytes(4), "relocation")
        relocs.append((off, g["kind"], g["addend"]))
        c = g["compiled"]
        if "function" in c:
            shapes[off] = {k: c[k] for k in ("size", "fields", "sha256")}
        if "table" in f:
            require(f["table"] == c["arms"], "jump labels")

    # Derive the search vocabulary solely from independently compiled unlinked functions.
    roles = {key(f) for f in reader["fields"]} - {"table"}
    family = reader["role"].split("::<<at_")[0]+"::"
    peers = []
    for model in models:
        n = len(model["body"])//2
        if n < 1000 or not model["role"].startswith(family) or model is reader:
            continue
        shape = dict(size=n, fields=[f["offset"] for f in model["fields"]],
                     sha256=digest(bytes.fromhex(model["body"])))
        fields = [(f["offset"], f["kind"], f["addend"], key(f)) for f in model["fields"]
                  if key(f) in roles]
        peers.append((shape, fields))
    return dict(reader=reader, shapes=shapes, peers=peers, relocs=relocs)

