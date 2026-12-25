"""Project only zero-filled compiler bodies and relocation metadata from prior peer records."""
from hashlib import sha256
import json
from pathlib import Path
import sys

W = Path("research/work-items")
J = W/"RE-009-i3910-journal-more"
H = W/"RE-009-i3910-storage-const-hex-reference-fixes"
B = W/"RE-011-node115-evm-block-writers"


def read(f):
    return json.loads(f.read_bytes())


def peer(body, sha, fields, symbol):
    if sha256(body).hexdigest() != sha or not all(body[f["offset"]:f["offset"]+4] == bytes(4) for f in fields):
        raise ValueError("not a detached ET_REL body")
    return dict(size=len(body), sha256=sha, symbol=symbol, body=body.hex(), fields=fields)


def project():
    bodies = read(J/"unplaced.json")
    result = {}
    for name, rows, start, group in (
            ("slot", read(J/"records.json"), "0x38dcca0", "slot"),
            ("nonce", read(J/"helpers.json"), "0x4661d50", "account"),
            ("contract", read(H/"records.json")["windows"], 0x38dc850, ""),
            ("hex", read(H/"records.json")["windows"], 0x4592490, "")):
        r, = [r for r in rows if r["start"] == start]
        if group:
            b = bytes.fromhex(bodies[group+"/"+start])
            sha = r["sha256"]
        else:
            off = r["source_offset"]
            b = (H/"bodies.bin").read_bytes()[off:off+r["bytes"]]
            sha = r["source_body_sha256"]
        fields = [{k: f[k] for k in ("offset", "kind", "delta", "compiled")} for f in r["fields"]]
        result[name] = peer(b, sha, fields, r["symbol"])
    for name, i, symbol in [("input", 17, "ReadPrecompileInput"), ("result", 20, "ReadPrecompileResult"),
                            ("json", 21, "BlockAndReceipts")]:
        r = read(B/"census.json")["windows"][i]
        if symbol not in r["symbol"] or ("serde_json" if name == "json" else "FallibleWriter") not in r["symbol"]:
            raise ValueError("unexpected specialization")
        off = r["offset"]
        b = (B/"bodies.bin").read_bytes()[off:off+r["end"]-r["start"]]
        fields = [dict(offset=f["offset"], kind=f["type"], delta=f["addend"]+4) for f in r["relocations"]]
        result[name] = peer(b, r["body_sha256"], fields, r["symbol"])
    return result


if __name__ == "__main__":
    json.dump(project(), sys.stdout, sort_keys=True, indent=2)
    print()
