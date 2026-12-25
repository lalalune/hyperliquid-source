"""Project ET_REL bytes and field descriptions only. No target binary dependency."""
from hashlib import sha256
from pathlib import Path
import json
import sys


HERE = Path(__file__).resolve().parent
SUBJECTS = {0x1607710:"base64",0x16955d0:"tree_drop",0x1698e30:"sort",0x2320550:"debug_a",
            0x3244cc0:"any",0x3d517e0:"uint",0x3d9ea90:"debug_b",0x3dc2360:"pairs",
            0x3dd6870:"strings",0x435059c:"once",0x4545340:"error_a",0x57e9100:"error_b",
            0x5b3e950:"debug_c",0x5c409d0:"tree_collect",0x5c66fe0:"reserve"}


def templates():
    out = {}
    for row in json.loads((HERE/"previous.json").read_bytes()):
        pc = row["start"]
        while "prior_candidate" in row:
            row = row["prior_candidate"]
        source = row["source"]
        off,n = source["offset"],source.get("length",row["end"]-pc)
        b = Path(source["path"]).read_bytes()[off:off+n]
        if len(b)!=n or sha256(b).hexdigest()!=source["body_sha256"]:
            raise ValueError("compiler body")
        pointer = row["relocations"]
        entry = json.loads(Path(pointer["path"]).read_bytes())
        for k in pointer["pointer"][:-1]:
            entry = entry[k]
        fields = []
        for f in entry[pointer["pointer"][-1]]:
            pos,kind,a = f["offset"],f.get("kind",f.get("type")),f["addend"]
            if not (kind in (2,4,9) and f.get("width",4)==4 and b[pos:pos+4]==bytes(4)):
                raise ValueError("expected RELA field")
            fields.append([pos,f.get("symbol",""),kind,a])
        out[SUBJECTS[pc]] = dict(body=b.hex(),fields=fields,symbol=entry.get("source_symbol",entry.get("symbol")))
    return out


if __name__=="__main__":
    json.dump(templates(),sys.stdout,indent=2)
    print()
