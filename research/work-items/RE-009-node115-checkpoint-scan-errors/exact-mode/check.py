from pathlib import Path
import sys, json
q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent))
from verify_scan import (Object, SHA256, EXACT, OPERANDS, GOT, at, compare, load_image,
                         require, sha, signed, verify_target)

def extract(folder):
    found = []
    symbols = {}
    for f in sorted(folder.glob("main.*.o")):
        data = f.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        obj = Object(data)
        for name,s,pos in obj.labels:
            if s and name and not pos:
                symbols[name] = obj,s
        for sec, (label, code, _) in obj.functions.items():
            if '5exact6select17' in label:
                found.append((obj, sec, label, code))
    (obj, sec, label, code), = found
    fields = []
    for o,k,d,(name,s,pos) in obj.edges(sec):
        addr = OPERANDS[o]
        owner, s = (obj,s) if s else symbols.get(name,(obj,s))
        require(pos == 0 and d == (20 if addr == 0x64f01d8 else -4), "addend")
        if addr in GOT:
            require(k == 9 and GOT[addr][1] in name, "GOT")
        elif addr in (0x4468e30, 0x63f0a50):
            require(k == 4 and ("4scan17" if addr == 0x4468e30 else "_Unwind_Resume") in name, "call")
        else:
            require(k == 2, "PC32")
            if addr == 0x63fe250:
                require(owner.data[s] == at(im, addr, 40) and [e[0] for e in owner.edges(s)] == [24,32], "Once table")
            elif addr == 0x63fe278:
                require(owner.data[s][8:] == at(im, addr+8, 16) and im.location(addr, slots) == ("library/std/src/sync/once.rs",219,20), "Once site")
            else:
                require("BUILD_MODE" in name and len(owner.data[s]) == 32, "mode")
        print(o,k,d,name,hex(addr))
        fields.append(dict(offset=o,kind=k,addend=d,width=4,symbol=name,destination=hex(addr)))
    print(label, compare(code, target, fields))
    return code, fields, label

im = load_image()
target = at(im, EXACT, 518)
slots = im.relative()
require(im.exact_fde(EXACT) == (EXACT, EXACT+518), "FDE")
print(verify_target(im)[hex(EXACT)])
w = Path(sys.argv[1])
code, fields, label = extract(w/"first")
require((code, fields, label) == extract(w/"second"), "build drift")
require([f["offset"] for f in fields] == list(OPERANDS), "fields")
result = compare(code, target, fields)
require(len(code) == len(target) and result["relocation_qualified"], "body")

def matches(data):
    return (len(data) == len(code) and compare(code, data, fields)["relocation_qualified"]
            and all(EXACT+o+4+signed(data,o) == a for o,a in OPERANDS.items()))

require(matches(target) and not matches(target[:-1]), "extent")
for i in range(len(target)):
    bad = bytearray(target)
    bad[i] ^= 1
    require(not matches(bad), "mutation")
print("518 byte mutations and truncation rejected")
row = dict(target_sha256=SHA256, address=hex(EXACT), size=len(target), target_hex=target.hex(),
           target_body_sha256=sha(target), source="compiler.hex", offset=0, source_length=len(code),
           source_sha256=sha(code), dependency=False, label=label, fields=fields, comparison=result)
for file, data in [("compiler.hex",code.hex()), ("records.json", json.dumps([row],indent=2))]:
    if "--record" in sys.argv:
        (q/file).write_text(data+"\n", encoding="utf-8")
    require((q/file).read_text(encoding="utf-8") == data+"\n", "drift")
