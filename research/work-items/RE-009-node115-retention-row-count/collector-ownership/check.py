"""Bind every compiler field of the in-place checkpoint collector."""
from pathlib import Path
import json
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parents[1] / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha

im = load_image()
a = 0x3d5dab0
old = q.parent / "skip-fold"
previous, *helpers = json.loads((old / "records.json").read_text(encoding="utf-8"))
native = at(im, a, 486)
require(im.exact_fde(a) == (a, a+486) and sha(native) == previous["target_body_sha256"], "collector FDE")
require(previous["source_length"] == 478 and relative(im, 0x38c529f, b'\xe8') == a, "baseline")
require(import_name(im, relative(im, 0x63f0a50, b'\xff\x25'), True) == "_Unwind_Resume", "PLT")
print(SHA256, sys.version.split()[0], hex(a), sha(native), "prior extent", previous["source_length"])
sd = ("_rjem_sdallocx", 0x64df4a0, 0x635de30)
resume = ("_Unwind_Resume", None, 0x63f0a50)
drop = ("4Skip", None, 0x3d65110)
refs = {70: ("8try_fold", None, 0x37c1330), 172: sd, 277: ("_rjem_realloc", 0x64df588, 0x635a7a0),
        299: ("handle_alloc_error", 0x64df490, 0x141e251), 353: sd, 416: sd,
        445: drop, 453: resume, 466: ("InPlaceDst", None, 0x3d55c50), 474: drop, 482: resume}


def extract(path):
    funcs = {}
    for f in path.glob("probe.probe.*.o"):
        obj = Object(f.read_bytes())
        for sec, (label, body, _) in obj.functions.items():
            edges = [(o,k,d,n,pos) for o,k,d,(n,_,pos) in obj.edges(sec)]
            funcs[label] = body, edges
    label, = [n for o,k,d,n,pos in funcs["tail"][1] if (o,k,d,pos) == (91,4,-4,0)]
    require("18from_iter_in_place" in label and funcs["tail"][0][90] == 0xe8, "tail edge")
    body, edges = funcs[label]
    require([e[0] for e in edges] == list(refs), "field set")
    fields = []
    for off, kind, add, symbol, pos in edges:
        key, slot, dest = refs[off]
        require(key in symbol and (kind,add,pos) == (9 if slot else 4,-4,0), "compiler operand")
        require(not slot or im.relative()[slot] == dest, "GOT")
        if not slot:
            require(body[off-1] == 0xe8, "PLT32")
        if dest != 0x63f0a50 and not slot:
            h, = [r for r in helpers if int(r["address"],16) == dest]
            code, sub = funcs[symbol.removeprefix(".text.")]
            require(sha(code) == h["source_sha256"] and sha(at(im,dest,len(code))) == h["target_body_sha256"], "callee")
            require(sub == [(r["offset"],9,-4,"_rjem_sdallocx",0) for r in h["fields"]], "callee operands")
        fields.append(dict(offset=off, kind=kind, addend=add, width=4, symbol=symbol,
                           slot=hex(slot) if slot else None, destination=hex(dest)))
    return label, body, fields


w = Path(sys.argv[1])
label, body, fields = extract(w/"a")
require((label,body,fields) == extract(w/"b"), "build drift")
result = compare(body, native, fields)
require(result["relocation_qualified"], "non-operand bytes")
print(result)
mask = set()
for off, (key, slot, dest) in refs.items():
    print(hex(a+off), key, hex(slot or dest), hex(dest))
    mask.update(range(off,off+4))


def valid(target):
    for off, (_, slot, dest) in refs.items():
        delta = int.from_bytes(target[off:off+4], "little", signed=True)
        if a + off + 4 + delta != (slot or dest):
            return False
    return len(target) == len(body) and all(i in mask or x == y for i,(x,y) in enumerate(zip(body,target)))


require(valid(native), "linked comparison")
for j in range(len(native)):
    bad = bytearray(native)
    bad[j] ^= 1
    require(not valid(bad), "accepted corruption")
print("rejected", len(native), "single-byte mutations")
record = dict(target_sha256=SHA256, address=hex(a), size=len(native), target_body_sha256=sha(native),
              source="compiler.hex", offset=0, source_length=len(body), source_sha256=sha(body),
              dependency="rust-alloc", label=label, raw_match=body == native, fields=fields, comparison=result)
for file, text in [("compiler.hex", body.hex()), ("body.json", json.dumps(record, indent=2))]:
    if "--record" in sys.argv:
        (q/file).write_text(text+"\n", encoding="utf-8")
    require((q/file).read_text(encoding="utf-8") == text+"\n", "record drift")
