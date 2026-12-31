"""Check the #115 Hyper server cleanup against the pinned ELF and saved Rust objects."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
sys.path.insert(0, "tools")
import unwind_compare_115 as uw

if not __debug__:
    raise SystemExit("Assertions required")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PROTO, STATE, POLL = 0x2aadfc0, 0x2aab980, 0x2a66330
md = Cs(CS_ARCH_X86, CS_MODE_64)
sha = lambda b: hashlib.sha256(b).hexdigest()
TARGETS = {0x2a64be0:571, POLL:17196, PROTO:489, STATE:561}
TAGS = ("drop_in_place$LT$hyper..server..conn..ProtoServer", "drop_in_place$LT$hyper..proto..h2..server..State")


def registry():
    reg = json.loads(Path("research/byte-windows.json").read_bytes())
    assert reg["targets"]["node115"]["sha256"] == SHA
    found = {}
    for path in [None, *reg["shards"]]:
        rows = reg["windows"] if path is None else json.loads(Path(path).read_bytes())["windows"]
        for r in rows:
            for v,n in TARGETS.items():
                if r["start"] < v+n and v < r["end"]:
                    assert (r["start"], r["end"]) == (v, v+n) and v not in found
                    assert r["target_body_sha256"] == sha(image.body(v,n))
                    found[v] = r["id"]
    print("Overlapping registry IDs", {hex(k):v for k,v in sorted(found.items())})


def extract(path):
    copies = []
    obj = uw.Object(path.read_bytes())
    for names, k, pos, size in obj.functions():
        for sym in names:
            if TAGS[0] not in sym:
                continue
            assert pos == 0 and size == len(obj.section(k)) and obj.sh[k][2] & 4
            fields = [[at, kind, add, obj.symbol(s)] for at, (kind,s,add)
                      in sorted(obj.relocations(k).items())]
            frame = obj.frame(k,pos)
            assert frame["range"] == size
            copies.append(dict(symbol=sym,
                               body=obj.section(k).hex(), fields=fields,
                               unwind={f:frame[f] for f in uw.FIELDS}))
    copy, = copies
    return clean(copy)


def xrefs(v, n):
    assert image.fdes[v]["end"] == v+n
    ins = list(md.disasm_lite(image.body(v,n), v))
    assert sum(i[1] for i in ins) == n
    return [[hex(a), image.body(a,k).hex(), m, op] for a,k,m,op in ins
            if m in ("call","jmp") and op in map(hex,TARGETS)]


def fixed(a, b, rel):
    assert len(a) == len(b)
    mask = set()
    for at,kind,add,*_ in rel:
        assert kind in (4,9) and add == -4 and a[at:at+4] == bytes(4)
        mask.update(range(at,at+4))
    assert len(mask) == 4*len(rel)
    return [[i,x,y] for i,(x,y) in enumerate(zip(a,b)) if i not in mask and x != y]


def old():
    base = HERE.parent / "RE-002-i3929-harness-same-extent-census"
    row = json.loads((base/"census.json").read_bytes())["records"][1164]
    start = row["source_offset"]
    raw = (base/"bodies.bin").read_bytes()[start:start+489]
    assert row["start"] == PROTO and sha(raw) == row["source_body_sha256"]
    rel = [[r["offset"],r["kind"],r["addend"]] for r in row["relocations"]]
    diffs = fixed(raw, target, rel)
    assert len(diffs) == 11 and all(y-x == 32 for _,x,y in diffs)
    assert sum(x==y for x,y in zip(raw,target)) == 394
    return dict(id=row["id"], symbol=row["source_symbol"], sha256=sha(raw), diffs=diffs, fields=rel)


def decoded(src, fields, body):
    refs = []
    for at,kind,add,name in fields:
        dest = PROTO + at - add + struct.unpack_from("<i",body,at)[0]
        if kind == 4:
            assert src[at-1] in (0xe8,0xe9)
            assert dest in image.fdes or dest == 0x63f0a50
            if TAGS[1] in name:
                assert dest == STATE
        else:
            assert kind == 9 and src[at-2:at] in (b"\xff\x15",b"\xff\x25")
            assert dest in image.slots
        refs.append([at,hex(dest),image.slots.get(dest)])
    return refs


def clean(value):
    return json.loads(json.dumps(value, default=lambda b: b.hex(), sort_keys=True))


def controls():
    rows = json.loads((HERE/"controls.json").read_bytes())
    for key,row in rows.items():
        b = bytes.fromhex(row["body"])
        assert len(b) == int(key.split("-")[0]) != len(target)
        assert sha(b) == row["sha256"]
        assert ("ConnectInfo" in row["symbol"]) == key.endswith("peer")
    for n in ("438", "429"):
        plain, peer = [rows[n+tag] for tag in ("-plain", "-peer")]
        assert plain["fields"] == peer["fields"]
        diffs = fixed(bytes.fromhex(plain["body"]),bytes.fromhex(peer["body"]),plain["fields"])
        assert len(diffs) == 9 and all(y-x == 32 for _,x,y in diffs)


def state_helper(fields):
    base = HERE.parent/"RE-002-node115-hyper-client-objects"
    row = json.loads((base/"census.json").read_bytes())["records"][7]
    assert (row["start"],row["end"]) == (STATE,STATE+561)
    at = row["source_offset"]
    body = (base/"bodies.bin").read_bytes()[at:at+561]
    assert sha(body) == row["source_body_sha256"]
    mask = [(r["offset"],r["width"]) for r in row["relocations"]]
    assert len(mask) == 25 and uw.same_code(body,mask,image.body(STATE,561))
    for offset,_,_,name in fields:
        if offset in (268,415):
            assert name.split("17h")[0] == row["symbol"].split("17h")[0]


def record(candidate, short):
    before = old()
    src = bytes.fromhex(candidate["body"])
    fields = candidate["fields"]
    assert "ConnectInfo" in candidate["symbol"] and "SocketAddr" in candidate["symbol"]
    assert len(src) == len(target) == 489 and not fixed(src,target,fields)
    assert [row[:3] for row in fields] == before["fields"] and len(fields) == 24
    assert len(bytes.fromhex(short["body"])) == short["unwind"]["range"] == 456
    assert short["symbol"] == candidate["symbol"]
    assert candidate["unwind"] == clean({f:image.frame(PROTO)[f] for f in uw.FIELDS})
    state_helper(fields)
    edges = decoded(src,fields,target)
    assert [at for at,_,_,name in fields if TAGS[1] in name] == [268,415]
    assert [r[0] for r in fields if "drop_in_place$LT$axum..extension..AddExtension" in r[3]] == [78,242,279,384]
    assert all(where == "0x2ab04c0" for (_,_,_,name),(_,where,_) in zip(fields,edges)
               if "drop_in_place$LT$axum..extension..AddExtension" in name)
    assert all(where == "0x64df4a0" for (_,_,_,name),(_,where,_) in zip(fields,edges)
               if name == "sdallocx")
    raw = sum(x==y for x,y in zip(src,target))
    assert raw == 405 and src[249] == src[407] == 0xc0
    # A changed fixed byte, shifted start, missing relocation and shortened body must fail.
    assert fixed(src,target[:249]+b"\xa0"+target[250:],fields)
    assert fixed(src,image.body(PROTO+1,489),fields) and fixed(src,target,fields[1:])
    assert not uw.same_code(src[:-1],[(r[0],4) for r in fields],target)
    # A relocation-only change passes the fixed test but sends the jump into the body.
    changed = bytearray(target)
    changed[268] ^= 1
    assert not fixed(src,changed,fields)
    try:
        decoded(src,fields,changed)
    except AssertionError:
        pass
    else:
        raise AssertionError("changed State edge accepted")
    scope = {hex(v):dict(fde=hex(image.fdes[v]["fde"]),size=n,xrefs=xrefs(v,n))
             for v,n in TARGETS.items()}
    assert len(scope[hex(POLL)]["xrefs"]) == 5 and len(scope[hex(PROTO)]["xrefs"]) == 2
    return dict(target_sha256=SHA,scope=scope,target=target.hex(),target_body_sha256=sha(target),
                prior=before,compiled=candidate,source_body_sha256=sha(src),references=edges,
                negative_threshold_0=short,metrics=dict(length=489,raw_equal=raw,
                fixed_equal=393,relocations=24,unmatched_fixed=0,qualified_windows=1))


if __name__ == "__main__":
    image = uw.load_target()
    assert sha(image.data) == SHA
    target = image.body(PROTO,489)
    if "--registry" in sys.argv:
        registry()
    packet = HERE/"records.json"
    if "--objects" in sys.argv:
        work = Path("work/i11389-pair-a")
        a, b, negative = [extract(work/f"f{i}.o") for i in (60,100,0)]
        assert a == b
    else:
        saved = json.loads(packet.read_bytes())
        a, negative = saved["compiled"], saved["negative_threshold_0"]
    controls()
    result = record(a,negative)
    if "--emit" in sys.argv:
        assert "--objects" in sys.argv and "--registry" not in sys.argv
        print(json.dumps(result,indent=2, sort_keys=True))
    else:
        assert result == json.loads(packet.read_bytes())
        print("PASS", SHA, result["metrics"])
        print("PASS unwind, xrefs, both h2 State edges, 11 prior differences, 456-byte control")
        print("PASS 429 and 438 byte plain vs peer controls, nine +32 byte changes in each")
        print("PASS fixed mutation, shifted start, omitted RELA, truncation, changed State edge")
