#!/usr/bin/env python3
"""MIT. Offline interpretation of authenticated #115 greeting decoder."""
import hashlib
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path.cwd()
PACKET = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X

def execute(img, wire, limit=1000, patches=None):
    m = X.Machine(img, patches=patches)
    # No call stubs: every encountered callee must be interpreted.
    m.real = frozenset(img.starts)
    for slot in (0x64e7f70, 0x64e7f78):
        m.memory.statics[slot] = img.relative()[slot]
    output, reader, data = X.HEAP_BASE, X.HEAP_BASE+256, X.HEAP_BASE+512
    m.memory.put_bytes(output, bytes([0xa5])*32)
    m.memory.put_bytes(data, wire)
    m.memory.put_bytes(reader, struct.pack("<QQQQQ", 1, limit, data, len(wire), 0))
    m.run(0x2ce1590, {X.RDI: output, X.RSI: reader})
    tag = m.memory.read(output, 1)
    result = {"tag": tag, "consumed": m.memory.read(reader+16,8)-data,
              "remaining": m.memory.read(reader+24,8), "charged": m.memory.read(reader+32,8)}
    if tag == 18:
        result["value"] = list(m.memory.bytes_at(output+1,2))
    if tag == 5:
        result["found"] = m.memory.read(output+4,4)
        name, size = m.memory.read(output+8,8), m.memory.read(output+16,8)
        result["enum"] = m.memory.bytes_at(name,size).decode()
    return result, m.seen

def encode(img, value):
    m = X.Machine(img)
    output, ref, obj, encoder, data = [X.HEAP_BASE+x for x in (0,64,128,256,512)]
    m.memory.put_bytes(obj,bytes(value))
    m.memory.write(ref,8,obj)
    m.memory.put_bytes(encoder,struct.pack("<QQQQQ",0,0,3,data,0))
    m.run(0x2cd8270,{X.RDI:output,X.RSI:ref,X.RDX:encoder})
    if not (m.memory.read(output,8)==8):
        raise AssertionError()
    if not (m.memory.read(encoder+32,8)==3):
        raise AssertionError()
    return m.memory.bytes_at(data,3),m.seen

def run():
    blob = X.BINARY.read_bytes()
    if not (hashlib.sha256(blob).hexdigest() == X.SHA256):
        raise AssertionError()
    img = X.Image(blob)
    cases = []
    def add(name, wire, tag, limit=1000):
        cases.append((name, wire, limit, tag))
    for b in (0,1):
        for g in (0,1):
            add(f"valid-{b}-{g}", bytes([b,g,0]),18)
    for field in (0,1,2):
        for n in (0,1,2,114,115,116,250,251,255,65535,65536,4294967295):
            if field == 0 and n >255:
                continue
            encoded = bytes([n]) if n <251 or field==0 else (
                b"\xfb"+struct.pack("<H",n) if n<65536 else b"\xfc"+struct.pack("<I",n))
            wire = [b"\x01",b"\x01",b"\x00"]
            wire[field] = encoded
            tag = 18 if n <= (1,1,0)[field] else (8 if field==0 else 5)
            add(f"field-{field}-value-{n}", b"".join(wire),tag)
    for size in (2,4):
        for g in (0,1):
            prefix = b"\xfb" if size==2 else b"\xfc"
            add(f"extended-valid-{size}-{g}", b"\x01"+prefix+g.to_bytes(size,"little")+prefix+bytes(size),18)
    for n in range(3):
        add(f"truncated-{n}", b"\x01\x01\x00"[:n],0)
    for limit in (0,1,4,5,8,9,1000):
        add(f"budget-{limit}",b"\x01\x01\x00",18 if limit>=9 else 2,limit)
    for suffix in (b"\x73",b"\x74",b"\xff",b"\x00\x00\x00"):
        add("suffix-"+suffix.hex(),b"\x01\x01\x00"+suffix,18)
    rows, seen = [], set()
    roundtrips = []
    for name, wire, limit, tag in cases:
        result, visited = execute(img, wire, limit)
        if not (result["tag"] == tag):
            raise AssertionError((name,result,tag))
        if tag==5:
            field, n = int(name.split("-")[1]), int(name.split("-")[-1])
            if not (result["enum"] == ("BroadcastGroup" if field==1 else "TcpId")):
                raise AssertionError()
            if not (result["found"] == n):
                raise AssertionError()
            if not (result["charged"] == (5 if field==1 else 9)):
                raise AssertionError()
            if not (result["remaining"] == (1 if field==1 else 0)):
                raise AssertionError()
        if tag==18:
            if not (result["charged"]==9):
                raise AssertionError()
            encoded, enc_seen = encode(img,result["value"])
            decoded, dec_seen = execute(img,encoded)
            if not (decoded["tag"]==18 and decoded["value"]==result["value"]):
                raise AssertionError()
            if not (encoded==bytes(result["value"]+[0])):
                raise AssertionError()
            roundtrips.append({"case":name,"canonical_hex":encoded.hex()})
            seen |= enc_seen | dec_seen
        if name.startswith("suffix"):
            if not (result["consumed"]==3 and result["remaining"]==len(wire)-3):
                raise AssertionError()
        rows.append({"case":name,"wire_hex":wire.hex(),"limit":limit,**result})
        seen |= visited
    controls = []
    for name, addr, changed, wire in (
        ("bool-threshold",0x2ce15e1,3,b"\x02\x00\x00"),
        ("group-one",0x2ce1608,2,b"\x01\x01\x00"),
        ("id-zero-branch",0x2ce167b,0x85,b"\x01\x01\x00"),
    ):
        baseline,_ = execute(img,wire)
        mutant,_ = execute(img,wire,patches={addr:changed})
        if not (mutant!=baseline):
            raise AssertionError((name,baseline,mutant))
        controls.append({"name":name,"address":hex(addr),"original":blob[img.offset(addr)],
                         "mutated":changed,"baseline":baseline,"mutant":mutant})
    fdes = sorted({img.fde(pc) for pc in seen})
    records = {"target_sha256":X.SHA256,"vectors":rows,"negative_controls":controls,"roundtrips":roundtrips,
        "relocations":{hex(slot):hex(img.relative()[slot]) for slot in (0x64e7f70,0x64e7f78)},
        "interpreted_fdes":[{"start":hex(a),"end":hex(b),"sha256":hashlib.sha256(
            blob[img.offset(a):img.offset(a)+b-a]).hexdigest()} for a,b in fdes],
        "distinct_instructions":len(seen),"stubs":[]}
    rendered=json.dumps(records,indent=2)+"\n"
    out=PACKET/"measurements.json"
    if "--record" in sys.argv:
        out.write_text(rendered)
    else:
        if not (out.read_text()==rendered):
            raise AssertionError("measurement drift")
    print(json.dumps({"vectors":len(rows),"roundtrips":len(roundtrips),"controls":len(controls),"fdes":len(fdes),
                      "instructions":len(seen),"status":"PASS"}))

if __name__ == "__main__":
    run()
