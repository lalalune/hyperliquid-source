"""RE-009 #3923. Compare both batch Outcome drop paths and their jump tables."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
sys.path.insert(0, str(BASE / "RE-009-node115-abci-action-envelope"))
from measure import ROOT, Target, compare, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INPUTS = [BASE/"RE-009-node115-abci-history-heights/probe.rs",
          BASE/"RE-009-node115-abci-batch-fold/probe/up.rs", HERE/"roots.rs"]
DROP, OTHER, ITER, VEC, PEER = 0x2781f30, 0x230f410, 0x28235c0, 0x2775050, 0x2c9f490
TABLE = {DROP:0x5f5fa8, OTHER:0x5ea650, PEER:0x60b904}
FREE = 0x64df4a0
FLAGS = ["--edition=2024", "-Awarnings", "-O", "-Coverflow-checks=y", "-Ccodegen-units=2",
         "-Cllvm-args=-threads=2", "-Clto=thin", "--emit=obj", "drop.rs"]


def source():
    alloc, reply, roots = (p.read_text() for p in INPUTS)
    return (alloc.split("use std::collections")[0] +
            reply.split("/// Put")[0].replace("//!", "//") + roots)


def extract(o, name, sec, pos, size):
    body = o.body(sec, pos, size)[0]
    fields, symbols, table = [], [], []
    for k, (kind, sym, add) in sorted(o.relocations(sec).items()):
        require(pos <= k <= pos+size-4 and kind in (2, 4, 9) and add == -4 and
                body[k-pos:k-pos+4] == bytes(4), name)
        fields.append(dict(offset=k-pos, kind=kind, width=4, addend=add))
        symbols.append(o.symbol(sym))
        if kind == 2:
            _, _, data, start, _ = o.syms[sym]
            require(start == 0 and o.symbol(sym) == ".rodata."+name, name)
            for off, (ty, ref, disp) in sorted(o.relocations(data).items()):
                _, _, code, base, _ = o.syms[ref]
                require(ty == 2 and code == sec and off == 4*len(table), "table PC32")
                table.append(dict(offset=off, kind=ty, addend=disp, target=base+disp-off-pos))
            require(o.section(data) == bytes(4*len(table)), "table placeholders")
    return body, dict(symbol=name, length=size, sha256=sha(body), relocations=fields,
                      symbols=symbols, table=table, unwind=o.frame(sec,pos))


def build(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        (folder/"drop.rs").write_text(src)
        subprocess.run(["rustc", "+1.95.0", *FLAGS], cwd=tmp, check=True)
        found = {}
        for f in sorted(folder.glob("drop.drop.*.rcgu.o")):
            o = uw.Object(f.read_bytes())
            for names, sec, pos, size in o.functions():
                for name in names:
                    if "drop_in_place" not in name or "Outcome" not in name:
                        continue
                    if "IntoIter" in name:
                        key = ITER
                    elif "..Vec" in name:
                        key = VEC if "usize" in name else None
                    else:
                        key = OTHER if ".llvm." in name else DROP
                    if key:
                        require(key not in found, name)
                        found[key] = extract(o, name, sec, pos, size)
        return {k:found[k] for k in (DROP, OTHER, ITER, VEC)}


def compare_table(t, va, table):
    address = TABLE[va]
    require(len(table) == (13 if va == OTHER else 16), "table size")
    boundaries = {i.address for i in t.disassemble(0,t.body(va))}
    require(all(row["target"] in boundaries for row in table), "case boundaries")
    placed = b"".join(struct.pack("<i", va+row["target"]-address) for row in table)
    native = t.read(address, len(placed))
    require(placed == native, "jump table")
    return dict(address=hex(address), native=native.hex(),
                destinations=[hex(va+row["target"]) for row in table])


def measure(t, models):
    raw, sources, records = bytearray(), [], []
    image = uw.Image(t.data)
    for va in (DROP, OTHER, ITER, VEC, PEER):
        key = DROP if va == PEER else va
        code, m = models[key]
        if va != PEER:
            sources.append(dict(m, offset=len(raw)))
            raw.extend(code)
        native = t.body(va)
        rows = m["relocations"]
        result = compare(code,native,rows)
        require(result["relocation_qualified"], (hex(va),result))
        edges = refs(t,va,native)
        require(sorted(edges) == [r["offset"] for r in rows], "operand coverage")
        placed, bindings = bytearray(code), []
        for r, sym in zip(rows,m["symbols"],strict=True):
            off = r["offset"]
            ins, dst = edges[off]
            if r["kind"] == 2:
                require(dst == TABLE[va] and ins.mnemonic == "lea", "dispatch address")
            elif r["kind"] == 4:
                require(dst == {ITER:DROP,VEC:OTHER}[va] and sym == models[dst][1]["symbol"]
                        and ins.mnemonic == "call", "element release")
            else:
                require(dst == FREE and sym == "_rjem_sdallocx" and
                        t.relative[dst] == 0x635de30 and t.relative[dst] in t.fdes, "deallocation")
            bindings.append(dict(site=hex(ins.address), address=hex(dst),
                                 relative=hex(t.relative[dst]) if dst == FREE else None))
            struct.pack_into("<i",placed,off,dst-va-off-4)
            bad = bytearray(native)
            bad[off] ^= 1
            require(compare(code,bad,rows)["relocation_qualified"] and
                    refs(t,va,bad)[off][1] != dst, "destination control")
        require(placed == native, "placement")
        require(not compare(bytes([code[0]^1])+code[1:],native,rows)["relocation_qualified"], "opcode")
        frame = image.frame(va)
        require(not uw.differences(m["unwind"],frame), "unwind")
        require("range" in uw.differences(dict(m["unwind"],range=len(code)-1),frame), "extent")
        record = dict(start=va, end=va+len(native), fde=t.fdes[va]["fde"], model=hex(key),
                      target_body_sha256=sha(native), source_body_sha256=sha(code),
                      comparison=result, bindings=bindings, unwind=frame)
        if va in TABLE:
            record["table"] = compare_table(t,va,m["table"])
        if va == DROP:
            peers = [v for v,f in t.fdes.items() if f["end"]-v == len(code)]
            hits = [v for v in peers if compare(code,t.body(v),rows)["relocation_qualified"]]
            require(hits == [DROP, PEER], hits)
            record.update(equal_size=peers,hits=hits)
            print("same-size FDEs",len(peers),"hits",list(map(hex,hits)))
        records.append(record)
        print(hex(va),len(code),"raw",result["raw_equal_bytes"],"qualified",
              result["non_relocation_bytes"],"placed",len(placed),"table",len(m["table"]))
    return raw,dict(target_sha256=SHA,models=sources,records=records)


def run(write):
    t = Target()
    require(sha(t.data) == SHA, SHA)
    print(SHA)
    src = source()
    print("rustc +1.95.0",*FLAGS,sha(src.encode()))
    models = build(src)
    require(models == build(src), "two builds disagree")
    raw, doc = measure(t,models)
    doc["inputs"] = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in INPUTS}
    owner = 0x231b820
    calls = [(i.address,dst) for i,dst in refs(t,owner,t.body(owner)).values() if dst in (DROP,ITER)]
    require(calls == [(0x231b8fd,DROP),(0x231b962,ITER),(0x231b988,DROP),(0x231b9a8,ITER)], calls)
    doc["caller"] = dict(va=hex(owner),sha256=sha(t.body(owner)),calls=calls)
    doc["controls"] = []
    for label,old,new in [("swap vector tags","A(Vec<Detail<E>>), B(Vec<Option<E>>)","B(Vec<Option<E>>), A(Vec<Detail<E>>)"),
                          ("move string vector","M(Vec<String>), N","N, M(Vec<String>)"),
                          ("word stride","D(Vec<u64>)","D(Vec<u32>)")]:
        require(src.count(old) == 1, label)
        body,m = build(src.replace(old,new))[DROP]
        result = compare(body,t.body(DROP),m["relocations"]) if len(body) == 359 else None
        same_table = m["table"] == models[DROP][1]["table"]
        matched = bool(result and result["relocation_qualified"])
        require((matched, same_table) == (label == "move string vector", label == "word stride"), label)
        doc["controls"].append(dict(m,control=label,offset=len(raw),comparison=result))
        raw.extend(body)
        print("rejected",label,len(body),"text",matched,"table",same_table)
    output = (json.dumps(doc,indent=2,default=bytes.hex)+"\n").encode()
    for filename,data in [("bodies.bin",bytes(raw)),("census.json",output)]:
        path = HERE / filename
        if write:
            path.write_bytes(data)
        saved = path.read_bytes()
        require(data == saved or (filename == "census.json" and
                stable_symbols(saved) == stable_symbols(data)), filename)
        print(filename,sha(saved))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    run(parser.parse_args().write)
