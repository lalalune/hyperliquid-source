"""Bind the other pool vector layout at the adjacent capacity cleanup routine."""

import json
from pathlib import Path
import sys

from replay_replace import (base, closure, compare, resolve, sha, insertion, names, Image,
                            eh_frame_records, load, upsert_windows, prune, report, ROOT, HERE)
from replay_queue import plain_unwind

GROW, FINISH, PARENT = 0x43bc750,0x43bd550,0x42119d0
ENTRY = 0x64ea698
SLOTS = {ENTRY:GROW, 0x64df498:0x141e264, 0x64df580:0x635a790, 0x64df588:0x635a7a0,
         0x64df590:0x63577f0, 0x64df480:0x6355830}
DEST = {GROW:[FINISH,0x64df498], FINISH:[0x64df580,0x64df588,0x64df590,0x64df480]}


def build(label):
    hashes,functions = {},{}
    for path in sorted((ROOT/"work/evm-pool-replace"/label).glob("tip.tip*.o")):
        hashes[path.name] = sha(path.read_bytes())
        obj = base.Obj(path)
        for fn in obj.funcs:
            if not (fn[0] not in functions):
                raise AssertionError()
            functions[fn[0]] = obj,fn
    if not (len(hashes)==3):
        raise AssertionError()
    return hashes,functions


def run():
    t = base.Target()
    hashes,funcs = build("grow-first")
    if not (hashes == build("grow-second")[0]):
        raise AssertionError()
    graph = closure.Graph(t.raw,"--cache" in sys.argv)
    if not (graph.referrers(GROW) == {PARENT}):
        raise AssertionError()
    if not (t.fde[PARENT] == 0x4212262):
        raise AssertionError()
    calls = [(pc,k) for b,k,pc in graph.sites[PARENT] if t.rel.get(b,b)==GROW]
    if not (calls == [(0x4211ef0,"call")]):
        raise AssertionError()
    if not (t.read(0x4211ef0,2) == b"\xff\x15" and resolve(t,0x4211ef2) == ENTRY):
        raise AssertionError()
    for slot,dest in SLOTS.items():
        if not (t.rel[slot] == dest and dest in t.fde):
            raise AssertionError()
    if not (t.rel.get(ENTRY+8) != GROW):
        raise AssertionError()
    ops = insertion.v.instructions(t.read(PARENT,t.fde[PARENT]-PARENT),PARENT)
    if not (ops[0x4211ca4].op_str == "edx, 0x180"):
        raise AssertionError()
    if not (ops[0x4211e83].op_str == "eax, 0x64" and ops[0x4211e88].mnemonic == "cmovb"):
        raise AssertionError()
    if not (ops[0x4211f9b].op_str == "r13d, 0x1389" and ops[0x4211fb0].mnemonic == "dec"):
        raise AssertionError()
    if not (ops[0x4211fe0].op_str.endswith("+ 0x158]") and ops[0x421200a].op_str.endswith("+ 0x164]")):
        raise AssertionError()
    if not (resolve(t,0x421204b) == 0x4212270):
        raise AssertionError()
    sites = {hex(pc):[ops[pc].bytes.hex(),ops[pc].mnemonic,ops[pc].op_str] for pc in (
        0x4211ca4,0x4211e80,0x4211e83,0x4211e88,0x4211eeb,0x4211ef0,0x4211f9b,0x4211fb0,
        0x4211fb3,0x4211fd4,0x4211fd8,0x4211fe0,0x4211fff,0x421200a,0x4212047,0x421204a)}
    grow = names(*funcs["append"])[0]
    if not ("8grow_one" in grow):
        raise AssertionError()
    finish,error = names(*funcs[grow])
    if not ("finish_grow" in finish and "handle_error" in error):
        raise AssertionError()
    if not (names(*funcs[finish]) == ["_rjem_rallocx","_rjem_realloc","_rjem_mallocx","_rjem_malloc"]):
        raise AssertionError()
    controls = {}
    for key in ("push_tx","push_item","push_id"):
        name = names(*funcs[key])[0]
        if not ("grow_one" in name and names(*funcs[name]) == [finish,error]):
            raise AssertionError()
        result = report(t,GROW,funcs[name])
        if not (result["different_unmasked"] == ([40,46,47] if key=="push_id" else [46])):
            raise AssertionError()
        controls[key] = result
    rows = []
    frames = {r["start"]:r for r in eh_frame_records(t.raw)[1] if r["start"] in DEST}
    image = Image(t.raw)
    accept = insertion.prior["leaves"]["accepted"]
    for a,key in ((GROW,grow),(FINISH,finish)):
        obj,fn = funcs[key]
        info = report(t,a,(obj,fn))
        if not (info["result"] == "qualified" and not fn[4] and a+1 not in t.fde):
            raise AssertionError()
        body = fn[1]
        raw = t.read(a,len(body))
        if not ([x for x in t.bylen[len(raw)] if t.read(x,len(raw))==raw] == [a]):
            raise AssertionError()
        bindings = []
        for (x,k,s,d),name,b in zip(fn[2],names(obj,fn),DEST[a],strict=True):
            if not (d == -4 and k == (4 if b==FINISH else 9)):
                raise AssertionError()
            if not (resolve(t,a+x)==b and body[x:x+4] == bytes(4)):
                raise AssertionError()
            bindings.append([x,name,hex(b)])
        if not (accept(a,body,raw,bindings)):
            raise AssertionError()
        if not (not accept(a,body,raw[:-1],bindings) and not accept(a,body,t.read(a+1,len(raw)),bindings)):
            raise AssertionError()
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            if not (not accept(a,body,bad,bindings)):
                raise AssertionError()
        info.update(start=a, end=t.fde[a], source_offset=0, source_body_sha256=sha(body))
        info.update(target=raw.hex(),bindings=bindings,unwind=plain_unwind(obj,fn,image,frames[a]))
        rows.append(info)
        print(hex(a),info["raw_equal_bytes"],info["relocation_bytes"],info["length"])
    doc = dict(target_sha256=base.SHA,objects=hashes,records=rows,controls=controls,
               sites=sites,slots={hex(k):hex(b) for k,b in SLOTS.items()})
    evidence,source = HERE/"growth.json",HERE/"growth.bin"
    encoded = (json.dumps(doc,indent=1,sort_keys=True)+"\n").encode()
    if "--write" in sys.argv:
        evidence.write_bytes(encoded)
        source.write_bytes(funcs[grow][1][1])
    if not (evidence.read_bytes()==encoded and source.read_bytes()==funcs[grow][1][1]):
        raise AssertionError()
    if "--write" in sys.argv and "--register" not in sys.argv:
        return
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (evidence,source)}
    window = dict(id="node115-evm-pool-grow-43bc750",label="alloc RawVec grow_one for EVM 384-byte pool rows",
                  component="evm",dependency="rust-alloc",target="node115",start=GROW,end=t.fde[GROW],
                  target_body_sha256=rows[0]["target_sha256"],source_kind="Rust 1.95.0 ThinLTO, layout probe",
                  boundary_basis="Complete FDE, STT_FUNC, sole caller, CFI and operand checks",
                  evidence=str(evidence.relative_to(ROOT)),
                  source=dict(path=str(source.relative_to(ROOT)),encoding="binary",offset=0,length=100,
                              body_sha256=sha(source.read_bytes())),
                  relocations=dict(path=str(evidence.relative_to(ROOT)),pointer=["records",0,"relocations"]))
    registry = load()
    hits = [w for w in registry["windows"] if w["target"]=="node115" and
            w["start"]<t.fde[GROW] and GROW<w["end"]]
    if not (hits == [window] or (not hits and "--register" in sys.argv)):
        raise AssertionError(hits)
    if "--register" in sys.argv:
        upsert_windows([window],shard=prune.ALLOC,evidence=pins)
    else:
        if not (window in json.loads(Path(prune.ALLOC).read_bytes())["windows"]):
            raise AssertionError()
        if not (pins.items() <= registry["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    run()
