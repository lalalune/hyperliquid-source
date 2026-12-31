"""RE-001 #3929. Node #115 admission into the small or big EVM pool."""
from collections import Counter
import csv
import json
from pathlib import Path
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PRIOR = ROOT / "research/work-items/RE-001-node115-evm-pool-replace"
sys.path.insert(0, str(PRIOR))
from replay_replace import (base, closure, resolve, sha, insertion, names, ELFFile,
                            Image, eh_frame_records, load, upsert_windows, FP, report)

START = 0x434daa0
ID = "node115-evm-pool-submit-434daa0"
SLOT = 0x64e7000
CALLERS = {0x2a1dd50:0x2a1ea0e, 0x4fb7b60:0x4fb881e, 0x4fb8990:0x4fb964e}
GOT = {SLOT:START, 0x64e6e10:0x433dc40, 0x64e6cd8:0x5be3ec0,
       0x64e6e78:0x5bd46e0, 0x64df4c0:0x1680cab}
SITES = [
    (76,9,0x64df508,"memcpy"), (84,4,0x3ef3bd0,"6digest17"),
    (138,9,0x64df508,"memcpy"), (224,4,0x4212270,"3add17"),
    (253,9,0x64e6e10,"fees"), (289,9,0x64e6cd8,"9drop_slow17"),
    (317,9,0x64e6e78,"9drop_slow17"), (339,2,0x7cab24,".rodata"),
    (346,2,0x7cab1f,".rodata"), (367,4,0x42119d0,"4trim17"),
    (385,4,0x4210e00,"8contains17"), (457,9,0x64e6e78,"9drop_slow17"),
    (465,9,0x64df4c0,"panic_in_cleanup"), (481,4,0x4354cc0,"TransactionSigned"),
    (489,4,0x63f0a50,"_Unwind_Resume"), (495,9,0x64df4c0,"panic_in_cleanup"),
]


def objects(label):
    hashes, functions = {}, {}
    for path in sorted((ROOT / "work/evm-pool-submit" / label).glob("*.o")):
        hashes[path.name] = sha(path.read_bytes())
        obj = base.Obj(path)
        for fn in obj.funcs:
            if label not in ("first", "second") and fn[0] != "submit":
                continue
            assert fn[0] not in functions
            functions[fn[0]] = obj, fn
    assert len(hashes) == (3 if label == "grouped" else 16)
    return hashes, functions


def incoming(t, g):
    assert g.referrers(START) == set(CALLERS)
    assert t.rel.get(SLOT+8) != START
    for ptr, dest in GOT.items():
        assert t.rel[ptr] == dest and dest in t.fde
    callers = {}
    for caller, pc in CALLERS.items():
        assert [site for ptr, op, site in g.sites[caller]
                if op == "call" and ptr == SLOT] == [pc]
        assert t.read(pc, 2) == b"\xff\x15" and resolve(t, pc+2) == SLOT
        callers[hex(caller)] = [hex(g.end[caller]), hex(pc), t.read(pc, 6).hex()]
    return callers


def check(t, functions):
    obj, fn = functions["submit"]
    raw = t.read(START, t.fde[START]-START)
    assert len(raw) == len(fn[1]) == 499 and fn[4] == 0
    assert [a for a in t.bylen[499] if t.read(a,499) == raw] == [START]
    refs = names(obj,fn)
    assert refs[5] != refs[6] == refs[11]
    bindings = []
    for (x,k,s,d), name, (offset,kind,b,part) in zip(fn[2], refs, SITES, strict=True):
        assert (x,k,d) == (offset,kind,-4) and part in name
        assert resolve(t, START+x) == b and fn[1][x:x+4] == bytes(4)
        if k == 2:
            text = b"big" if b == 0x7cab24 else b"small"
            assert obj.bytes(s["st_shndx"]) == text == t.read(b,len(text))
        bindings.append([x,name,hex(b)])
    accepted = insertion.prior["leaves"]["accepted"]
    assert accepted(START, fn[1], raw, bindings)
    assert not accepted(START, fn[1], raw[:-1], bindings)
    assert not accepted(START, fn[1], t.read(START+1,499), bindings)
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert not accepted(START,fn[1],bad,bindings)
    info = report(t, START, (obj,fn))
    assert info["result"] == "qualified" and info["raw_equal_bytes"] == 437
    frame, = [r for r in eh_frame_records(t.raw)[1] if r["start"] == START]
    with open(obj.sections[fn[3]].stream.name,"rb") as f:
        unwind = insertion.prior["leaves"]["unwind"](ELFFile(f), Image(t.raw), frame, fn[0])
    assert unwind["fde_fixed_equal"]
    info.update(target=raw.hex(), bindings=bindings, unwind=unwind)
    children = {}
    for i in (1,3,5,6,9,10,13):
        child = functions[refs[i]]
        a = SITES[i][2]
        a = GOT.get(a,a)
        r = report(t,a,child)
        assert (r["result"] == "qualified") == (i in (3,10))
        if i in (3,10):
            r["bindings"] = [[x,name,hex(resolve(t,a+x))]
                             for (x,k,s,d),name in zip(child[1][2],names(*child),strict=True)]
        if i == 10:
            assert names(*child)[2] == refs[1]
            assert [resolve(t,a+x) for x,k,s,d in child[1][2]] == [0x64dfb50,0x4551fd0,0x3ef3bd0]
            position = functions[names(*child)[1]]
            wrapper = report(t, 0x4551fd0, position)
            assert wrapper["length"] == 5 and position[1][1][:1] == b"\xe9"
            search, = names(*position)
            assert "binary_search_by" in search
            wrapper["tail_target"] = report(t, 0x4551fd0, functions[search])
            assert wrapper["tail_target"]["result"] == "qualified"
            children["0x4551fd0"] = wrapper
        children[hex(a)] = r
    return info, children


def inventory():
    raw = (PRIOR/"members.tsv").read_bytes()
    prior = json.loads((PRIOR/"inventory.json").read_bytes())
    assert prior["members_sha256"] == sha(raw) and prior["target_sha256"] == base.SHA
    header, *rows = csv.reader(raw.decode().splitlines(), delimiter="\t")
    assert len(rows) == len({r[0] for r in rows}) == 3652
    row, = [r for r in rows if r[0] == hex(START)]
    assert row[1:4] == ["0x434dc93","evm","open"] and row[5] == "-"
    assert set(row[-1].split(",")) == set(map(hex,CALLERS))
    row[3:5] = ["reloc",ID]
    split = Counter(r[3] for r in rows if r[2] == "evm")
    assert split == dict(reloc=372, raw=170, open=48)
    return dict(prior=sha(raw),columns=header,updated=row,evm=split,total=Counter(r[3] for r in rows))


def main():
    t = base.Target()
    hashes, functions = objects("first")
    assert hashes == objects("second")[0]
    info, children = check(t,functions)
    controls = {key:report(t,START,objects(key)[1]["submit"]) for key in ("flip","reversed","grouped")}
    assert controls["flip"]["different_unmasked"] == [392]
    assert controls["reversed"]["length"] == 495 and controls["grouped"]["length"] == 460
    g = closure.Graph(t.raw, "--cache" in sys.argv)
    result = dict(target_sha256=base.SHA, objects=hashes, submit=info, children=children,
                  callers=incoming(t,g), slots={hex(x):hex(b) for x,b in GOT.items()},
                  imports=insertion.prior["imports"](t), controls=controls, inventory=inventory())
    print("submit", info["length"], info["raw_equal_bytes"], result["inventory"]["evm"])
    evidence, source = HERE/"records.json", HERE/"body.bin"
    encoded = (json.dumps(result,sort_keys=True,indent=1)+"\n").encode()
    body = functions["submit"][1][1]
    if "--write" in sys.argv:
        evidence.write_bytes(encoded)
        source.write_bytes(body)
    assert evidence.read_bytes() == encoded and source.read_bytes() == body
    if "--write" in sys.argv and "--register" not in sys.argv:
        return
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (evidence,source)}
    window = dict(id=ID,label="EVM small/big pool insertion, conditional trim and membership status",
                  component="evm",target="node115",start=START,end=t.fde[START],
                  target_body_sha256=info["target_sha256"],source_kind="Rust 1.95.0 caller layout probe",
                  boundary_basis="Complete FDE and STT_FUNC, three GOT callers, CFI, LSDA and operand checks",
                  evidence=str(evidence.relative_to(ROOT)),
                  source=dict(path=str(source.relative_to(ROOT)),encoding="binary",offset=0,
                              length=len(body),body_sha256=sha(body)),
                  relocations=dict(path=str(evidence.relative_to(ROOT)),pointer=["submit","relocations"]))
    registry = load()
    hits = [w for w in registry["windows"] if w["target"] == "node115" and
            w["start"] < t.fde[START] and START < w["end"]]
    assert hits == [window] or (not hits and "--register" in sys.argv), hits
    if "--register" in sys.argv:
        upsert_windows([window],shard=FP,evidence=pins)
        path = Path(FP)
        path.write_text(json.dumps(json.loads(path.read_text()),indent=2, sort_keys=True)+"\n")
    else:
        assert window in json.loads(Path(FP).read_bytes())["windows"]
        assert pins.items() <= registry["evidence_sha256"].items()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    main()
