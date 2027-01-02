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
            if not (fn[0] not in functions):
                raise AssertionError()
            functions[fn[0]] = obj, fn
    if not (len(hashes) == (3 if label == "grouped" else 16)):
        raise AssertionError()
    return hashes, functions


def incoming(t, g):
    if not (g.referrers(START) == set(CALLERS)):
        raise AssertionError()
    if not (t.rel.get(SLOT+8) != START):
        raise AssertionError()
    for ptr, dest in GOT.items():
        if not (t.rel[ptr] == dest and dest in t.fde):
            raise AssertionError()
    callers = {}
    for caller, pc in CALLERS.items():
        if not ([site for ptr, op, site in g.sites[caller]
                if op == "call" and ptr == SLOT] == [pc]):
            raise AssertionError()
        if not (t.read(pc, 2) == b"\xff\x15" and resolve(t, pc+2) == SLOT):
            raise AssertionError()
        callers[hex(caller)] = [hex(g.end[caller]), hex(pc), t.read(pc, 6).hex()]
    return callers


def check(t, functions):
    obj, fn = functions["submit"]
    raw = t.read(START, t.fde[START]-START)
    if not (len(raw) == len(fn[1]) == 499 and fn[4] == 0):
        raise AssertionError()
    if not ([a for a in t.bylen[499] if t.read(a,499) == raw] == [START]):
        raise AssertionError()
    refs = names(obj,fn)
    if not (refs[5] != refs[6] == refs[11]):
        raise AssertionError()
    bindings = []
    for (x,k,s,d), name, (offset,kind,b,part) in zip(fn[2], refs, SITES, strict=True):
        if not ((x,k,d) == (offset,kind,-4) and part in name):
            raise AssertionError()
        if not (resolve(t, START+x) == b and fn[1][x:x+4] == bytes(4)):
            raise AssertionError()
        if k == 2:
            text = b"big" if b == 0x7cab24 else b"small"
            if not (obj.bytes(s["st_shndx"]) == text == t.read(b,len(text))):
                raise AssertionError()
        bindings.append([x,name,hex(b)])
    accepted = insertion.prior["leaves"]["accepted"]
    if not (accepted(START, fn[1], raw, bindings)):
        raise AssertionError()
    if not (not accepted(START, fn[1], raw[:-1], bindings)):
        raise AssertionError()
    if not (not accepted(START, fn[1], t.read(START+1,499), bindings)):
        raise AssertionError()
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (not accepted(START,fn[1],bad,bindings)):
            raise AssertionError()
    info = report(t, START, (obj,fn))
    if not (info["result"] == "qualified" and info["raw_equal_bytes"] == 437):
        raise AssertionError()
    frame, = [r for r in eh_frame_records(t.raw)[1] if r["start"] == START]
    with open(obj.sections[fn[3]].stream.name,"rb") as f:
        unwind = insertion.prior["leaves"]["unwind"](ELFFile(f), Image(t.raw), frame, fn[0])
    if not (unwind["fde_fixed_equal"]):
        raise AssertionError()
    info.update(target=raw.hex(), bindings=bindings, unwind=unwind)
    children = {}
    for i in (1,3,5,6,9,10,13):
        child = functions[refs[i]]
        a = SITES[i][2]
        a = GOT.get(a,a)
        r = report(t,a,child)
        if not ((r["result"] == "qualified") == (i in (3,10))):
            raise AssertionError()
        if i in (3,10):
            r["bindings"] = [[x,name,hex(resolve(t,a+x))]
                             for (x,k,s,d),name in zip(child[1][2],names(*child),strict=True)]
        if i == 10:
            if not (names(*child)[2] == refs[1]):
                raise AssertionError()
            if not ([resolve(t,a+x) for x,k,s,d in child[1][2]] == [0x64dfb50,0x4551fd0,0x3ef3bd0]):
                raise AssertionError()
            position = functions[names(*child)[1]]
            wrapper = report(t, 0x4551fd0, position)
            if not (wrapper["length"] == 5 and position[1][1][:1] == b"\xe9"):
                raise AssertionError()
            search, = names(*position)
            if not ("binary_search_by" in search):
                raise AssertionError()
            wrapper["tail_target"] = report(t, 0x4551fd0, functions[search])
            if not (wrapper["tail_target"]["result"] == "qualified"):
                raise AssertionError()
            children["0x4551fd0"] = wrapper
        children[hex(a)] = r
    return info, children


def inventory():
    raw = (PRIOR/"members.tsv").read_bytes()
    prior = json.loads((PRIOR/"inventory.json").read_bytes())
    if not (prior["members_sha256"] == sha(raw) and prior["target_sha256"] == base.SHA):
        raise AssertionError()
    header, *rows = csv.reader(raw.decode().splitlines(), delimiter="\t")
    if not (len(rows) == len({r[0] for r in rows}) == 3652):
        raise AssertionError()
    row, = [r for r in rows if r[0] == hex(START)]
    if not (row[1:4] == ["0x434dc93","evm","open"] and row[5] == "-"):
        raise AssertionError()
    if not (set(row[-1].split(",")) == set(map(hex,CALLERS))):
        raise AssertionError()
    row[3:5] = ["reloc",ID]
    split = Counter(r[3] for r in rows if r[2] == "evm")
    if not (split == dict(reloc=372, raw=170, open=48)):
        raise AssertionError()
    return dict(prior=sha(raw),columns=header,updated=row,evm=split,total=Counter(r[3] for r in rows))


def main():
    t = base.Target()
    hashes, functions = objects("first")
    if not (hashes == objects("second")[0]):
        raise AssertionError()
    info, children = check(t,functions)
    controls = {key:report(t,START,objects(key)[1]["submit"]) for key in ("flip","reversed","grouped")}
    if not (controls["flip"]["different_unmasked"] == [392]):
        raise AssertionError()
    if not (controls["reversed"]["length"] == 495 and controls["grouped"]["length"] == 460):
        raise AssertionError()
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
    if not (evidence.read_bytes() == encoded and source.read_bytes() == body):
        raise AssertionError()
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
    if not (hits == [window] or (not hits and "--register" in sys.argv)):
        raise AssertionError(hits)
    if "--register" in sys.argv:
        upsert_windows([window],shard=FP,evidence=pins)
        path = Path(FP)
        path.write_text(json.dumps(json.loads(path.read_text()),indent=2)+"\n")
    else:
        if not (window in json.loads(Path(FP).read_bytes())["windows"]):
            raise AssertionError()
        if not (pins.items() <= registry["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    main()
