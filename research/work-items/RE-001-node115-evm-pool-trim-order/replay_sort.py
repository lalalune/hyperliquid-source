"""RE-001 #3929. Trim sort comparison and static path through both size classes."""
from pathlib import Path
import json
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/"research/work-items/RE-001-node115-evm-pool-replace"))
from replay_replace import (base, closure, resolve, sha, insertion, names, Image,
                            eh_frame_records, load, upsert_windows, report)
from replay_queue import plain_unwind
TRIM, SMALL, LARGE = 0x42119d0, 0x4374920, 0x36ef0f0
DRIFT, QUICK, MEDIAN = 0x3dfa9e0, 0x42db960, 0x435be40
ROLES = {SMALL:"insertion_sort_shift_left", MEDIAN:"median3_rec", LARGE:"driftsort_main",
         DRIFT:"drift4sort", QUICK:"quicksort9quicksort"}
SITES = {(TRIM,SMALL):[0x421210e], (TRIM,LARGE):[0x4212172], (LARGE,DRIFT):[0x36ef1aa],
         (DRIFT,QUICK):[0x3dfab30,0x3dfb2f3,0x3dfb357,0x3dfb7e7],
         (QUICK,SMALL):[0x42db9bd], (QUICK,MEDIAN):[0x42dbb6e], (QUICK,DRIFT):[0x42dc81d]}
GOT = {LARGE:0x64e91d8, QUICK:0x64e98d0}
COPY = 0x64df508


def objects(label):
    hashes, functions = {}, {}
    for path in sorted((ROOT/"work/evm-pool-trim-order"/label).glob("tip.sort.*.o")):
        obj = base.Obj(path)
        for fn in obj.funcs:
            for a, part in ROLES.items():
                if part in fn[0]:
                    if not (a not in functions):
                        raise AssertionError()
                    functions[a] = obj, fn
                    hashes[path.name] = sha(path.read_bytes())
    if not (set(functions) == set(ROLES)):
        raise AssertionError()
    return hashes, functions


def trace(t,g):
    sites = []
    for a in ROLES:
        if not (g.referrers(a) == {p for p,b in SITES if b == a}):
            raise AssertionError()
    for (a,b), pcs in SITES.items():
        rows = [(pc,op,x) for x,op,pc in g.sites[a] if t.rel.get(x,x) == b]
        if not (sorted(pc for pc,op,x in rows) == pcs):
            raise AssertionError()
        for pc,op,x in sorted(rows):
            if not (x == GOT.get(b,b)):
                raise AssertionError()
            code = b"\xff\x15" if b in GOT else b"\xe9" if op == "jump" else b"\xe8"
            if not (t.read(pc,len(code)) == code and resolve(t,pc+len(code)) == x):
                raise AssertionError()
            sites.append([hex(a),hex(t.fde[a]),hex(pc),op,hex(x),hex(b),t.read(pc,len(code)+4).hex()])
    return sites


def trim_policy(t):
    import struct
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    code = t.read(TRIM,t.fde[TRIM]-TRIM)
    insns = {pc:(n,m,o) for pc,n,m,o in decoder.disasm_lite(code,TRIM)}
    spans = {}
    def span(lo, hi):
        pc = lo
        lines = []
        while pc < hi:
            n,op,args = insns[pc]
            lines.append(op+" "+args)
            pc += n
        if not (pc == hi):
            raise AssertionError()
        spans[hex(lo)] = [t.read(lo,hi-lo).hex(),lines]
        return lines

    # Five enum tags, four distinct loads. Read offsets relative to the Tx copy.
    if not (span(0x4211d77,0x4211d7c) == ["call 0x3d48970"]):
        raise AssertionError()
    if not (span(0x4211de4,0x4211dec) == ["mov rax, qword ptr [rsp + 0x2d8]"]):
        raise AssertionError()
    if not (resolve(t,0x4211def) == 0x7c761c):
        raise AssertionError()
    table = t.read(0x7c761c,20)
    entries = [0x7c761c+d for d in struct.unpack("<5i",table)]
    offsets = []
    for pc in entries:
        if not (TRIM <= pc < t.fde[TRIM]):
            raise AssertionError()
        n,op,args = insns[pc]
        if not (op == "mov" and args.startswith("r13, qword ptr [rsp + ")):
            raise AssertionError()
        offsets.append(int(args.split()[-1][:-1],16)-0x140)
    if not (offsets == [112,104,120,136,120]):
        raise AssertionError()
    if not (span(0x4211e52,0x4211e8c)[-3:] == ["sub r13, rax","mov eax, 0x64","cmovb r13, rax"]):
        raise AssertionError()
    if not (span(0x4211eb7,0x4211ebf) == ["mov qword ptr [rsp + 0x3e0], r13"]):
        raise AssertionError()
    if not (0x3e0-0x290 == 336):
        raise AssertionError()
    if not (span(0x4211f91,0x4211fa1) == ["cmp rsi, 2","jae 0x42120fb","mov r13d, 0x1389"]):
        raise AssertionError()
    tests = span(0x4211fb0,0x4211fcf)
    if not (tests == ["dec r13","je 0x4212054","mov rax, qword ptr [rsp + 0x18]",
                     "test rax, rax","je 0x4212054","dec rax","mov qword ptr [rsp + 0x18], rax"]):
        raise AssertionError()
    if not (span(0x4212047,0x4212054) == ["xor r8d, r8d","call 0x4212270","jmp 0x4211fb0"]):
        raise AssertionError()
    short = span(0x42120fb,0x4212118)
    if not (short[:2] == ["cmp rsi, 0x15","jae 0x421216a"]):
        raise AssertionError()
    if not (short[-2:] == ["call 0x4374920","jmp 0x4211f9b"]):
        raise AssertionError()
    if not (span(0x421216a,0x421217d)[-1] == "jmp 0x4211f9b"):
        raise AssertionError()
    return dict(spans=spans,table=table.hex(),targets=list(map(hex,entries)),tx_offsets=offsets)


def reconcile_paths(t):
    import csv
    prior = ROOT/"research/work-items/RE-001-node115-evm-pool-replace/paths.tsv"
    header, *paths = csv.reader(prior.read_text().splitlines(), delimiter="\t")
    if not (len(paths) == 2509 and len({r[1] for r in paths}) == 2194):
        raise AssertionError()
    found = [r for r in paths if r[-1].split(">")[0] == "f42119d0"]
    if not (len(found) == 5 and all(r[0] == "evm" for r in found)):
        raise AssertionError()
    if not ({int(r[1],16) for r in found} == {SMALL,MEDIAN,QUICK,DRIFT,0x43bc750}):
        raise AssertionError()
    if not (all(t.fde[int(r[1],16)] == int(r[2],16) for r in found)):
        raise AssertionError()
    resolved = {SMALL,MEDIAN,QUICK,0x43bc750}
    remaining = [r for r in paths if int(r[1],16) not in resolved]
    if not (len(remaining) == 2505 and len({r[1] for r in remaining}) == 2190):
        raise AssertionError()
    if not (sum(r[0] == "evm" for r in remaining) == 467):
        raise AssertionError()
    return dict(prior_sha256=sha(prior.read_bytes()),columns=header,paths=found,
                resolved=sorted(map(hex,resolved)),open=hex(DRIFT))


def run():
    t = base.Target()
    hashes, functions = objects("first")
    if not (hashes == objects("second")[0]):
        raise AssertionError()
    baseline = functions
    nested, functions = objects("outer")
    if not (nested == objects("repeat")[0]):
        raise AssertionError()
    for a in (SMALL, MEDIAN):
        if not (baseline[a][1][1] == functions[a][1][1]):
            raise AssertionError()
    frames = {r["start"]:r for r in eh_frame_records(t.raw)[1]}
    image = Image(t.raw)
    rows, buffer = [], bytearray()
    accepted = insertion.prior["leaves"]["accepted"]
    for a in (SMALL,MEDIAN,QUICK):
        obj,fn = functions[a]
        body = fn[1]
        raw = t.read(a, t.fde[a]-a)
        if not (fn[4] == 0 and [b for b in t.bylen[len(raw)] if t.read(b,len(raw)) == raw] == [a]):
            raise AssertionError()
        r = report(t,a,(obj,fn))
        if not (r["result"] == "qualified" and r["raw_equal_bytes"] == {SMALL:1834, MEDIAN:956, QUICK:3753}[a]):
            raise AssertionError()
        bindings = []
        targets = {
            SMALL: [COPY]*4,
            MEDIAN: [MEDIAN]*3,
            QUICK: [SMALL,MEDIAN]+[COPY]*5+[GOT[QUICK]]+[COPY]*5+
                   [DRIFT,0x7c95f1,0x64840d0,0x64df6b8,0x64840e8,0x64df570],
        }
        data = {}
        for (x,k,s,d),name,dest in zip(fn[2],names(obj,fn),targets[a],strict=True):
            if not (d == -4 and body[x:x+4] == bytes(4) and resolve(t,a+x) == dest):
                raise AssertionError()
            if dest in (SMALL,MEDIAN,DRIFT):
                if not (k == 4 and name == functions[dest][1][0]):
                    raise AssertionError()
            elif dest == COPY:
                if not (k == 9 and name == "memcpy"):
                    raise AssertionError()
            elif dest == GOT[QUICK]:
                if not (k == 9 and name == fn[0] and t.rel[dest] == QUICK):
                    raise AssertionError()
            elif dest in (0x64df6b8,0x64df570):
                end, entry = {0x64df6b8:("panic_fmt",0x1680e80),
                              0x64df570:("slice_index_fail",0x16817e0)}[dest]
                if not (k == 9 and name.endswith(end) and t.rel[dest] == entry):
                    raise AssertionError()
            else:
                if not (k == 2 and s["st_value"] == 0):
                    raise AssertionError()
                sec = s["st_shndx"]
                value = obj.bytes(sec)
                if not (value == t.read(dest,len(value))):
                    raise AssertionError()
                if dest == 0x7c95f1:
                    if not (value == b"mid > len"):
                        raise AssertionError()
                else:
                    if not (len(value) == 24 and list(obj.relocs[sec]) == [0]):
                        raise AssertionError()
                    kind,symbol,addend = obj.relocs[sec][0]
                    if not (kind == 1 and addend == symbol["st_value"] == 0):
                        raise AssertionError()
                    path = obj.bytes(symbol["st_shndx"])
                    if not (t.rel[dest] == 0x440d59 and path == t.read(t.rel[dest],96)):
                        raise AssertionError()
                    if not (path.endswith(b"/slice/sort/stable/quicksort.rs\0")):
                        raise AssertionError()
                    data[hex(t.rel[dest])] = path.hex()
                data[hex(dest)] = value.hex()
            bindings.append([x,name,hex(dest)])
        r["data"] = data
        if not (accepted(a,body,raw,bindings)):
            raise AssertionError()
        if not (not accepted(a,body,raw[:-1],bindings) and not accepted(a,body,t.read(a+1,len(raw)),bindings)):
            raise AssertionError()
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            if not (not accepted(a,body,bad,bindings)):
                raise AssertionError()
        r.update(start=a,end=t.fde[a],source_offset=len(buffer),source_body_sha256=sha(body),
                 bindings=bindings,target=raw.hex(),unwind=plain_unwind(obj,fn,image,frames[a]))
        rows.append(r)
        buffer.extend(body)
    gaps = {hex(a):report(t,a,functions[a]) for a in (LARGE,DRIFT)}
    if not ([r["length"] for r in gaps.values()] == [237,2472]):
        raise AssertionError()
    if not (all(r["result"] == "extent mismatch" for r in gaps.values())):
        raise AssertionError()
    flat = report(t,QUICK,baseline[QUICK])
    if not (flat["result"] == "extent mismatch" and flat["length"] == 3824):
        raise AssertionError()
    controls = {"flat":{hex(QUICK):flat}}
    for label in ("inline","ascending"):
        others = objects(label)[1]
        controls[label] = {hex(a):report(t,a,others[a]) for a in (SMALL,MEDIAN,QUICK)}
    if not (controls["inline"][hex(SMALL)]["length"] == 1600):
        raise AssertionError()
    if not (controls["inline"][hex(MEDIAN)]["result"] == "qualified"):
        raise AssertionError()
    if not (controls["ascending"][hex(SMALL)]["different_unmasked"] == [586,1265,1697]):
        raise AssertionError()
    if not (controls["ascending"][hex(MEDIAN)]["different_unmasked"] == [428,457,697,715,866,933]):
        raise AssertionError()
    if not (len(controls["ascending"][hex(QUICK)]["different_unmasked"]) == 12):
        raise AssertionError()
    graph = closure.Graph(t.raw, "--cache" in sys.argv)
    output = dict(target_sha256=base.SHA,objects=nested,flat_objects=hashes,records=rows,gaps=gaps,controls=controls,
                  policy=trim_policy(t),inventory=reconcile_paths(t),
                  sites=trace(t,graph),imports=insertion.prior["imports"](t))
    evidence, source = HERE/"records.json", HERE/"bodies.bin"
    encoded = (json.dumps(output,sort_keys=True,indent=1)+"\n").encode()
    if "--write" in sys.argv:
        evidence.write_bytes(encoded)
        source.write_bytes(buffer)
    if not (evidence.read_bytes() == encoded and source.read_bytes() == buffer):
        raise AssertionError()
    print("trim",len(buffer),sum(r["raw_equal_bytes"] for r in rows))
    if "--write" in sys.argv and "--register" not in sys.argv:
        return
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (evidence,source)}
    registry = load()
    windows = []
    for i, r in enumerate(rows):
        a = r["start"]
        window = dict(id=f"node115-evm-pool-trim-{a:x}",label=f"core {ROLES[a]} for EVM trim by descending gap and optional tip",
                      target="node115",component="evm",dependency="rust-core",start=a,end=r["end"],
                      target_body_sha256=r["target_sha256"],source_kind="Rust 1.95.0 ThinLTO layout probe",
                      boundary_basis="Complete FDE and STT_FUNC, trim paths, CFI and operand checks",
                      evidence=str(evidence.relative_to(ROOT)),
                      source=dict(path=str(source.relative_to(ROOT)),encoding="binary",offset=r["source_offset"],
                                  length=r["length"],body_sha256=r["source_body_sha256"]),
                      relocations=dict(path=str(evidence.relative_to(ROOT)),pointer=["records",i,"relocations"]))
        hits = [w for w in registry["windows"] if w["target"]=="node115" and
                w["start"] < t.fde[a] and a < w["end"]]
        if not (hits == [window] or (not hits and "--register" in sys.argv)):
            raise AssertionError(hits)
        windows.append(window)
    if "--register" in sys.argv:
        upsert_windows(windows,shard=insertion.CORE,evidence=pins)
    else:
        if not (pins.items() <= registry["evidence_sha256"].items()):
            raise AssertionError()
        if not (all(w in json.loads(Path(insertion.CORE).read_bytes())["windows"] for w in windows)):
            raise AssertionError()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    run()
