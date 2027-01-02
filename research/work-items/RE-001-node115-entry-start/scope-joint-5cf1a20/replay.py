"""Recompile the independent adapter with one LLVM callsite decision."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

root = Path(__file__).resolve().parent
prior = root.parent / "scope-write-all-5cf1a20"
with contextlib.redirect_stdout(io.StringIO()) as log:
    old = runpy.run_path(str(prior / "replay.py"))
if not (log.getvalue().encode() == (prior / "offline.txt").read_bytes()):
    raise AssertionError()
h = old["h"]
controls, window = h["controls"], h["window"]
print("RE-001 #115", h["digest"], "prior replay identical", hashlib.sha256(log.getvalue().encode()).hexdigest())
print(subprocess.check_output(["rustc", "-Vv"], text=True).strip())
cmd = ["rustc", "--edition=2021", "-O", "--crate-type=cdylib", "--emit=obj",
       *old["flags"], "-Cremark=inline", "-Cdebuginfo=line-tables-only", "adapter.rs"]

def build(threshold, replay=False):
    args = cmd + [f"-Cllvm-args=-inline-threshold={threshold}"]
    if replay:
        args.append("-Cllvm-args=-cgscc-inline-replay=choice")
    print(*args)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp).resolve() / "candidate.o"
        if replay:
            (out.parent / "choice").write_text(decision + "\n")
            args[-1] = "-Cllvm-args=-cgscc-inline-replay=" + str(out.parent / "choice")
        args += ["--remap-path-prefix", str(prior) + "=/adapter"]
        def once():
            result = subprocess.run(args + ["-o", out], cwd=prior, check=True,
                                    stderr=subprocess.PIPE, text=True)
            line, = [s for s in result.stderr.splitlines()
                     if "drop_in_place$LT$std..io..error..Error" in s and "inlined into '_ZN7adapter7dispose" in s]
            return out.read_bytes(), line
        data, line = once()
        if not ((data, line) == once()):
            raise AssertionError()
        print("double build", hashlib.sha256(data).hexdigest(), line)
        return h["ELFFile"](io.BytesIO(data)), line

def sections(o):
    return [old["section"](o, key) for key in ("string", "character", "drop_in_place$LT$std..io..error..Error", "7dispose")]

def sizes(o):
    result = [len(s.data()) for s in sections(o)]
    print("extents", result)
    return result

low, missed = build(320)
high, decision = build(321)
if not ("cost=320, threshold=320" in missed and sizes(low) == [243,372,209,15]):
    raise AssertionError()
if not ("cost=320, threshold=321" in decision and sizes(high) == [208,352,209,206]):
    raise AssertionError()
obj, remark = build(225, True)
if not ("previously inlined" in remark and sizes(obj) == [243,372,209,206]):
    raise AssertionError()
string, character, pointer, value = sections(obj)

def refs(sec):
    rel = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        idx = sym["st_shndx"]
        sub = obj.get_section(idx) if isinstance(idx, int) else None
        if not (sym["st_value"] == 0):
            raise AssertionError()
        yield r["r_offset"], r["r_info_type"], sym.name or sub.name, r["r_addend"], sub

for sec, va, delta, table in [(pointer,0x5cee460,3,0x403d18), (value,0x5cf1a20,0,0x404048)]:
    spec = [(pos+delta,9,"release",0x64df4a0) for pos in (104,131,178,194)]
    spec.append((202+delta,4,"_Unwind_Resume",0x63f0a50))
    h["compare"](obj,sec.name[6:],va,window(va,206+delta),spec)
    old["check_table"](sec,obj,table)

roles = old["roles"].copy()
roles[2] = (4,pointer.name,0x5cee460)
roles[4] = (4,value.name,0x5cf1a20)
for sec, va, table in [(string,0x5cf3090,0x4042ec),(character,0x5cf17c0,0x404034)]:
    raw = sec.data()
    prior_sec = old["obj"].get_section_by_name(sec.name)
    if not (raw == prior_sec.data()):
        raise AssertionError()
    expected = window(va,len(raw))
    print(hex(va),sec.name,raw.hex(),expected.hex())
    placed = bytearray(raw)
    for i, (entry, previous, role) in enumerate(zip(refs(sec),old["references"](prior_sec),roles,strict=True)):
        pos, kind, name, add, sub = entry
        k, tag, dst = role
        if not ((pos,kind,add) == (previous[0],k,-4) and tag in name):
            raise AssertionError()
        if i in (2,4):
            if not (sub.name == tag == name):
                raise AssertionError()
            h["edge"](va+pos-1,dst)
        if kind == 2:
            (at,t,child,bias,data), = refs(sub)
            if not ((at,t,bias) == (0,1,0)):
                raise AssertionError()
            addr,n = (0x43870c,73) if dst == 0x64c6440 else (0x94d44a,28)
            controls(sub.data(),window(dst,24))
            controls(data.data()[:n],window(addr,n))
            print(hex(addr),sub.data().hex(),data.data()[:n].hex())
        print(pos,kind,name,add,hex(dst))
        struct.pack_into("<i",placed,pos,dst-va-pos+add)
    controls(placed,expected)
    old["check_table"](sec,obj,table)
    print("raw",sum(x==y for x,y in zip(raw,expected)),"placed",len(raw),"masks 0")
    for i in (2,4):
        bad = placed.copy()
        pos = list(refs(sec))[i][0]
        struct.pack_into("<i",bad,pos,roles[6-i][2]-va-pos-4)
        if not (bad != expected):
            raise AssertionError()
    print("each wrong drop destination rejected")
