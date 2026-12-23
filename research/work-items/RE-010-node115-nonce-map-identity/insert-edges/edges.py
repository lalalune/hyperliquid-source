"""RE-010. Reconcile the two differently linked insert_unique CFGs."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import capstone as cs

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lookup-find"))
import replay as r

VA = 0x3ec72b0
CALLS = {
    221: ("reserve_rehash", 0x3ee0ed0),
    744: ("finish_grow", 0x43bd550),
    828: ("grow_one", 0x43bbb80),
    875: ("finish_grow", 0x43bd550),
    932: ("panic_const_add_overflow", 0x1681da0),
    947: ("panic_const_sub_overflow", 0x1681e40),
    974: ("handle_error", 0x141e264),
    1024: ("_rjem_sdallocx", 0x635de30),
    1032: ("_Unwind_Resume", 0x63f0a50),
}


def decode(data, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(data, start))
    assert len(code) == 253 and sum(x.size for x in code) == len(data)
    return code


def branch(x, y, index):
    assert x.mnemonic == y.mnemonic
    assert x.operands[0].type == y.operands[0].type == cs.x86.X86_OP_IMM
    assert index[x.operands[0].imm] == y.operands[0].imm


def inspect(e, t, f):
    parent = r.entry.analyse(e, t, f)
    h = parent["helpers"][hex(VA)]
    s = h["compiled_start"]
    assert h["compiled_size"] == 1036 and f[VA]["end"] == VA + 1041
    for elf, start, end in [(e, parent["compiled_start"], s), (t, r.entry.START, VA)]:
        b = elf.read(start, 313)
        assert b[228] == 0xe8 and r.entry.dest(b, start, 229) == end
        print("lookup", hex(start+228), b[228:233].hex(), hex(end))
    a, b = e.read(s, 1036), t.read(VA, 1041)
    print("text", r.entry.digest(e.table(".text")), "capstone", cs.__version__)
    print("compiled", a.hex())
    print("target", b.hex())
    left, right = decode(a, s), decode(b, VA)
    index = {x.address:y.address for x,y in zip(left,right)}
    rel = {i:(k,d,name,sym,size) for i,k,d,name,sym,size in r.fields(e,s,len(a))}
    calls = CALLS.copy()
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    same = branches = locations = controls = 0
    for j,(x,y) in enumerate(zip(left,right)):
        assert x.mnemonic == y.mnemonic
        same += x.bytes == y.bytes
        if x.group(cs.CS_GRP_JUMP):
            branch(x,y,index)
            branches += 1
            print("jump", j, x.mnemonic, hex(x.operands[0].imm), hex(y.operands[0].imm))
            for i in range(y.imm_offset, y.size):
                bad = y.bytes.copy()
                bad[i] ^= 1
                try:
                    branch(x,next(decoder.disasm(bytes(bad),y.address)),index)
                except AssertionError:
                    controls += 1
                else:
                    raise AssertionError("changed branch accepted")
        elif x.mnemonic in ("lea","call") and (x.address-s+x.size-4) in rel:
            off = x.address-s+x.size-4
            k,d,name,sym,size = rel.pop(off)
            u = r.entry.dest(a,s,off)
            v = r.entry.dest(b,VA,y.address-VA+y.size-4)
            print(j, hex(x.address), hex(y.address), k, hex(u), hex(v), end=" ")
            if k == 2:
                assert x.mnemonic == "lea" and x.bytes[:-4] == y.bytes[:-4]
                assert u == sym+d+4
                loc = r.location(e,u)
                assert loc == r.location(t,v)
                locations += 1
                print(loc)
                continue
            label, endpoint = calls.pop(off)
            assert x.mnemonic == "call" and label in name and d == -4
            assert x.bytes[:-4] == (b"\xe8" if k == 4 else b"\xff\x15")
            assert k in (4,9)
            if k == 9:
                u = e.relative(u)
            if y.bytes[:-4] == b"\xff\x15":
                v = t.relative(v)
            else:
                assert y.bytes[:-4] == b"\xe8"
            assert v == endpoint
            if off == 1032:
                assert sym == 0 and t.read(v,2) == e.read(u,2) == b"\xff\x25"
                print(label,"PLT")
            else:
                assert u == sym
                print(label,hex(u),hex(v),size,f[v]["end"]-v)
        elif j == 62:
            assert x.mnemonic == "nop" and x.bytes == b"\x66"+y.bytes
        else:
            assert x.bytes == y.bytes
    assert not rel and not calls and locations == 7
    print("identical instructions",same,"of",len(left),"branches",branches,
          "displacement mutations rejected",controls)


def pair(one,two,check=inspect):
    target,fdes = r.target_data()
    reports = []
    for elf in (one,two):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            check(elf,target,fdes)
        reports.append(log.getvalue())
    assert reports[0] == reports[1]
    print("two matching reports")
    print(reports[0],end="")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        pair(r.build(Path(tmp)/"one"),r.build(Path(tmp)/"two"))
