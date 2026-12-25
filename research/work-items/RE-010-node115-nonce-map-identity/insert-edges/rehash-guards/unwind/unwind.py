"""Static comparison of nonce reserve_rehash exception dispatch and landing pads."""
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"relocate"))
from loop import decode, edges, r, reserve
from guard import cleanup

# Calls grouped by role, not physical ordering. Zero means no landing pad,
# None means the call is outside all encoded intervals.
GROUPS = [
    (0, 0, [0x2f312,0x2f567,0x2f588,0x2f774,0x2f7ee,0x2f83e,0x2f896,0x2f8f7,0x2f8fc],
     [0x3ee1082,0x3ee12e2,0x3ee1326,0x3ee151d,0x3ee157a,0x3ee14e1,0x3ee1617,0x3ee1666,0x3ee166b]),
    (0x2f8e7,0x3ee1656,[0x2f7b5,0x2f7c7,0x2f801,0x2f81c,0x2f8af],
     [0x3ee1541,0x3ee1553,0x3ee158d,0x3ee15a8,0x3ee162d]),
    (0x2f8d2,0x3ee1641,[0x2f84b,0x2f869,0x2f878,0x2f887,0x2f8ca],
     [0x3ee15cc,0x3ee15ea,0x3ee15f9,0x3ee1608,0x3ee14be]),
    (0x2f8e1,0x3ee1650,[0x2f8da],[0x3ee1649]),
    (0x2f8fc,0x3ee166b,[0x2f8ef],[0x3ee165e]),
    (None,None,[0x2f8e1],[0x3ee1650]),
]


def dispatch(raw,side,code,start,end,report=False):
    # Omitted LPStart, indirect PC-relative type encoding, ULEB call sites.
    assert raw[:5] == bytes.fromhex("ff9b490143")
    assert raw[72:76] == bytes.fromhex("7f000000")
    pos = 5
    def field():
        nonlocal pos
        x = raw[pos]
        pos += 1
        if x < 128:
            return x
        y = raw[pos]
        pos += 1
        assert 0 < y < 128
        return (x & 127) + 128*y

    prev = start
    calls = {p:i for p,i in code.items() if i.mnemonic=="call"}
    found = dict.fromkeys(calls)
    rows = []
    while pos < 72:
        lo = start + field()
        hi = lo + field()
        dest, action = field(), field()
        pad = start+dest if dest else 0
        assert prev <= lo < hi <= end and lo in code and (hi in code or hi==end)
        assert not pad or pad in code
        prev = hi
        covered = [p for p in calls if lo<=p<hi]
        assert covered and all(p+calls[p].size<=hi for p in covered)
        for p in covered:
            found[p] = (pad,action)
        rows.append((lo,hi,pad,action))
        if report:
            print("range",hex(lo),hex(hi),hex(pad),action)
    assert len(rows)==12 and pos==72
    wanted = {}
    for j,g in enumerate(GROUPS):
        for p in g[2+side]:
            wanted[p] = None if g[side] is None else (g[side],int(j in (3,4)))
    assert wanted==found and len(found)==22
    if report:
        for p,i in calls.items():
            print(hex(p),i.bytes.hex(),"gap" if found[p] is None else
                  "%#x action=%d"%found[p])
    return rows


def resume(elf,call):
    stub = int(call.op_str,16)
    data = elf.read(stub,6)
    assert data[:2]==b"\xff\x25"
    slot = r.entry.dest(data,stub,2)
    [(info,d)] = [(i,d) for a,i,d in struct.iter_unpack("<QQq",elf.table(".rela.plt")) if a==slot]
    assert (info&0xffffffff,d)==(7,0)
    index = info>>32
    offset = struct.unpack_from("<I",elf.table(".dynsym"),24*index)[0]
    name = elf.table(".dynstr")[offset:].split(b"\0",1)[0]
    assert name==b"_Unwind_Resume"
    print("PLT",hex(stub),data.hex(),"JUMP_SLOT",hex(slot),index,name.decode())


def inspect(e,t,f):
    s,a,v,b = reserve(e,t,f)
    [probe] = [x for x in r.entry.lookup.sweep.eh_frame_records(e.data,e.secs)[1] if x["start"]==s]
    cleanup(e,s,a,v,b,0x2f8db-s,0x3ee164a-v,0x3ddd030,"prepare_resize")
    cleanup(e,s,a,v,b,0x2f8f0-s,0x3ee165f-v,0x3ddcee0,"rehash_in_place")
    fields = {s+i:rest for i,*rest in r.fields(e,s,len(a))}
    bodies = []
    for side,(elf,rec,data) in enumerate(((e,probe,a),(t,f[v],b))):
        start,end,lsda = rec["start"],rec["end"],rec["lsda"]
        assert end==start+len(data)
        [section] = [x for x in elf.secs if x["name"]==".gcc_except_table"]
        assert section["address"]<=lsda<=section["address"]+section["size"]-76
        code = decode(start,data)
        raw = elf.read(lsda,76)
        print({k:hex(x) for k,x in rec.items()},raw.hex())
        rows = dispatch(raw,side,code,start,end,True)
        rejected = drift = 0
        for j in range(76):
            bad = bytearray(raw)
            bad[j] ^= 1
            try:
                changed = dispatch(bad,side,code,start,end)
            except (AssertionError,IndexError):
                rejected += 1
            else:
                assert changed != rows
                drift += 1
        print("LSDA low-bit changes rejected",rejected,"same call map with interval drift",drift)
        first = GROUPS[2][side]
        tail = [i for p,i in code.items() if p>=first]
        for i in tail:
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        assert [i.mnemonic for i in tail]==[
            "mov","lea","call","jmp","call","mov","lea","call","mov","call","call"]
        assert tail[0].op_str==tail[5].op_str=="rbx, rax"
        assert tail[8].op_str=="rdi, rbx" and int(tail[3].op_str,16)==tail[8].address
        assert [tail[i].address for i in (4,5,10)]==[GROUPS[j][side] for j in (3,1,4)]
        resume(elf,tail[9])
        targets = []
        for i in (tail[4],tail[10]):
            slot = r.entry.dest(i.bytes,i.address,2)
            addr = elf.relative(slot)
            if not side:
                k,d,name,base,n = fields[i.address+2]
                assert (k,d,base,n)==(9,-4,addr,20) and "panic_in_cleanup" in name
            else:
                assert addr==0x1680cab and f[addr]["end"]==addr+20
            print("panic_in_cleanup",hex(slot),hex(addr))
            targets.append(addr)
        assert len(set(targets))==1
        body = elf.read(addr,20)
        bodies.append(body)
        assert body[4:7]==b"\x48\x8d\x3d" and body[11:16]==bytes.fromhex("6a245eff15")
        string = r.entry.dest(body,addr,7)
        msg = elf.read(string,36)
        assert msg==b"panic in a destructor during cleanup"
        print("helper",body.hex(),hex(string),msg,hex(elf.relative(r.entry.dest(body,addr,16))))
    diffs = [i for i,(x,y) in enumerate(zip(*bodies,strict=True)) if x!=y]
    assert set(diffs)<=set(range(7,11))|set(range(16,20))
    print("panic_in_cleanup raw equal",20-len(diffs),"of 20; differences",diffs)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        edges.pair(*(r.build(Path(tmp)/n) for n in ("one","two")),inspect)
