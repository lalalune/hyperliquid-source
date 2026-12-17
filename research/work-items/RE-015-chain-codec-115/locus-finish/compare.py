"""Derive the two closing scans and compare visitor precedence at four sites."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "locus-map-completion"))
from compare import caller
from replay import body, position


def dump(ops, lo, hi):
    for pc, i in ops.items():
        if lo <= pc < hi:
            print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)


def imm(ops, pc):
    return ops[pc].operands[-1].imm


def scan(start, seq):
    ops = body(start)
    def arg(offset):
        return imm(ops, start+offset)
    mask = arg(30 if seq else 27)
    comma = arg(99 if seq else 96)
    end = arg(174 if seq else 123)
    eof = arg(78 if seq else 75)
    trailing = arg(201 if seq else 102)
    extra = arg(222 if seq else 145)
    assert ops[start+8].disp == 40
    if seq:
        assert arg(196) == end and ops[start+114].disp == ops[start+152].disp == 40
    peek = {i.operands[0].imm for i in ops.values() if i.mnemonic == "call" and i.op_str.startswith("0x")}
    assert len(peek) == 1
    body(peek.pop())
    print("scan", mask, comma, end, eof, trailing, extra)
    def close(data, at):
        for phase in range(2):
            while at < len(data) and (mask >> data[at]) & 1:
                at += 1
            b = data[at] if at < len(data) else None
            if phase:
                return at, trailing if b == end else extra
            if b == comma:
                if seq:
                    at += 1
                    continue
                return at, trailing
            if b == end:
                return at+1, 0
            return at, eof if b is None else extra
    return close


def run():
    rows = bytearray()
    count = 0
    for start, sites, branch, fix in [
        (0x1f7e100, [0x1f7fda9,0x1f7f22b],0x1f7fe19,0x1f804b6),
        (0x4112920, [0x4114529,0x4113a28],0x41145a0,0x4114c95),
    ]:
        ops = caller(start)
        dump(ops, branch-60, branch+104)
        dump(ops, fix-6, fix+10)
        repair = imm(ops, fix)
        helper = body(repair)
        assert helper[repair+7].disp == 24 and imm(helper, repair+7) == 0
        body(imm(helper,repair+20))
        for seq, site in enumerate(sites):
            dump(ops,site-56,site+100)
            assert ops[site-56].disp == 72 and ops[site-49].disp == 73
            assert imm(ops,site-44) == 255 and ops[site-36].mnemonic == "inc"
            assert ops[site-34].disp == 73 and imm(ops,site+51) == 2
            assert imm(ops,site+55) == branch and ops[site+(61 if seq else 57)].disp == 0x340
            close = scan(imm(ops,site),seq)
            prefix = b'[\n0' if seq else b'{"x":0'
            for lead in [b"", b" \n\r\t", b",\n  "]:
                for token in [b""]+[bytes([b]) for b in range(256)]:
                    data = prefix+lead+token
                    at, code = close(data,len(prefix))
                    for prior in range(3):
                        kind = 100 if prior else code or 52
                        loc = (7,8) if prior == 2 else position(data[:at+(not prior)]) if prior or code else (0,0)
                        for d in [0,1,254,256]:
                            rows.extend(struct.pack("<10H",len(data),seq,len(prefix),d,prior,at,min(256,d+1),kind,*loc)+data)
                            count += 1
    subprocess.run(["work/finish"],input=rows,check=True)
    print("matched",count,hashlib.sha256(rows).hexdigest())
    for index in range(10,20,2):
        rows[index] ^= 1
        bad = subprocess.run(["work/finish"],input=rows,capture_output=True)
        assert bad.returncode and b"assertion" in bad.stderr
        print("rejected",index)
        rows[index] ^= 1


if __name__ == "__main__":
    run()
