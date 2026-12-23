"""Compare RPC integer failure exits, reading #115 only as data."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rpc-tag-output"))
from chain import X, img, md, rel, parents, reader, slow
from replay import render, evidence

helper = 0x5822700
links = {0x64e7f70: slow, 0x64e7f78: helper}
visited = set()


def decode(kind, wire, limit=32, patch=None):
    machine = X.Machine(img, patch)
    machine.real = {reader, *links.values()}
    mem = machine.memory
    mem.statics.update(links)
    out, state, buf = [X.HEAP_BASE+i*256 for i in (1, 2, 3)]
    mem.put_bytes(out, b'\xa5'*128)
    mem.put_bytes(buf, wire)
    mem.put_bytes(state, struct.pack('<5Q', 1, limit, buf, len(wire), 0))
    machine.run(parents[kind], {X.RDI: out, X.RSI: state})
    if patch is None:
        visited.update(machine.seen)
    ptr, left, charge = struct.unpack('<3Q', mem.bytes_at(state+16, 24))
    assert ptr+left == buf+len(wire)
    assert not kind or mem.read(out, 8) == 5
    return left, charge, mem.bytes_at(out+8*kind, 32)


def bodies(entries):
    windows = {}
    for file in ("fp-transport", "fp-serialization"):
        path = Path("research/byte-windows") / (file+".json")
        windows.update({w["start"]: w for w in json.loads(path.read_text())["windows"]})
    pending = visited.copy()
    for start in entries:
        _, end = img.exact_fde(start)
        row = windows[start]
        src = row["source"]
        assert end == row["end"] and src["encoding"] == "binary"
        off = src.get("offset", 0)
        body = Path(src["path"]).read_bytes()[off:off+end-start]
        assert hashlib.sha256(body).hexdigest() == src["body_sha256"]
        assert body == img.blob[img.offset(start):img.offset(start)+end-start]
        print("raw", hex(start), hex(end), len(body), src)
        for op in md.disasm(body, start):
            if op.address not in pending:
                continue
            pending.remove(op.address)
            print(hex(op.address), op.bytes.hex(), (op.mnemonic+" "+op.op_str).rstrip())
            if op.mnemonic == "call":
                if op.bytes[0] == 0xe8:
                    assert op.operands[0].imm == reader
                else:
                    slot = op.address+op.size+op.operands[0].mem.disp
                    assert rel[slot] == links[slot] and rel[slot] in entries
                    print("RELATIVE", hex(slot), hex(rel[slot]))
    assert not pending, pending


def compare(rows, traces):
    assert len(sys.argv) == 3
    print("RE-005 #115", X.SHA256, sys.version.split()[0])
    for path in sys.argv[1:]:
        rust = subprocess.check_output([path], input='\n'.join(rows)+'\n', text=True)
        for row, expected, actual in zip(rows, traces, rust.splitlines(), strict=True):
            assert expected == actual, (row, expected, actual)
        print("matched", len(rows), hashlib.sha256(Path(path).read_bytes()).hexdigest())
    for row, trace in zip(rows, traces, strict=True):
        print(row, trace)


if __name__ == "__main__":
    edges = {0x6403200: 0x1609a40, 0x6403220: 0x1609930}
    slots = edges.copy()
    for n in range(13):
        s = 0x6403308 + 8*n
        slots[s] = rel[s]
        size, = struct.unpack_from("<Q", img.blob, img.offset(0x46aa30+8*n))
        off = img.offset(rel[s])
        print(n, hex(s), hex(rel[s]), size, img.blob[off:off+size].hex())
    rows, traces = [], []
    for kind, prefix, cost in [(0,b'',4), (1,b'',4), (1,b'\0',8), (1,b'\0\1',12),
                               (1,bytes.fromhex('fb0000fc01000000'),12)]:
        for marker, found in [(253,3), (254,4), (255,12)]:
            for length in (1,4,5,9):
                wire = prefix + bytes([marker]) + b'\xab'*(length-1)
                left, charge, error = decode(kind,wire)
                print("record",kind,wire.hex(),left,charge,error.hex())
                assert (left, charge, error[:3]) == (length-int(length<5),cost,bytes([3,2,found]))
                for mode in range(4):
                    rc, writes = render(error, mode, 0, slots)
                    assert rc == 0
                    for fail in ([0,1,len(writes),len(writes)+1] if length in (4,5) else [0]):
                        rc, trace = render(error,mode,fail,slots)
                        assert rc == int(0 < fail <= len(writes)) and trace == writes[:fail or None]
                        rows.append(f"{kind} {wire.hex()} {mode} {fail}")
                        traces.append(f"{left} {charge} {rc} "+','.join('s'+x for x in trace))
    compare(rows,traces)
    evidence(3,0x1608aba,edges,{})
    bodies([*parents,reader,slow,helper])
    for site,value in [(0x5821180,5), (0x5821217,1), (0x582121c,4)]:
        wire = bytes.fromhex("0001fdabababab")
        def observe(patch):
            left, charge, error = decode(1,wire,patch=patch)
            return left,charge,error[:3].hex(),render(error,0,0,slots)
        original, changed = observe(None),observe({site:value})
        assert original != changed
        print("rejected",hex(site),value,original,changed)
