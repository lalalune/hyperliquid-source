"""Offline budget versus end-of-input precedence in the RPC parents."""
from pathlib import Path
import importlib.util
import struct
import sys

spec = importlib.util.spec_from_file_location(
    "markers", Path(__file__).resolve().parents[1] / "rpc-marker-exits/replay.py")
rpc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rpc)
X = rpc.X
maximum = (1 << 64) - 1


def observe(kind, limit, prior, wire, patch=None):
    cpu = X.Machine(rpc.img, patch)
    cpu.real = {rpc.reader, rpc.slow}
    mem = cpu.memory
    mem.statics.update(rpc.links)
    out, state, buf = [X.HEAP_BASE+i*256 for i in (1, 2, 3)]
    mem.put_bytes(out, b'\xa5'*128)
    mem.put_bytes(buf, wire)
    mem.put_bytes(state, struct.pack('<5Q', 1, limit, buf, len(wire), prior))
    cpu.run(rpc.parents[kind], {X.RDI: out, X.RSI: state})
    if patch is None:
        rpc.visited.update(cpu.seen)
    ptr, left, charge = struct.unpack('<3Q', mem.bytes_at(state+16, 24))
    assert ptr+left == buf+len(wire)
    assert not kind or mem.read(out, 8) == 5
    data = mem.bytes_at(out+8*kind, 32)
    assert data[0] in (0,2)
    additional = int.from_bytes(data[8:16], 'little') if data[0] == 0 else 0
    return (left,charge,data[0],additional), data.hex()


rows, traces = [], []
tails = [(b'',1)] + [(bytes([tag])+b'\x55'*n, width-n)
                     for tag,width in [(251,2),(252,4)] for n in range(width)]
for kind,head,cost in [(0,'',4),(1,'',4),(1,'00',8),(1,'0001',12),
                       (1,'fb0000fc01000000',12),(1,'02',5),(1,'fc02000000',5)]:
    for tail,missing in (tails[:1] if cost == 5 else tails):
        wire = bytes.fromhex(head)+tail
        for limit,prior in [(cost-1,0),(cost,0),(cost+1,0),(maximum,maximum-cost),
                            (maximum,maximum-cost+1)]:
            observed, record = observe(kind,limit,prior,wire)
            row = f"{kind} {limit} {prior} {wire.hex()}".rstrip()
            print("record",row,record)
            if prior+cost > maximum:
                expected = len(tail), prior+cost-(1 if cost == 5 else 4), 2, 0
            elif prior+cost > limit:
                expected = len(tail), prior+cost, 2, 0
            else:
                expected = max(0,len(tail)-1), prior+cost, 0, missing
            assert observed == expected, (row,observed,expected)
            rows.append(row)
            traces.append(" ".join(map(str,observed)))
rpc.compare(rows,traces)
rpc.bodies([*rpc.parents,rpc.reader,rpc.slow])
# Change each shortfall constant and both budget boundary branches independently.
for site, value, limit, wire in [
    (0x58224fe,4,8,'00fb55'), (0x582250b,6,12,'0001fc555555'),
    (0x5aac9e1,2,5,'02'), (0x582116f,0x72,8,'00fc'),
    (0x5aac83c,0x87,4,'02'), (0x582115e,0x73,maximum,'0001fb')]:
    prior = maximum-12 if limit == maximum else 0
    args = (1,limit,prior,bytes.fromhex(wire))
    base = observe(*args)[0]
    changed = observe(*args,patch={site:value})[0]
    assert changed != base
    print("rejected",hex(site),hex(value),wire,limit,prior,base,changed)
