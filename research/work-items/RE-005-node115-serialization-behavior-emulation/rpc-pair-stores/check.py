"""Static response entry through the six u64 call sites."""
import importlib.util
from pathlib import Path
import struct

spec = importlib.util.spec_from_file_location(
    "markers", Path(__file__).resolve().parents[1] / "rpc-marker-exits/replay.py")
rpc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rpc)
X = rpc.X
wide = 0x5821250
cold = 0x58225c0
rpc.links[0x64e6c38] = cold
sites = {1: (0x5aacae2, 0x5aacb00), 5: (0x5aacb59, 0x5aacb73),
         6: (0x5aacb97, 0x5aacbb1)}
all_sites = set(sum(sites.values(), ()))


def run(wire, limit, prior=0, patch=None):
    cpu = X.Machine(rpc.img, patch)
    cpu.real = {rpc.reader, wide, *rpc.links.values()}
    mem = cpu.memory
    mem.statics.update(rpc.links)
    out, state, buf = [X.HEAP_BASE+i*256 for i in (1, 2, 3)]
    mem.put_bytes(out, b'\xa5'*128)
    mem.put_bytes(buf, wire)
    mem.put_bytes(state, struct.pack('<5Q', int(limit is not None), limit or 0,
                                     buf, len(wire), prior))
    cpu.run(rpc.parents[1], {X.RDI: out, X.RSI: state})
    if patch is None:
        rpc.visited.update(cpu.seen)
    ptr, left, charge = struct.unpack('<3Q', mem.bytes_at(state+16, 24))
    assert ptr+left == buf+len(wire)
    return left, charge, mem.bytes_at(out, 40), all_sites.intersection(cpu.seen)


def bodies(extra=()):
    for base, count in [(0x939f28, 7), (0x935bdc, 4), (0x935c24, 4)]:
        offset = rpc.img.offset(base)
        data = rpc.img.blob[offset:offset+count*4]
        print("table", hex(base), data.hex(),
              [hex(base+x) for x in struct.unpack(f"<{count}i", data)])
    import hashlib, json
    entries = [rpc.parents[1], rpc.reader, rpc.slow, wide, cold, *extra]
    windows = {}
    for file in ("fp-transport", "fp-serialization"):
        path = Path("research/byte-windows") / (file+".json")
        windows.update({w["start"]: w for w in json.loads(path.read_text(encoding="utf-8"))["windows"]})
    pending = rpc.visited.copy()
    for start in entries:
        _, end = rpc.img.exact_fde(start)
        row = windows[start]
        src = row["source"]
        assert end == row["end"] and src["encoding"] == "binary"
        off = src.get("offset", 0)
        body = Path(src["path"]).read_bytes()[off:off+end-start]
        assert hashlib.sha256(body).hexdigest() == src["body_sha256"]
        assert body == rpc.img.blob[rpc.img.offset(start):rpc.img.offset(start)+end-start]
        print("raw", hex(start), hex(end), len(body), src)
        for op in rpc.md.disasm(body, start):
            if op.address not in pending:
                continue
            pending.remove(op.address)
            print(hex(op.address), op.bytes.hex(), (op.mnemonic+" "+op.op_str).rstrip())
            if op.mnemonic == "call":
                if op.bytes[0] == 0xe8:
                    assert op.operands[0].imm == (wide if op.address in all_sites else rpc.reader)
                else:
                    slot = op.address+op.size+op.operands[0].mem.disp
                    assert rpc.rel[slot] == rpc.links[slot] and rpc.rel[slot] in entries
                    print("RELATIVE", hex(slot), hex(rpc.rel[slot]))
    assert not pending, pending


if __name__ == "__main__":
    rows, traces = [], []
    values = ["00", "fa", "fb0100", "fbffff", "fc78563412", "fd0123456789abcdef",
              "fdffffffffffffffff"]
    for index in range(7):
        pairs = [(a,b) for a in values for b in values] if index in sites else [("", "")]
        for a,b in pairs:
            for limit, head, pad in [(None,"0001%02x", ""), (28,"fb0000fc01000000fb%02x00","ab"*8)]:
                wire = bytes.fromhex(head % index + a + b + pad)
                left, charge, record, calls = run(wire, limit)
                assert calls == set(sites.get(index, ()))
                fields = struct.unpack("<5Q", record)
                assert fields[:3] == (3, 1, index)
                assert left == len(pad)//2
                assert charge == (0 if limit is None else 12+8*len(calls))
                rows.append(f"{limit or '-'} {wire.hex()}")
                traces.append(" ".join(map(str, (left, charge, *fields[2:3+len(calls)]))))
    rpc.compare(rows, traces)
    bodies()
    for index, site in [(1,0x5aacb1f), (5,0x5aacb88), (6,0x5aacbc6),
                        (1,0x5aac9b0), (5,0x5aac9b4)]:
        wire = bytes([0,1,index,42,43])
        old = run(wire,28)[2]
        value = 2 if site > 0x5aaca00 else (32 if site == 0x5aac9b0 else 24)
        new = run(wire,28,patch={site:value})[2]
        assert old != new
        print("rejected",hex(site),value,wire.hex(),old.hex(),new.hex())
