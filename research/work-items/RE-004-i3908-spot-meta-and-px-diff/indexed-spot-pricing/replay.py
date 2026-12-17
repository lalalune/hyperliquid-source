"""Verify spot call chains, panic records and indexed pricing against #115."""
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

packet = Path(__file__).resolve().parent
sys.path.insert(0, str(packet.parent/"fixed-tick-index"))
import replay as lookup
from fde_extents import sections
import spot_scale_select_1310_115 as prior

if not __debug__:
    raise SystemExit("requires assertions")


def edges():
    data = prior.TARGET.read_bytes()
    assert lookup.sha(data) == prior.SHA
    sec = sections(data)
    def read(va, n):
        s = next(s for s in sec if s["address"] <= va and va+n <= s["address"]+s["size"])
        off = va - s["address"] + s["offset"]
        return data[off:off+n]
    rel = next(s for s in sec if s["name"] == ".rela.dyn")
    targets = {v:a for v,k,a in struct.iter_unpack("<QQq", read(rel["address"],rel["size"])) if k == 8}
    for a, b in [(0x2891d93,0x2892150),(0x5a010a3,0x5a01310)]:
        assert read(a,1) == b"\xe8" and a+5+int.from_bytes(read(a+1,4),"little",signed=True) == b
        assert read(b+14,2) == b"\xff\x15"
        slot = b+20+int.from_bytes(read(b+16,4),"little",signed=True)
        assert slot == 0x64e6a78 and targets[slot] == 0x3d1a200
        print(hex(a), read(a,5).hex(), hex(b), read(b,31).hex(), hex(slot), hex(targets[slot]))
    for addr, name, line, col in [
        (0x6476678,"l1/src/spot_meta.rs",590,25),
        (0x6493b30,"indexmap/src/map.rs",762,26),
        (0x647a850,"indexmap/src/map/core.rs",59,35),
        (0x647a958,"hashbrown-0.15.2/src/raw/mod.rs",89,9),
        (0x647a970,"hashbrown-0.15.2/src/raw/mod.rs",1886,29),
        (0x647a940,"hashbrown-0.15.2/src/raw/mod.rs",88,9),
    ]:
        def matches(record):
            size, l, c = struct.unpack("<QII",record[8:])
            return (l,c)==(line,col) and read(targets[addr],size).endswith(name.encode())
        record = read(addr,24)
        assert matches(record) and not matches(record[:-1]+bytes([record[-1]^1]))
        print(hex(addr), record.hex(), hex(targets[addr]), name, line, col)
    for slot, dest in [(0x64df620,0x1680cbf),(0x64df520,0x1681da0)]:
        assert targets[slot] == dest
        print(hex(slot), hex(dest))


def answers(hit, token):
    for p, diff, up in [(1,0,0),(1000,0,1),(99999,0.125,0),(100001,-0.5,1),
                        (1234567890123,0.25,1),(2**64-1,0,1)]:
        if hit not in ("0","1"):
            yield hit
            continue
        def tick(x):
            return prior.subject_model(int(hit)*1000,x,token,3,4,2,8)
        status, d = tick(p)
        if status == "panic":
            assert d == "unwrap_none" and token >= 4
            yield f"token {token}"
            continue
        n, den = (float(p)*(1-diff if up else 1+diff)).as_integer_ratio()
        clamp = lambda x: max(1,min(2**64-1,x))
        raw = clamp((2*n+den)//(2*den))
        unit = tick(raw)[1]
        yield f"{d} {clamp(raw-raw%unit+up*unit)}"


lookup.check()
edges()
prior.check_body(prior.TARGET.read_bytes()[prior.START-4096:prior.END-4096])
inputs, expected = [], []
for triple, h, rows, slots, ctrl in lookup.cases():
    inputs.append(" ".join(map(str,[*triple,len(rows),*rows,len(slots),*slots,*ctrl])))
    hit = lookup.oracle(h,triple[2],rows,slots,ctrl)
    expected.extend(answers(hit,triple[2]))
stream = ("\n".join(inputs)+"\n").encode()
with tempfile.TemporaryDirectory(dir="work") as td:
    sp.run(["cargo","build","--locked","--offline","--quiet","--release",
            "--manifest-path",lookup.crate/"Cargo.toml","--target-dir",td],check=True)
    out = Path(td)/"release"
    sp.run(["rustc","--edition=2024","-O",packet/"probe.rs","-L",f"dependency={out}/deps",
            "--extern",f"node115_assets={out}/libnode115_assets.rlib","-o",out/"probe"],check=True)
    result = sp.check_output([out/"probe"],input=stream)
    assert expected == result.decode().splitlines()
    print("input/output",lookup.sha(stream),lookup.sha(result))
    print("matched",len(expected),"prices",sum(v[0].isdigit() for v in expected))
