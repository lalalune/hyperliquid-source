"""Place only actual PC-relative fields in the linked Rust call chain."""
from pathlib import Path
import json
import struct
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "side-band-placement"))
from compare import bounds, callee, dyn, elf, extract, im, location, panic, path, witness


def build(symbol, run):
    deps = Path(f"work/i3908/pair{run}/x86_64-unknown-linux-gnu/release/deps")
    marker = b".rela.text." + symbol.encode()
    obj, = [o for o in deps.glob("hl_i3908_b9_bin-*.o") if marker in o.read_bytes()]
    print("object", run, elf.sha(obj.read_bytes()), symbol)
    return extract(obj, symbol, None)


def check(symbol, start, stop, sites, calls, pool):
    assert (start, stop) in bounds
    body, refs = build(symbol, 1)
    assert (body, refs) == build(symbol, 2)
    assert len(body) == stop - start and [r[0] for r in refs] == sites
    print("compiler", elf.sha(body), body.hex())
    placed = bytearray(body)
    for off, kind, add, name, sec, data in refs:
        assert add == -4 and body[off:off+4] == bytes(4)
        if kind == 2 and sec.startswith(".data.rel.ro."):
            assert len(data) == 24 and data[:8] == bytes(8)
            candidates = [a for a, (k, ptr, _) in dyn.items()
                     if k == 8 and ptr == path and im.get(a+8, 16) == data[8:]]
            dest, = [location] if location in candidates else candidates
        elif kind == 2 and sec.startswith(".rodata.cst"):
            dest = pool[data[:int(sec.removeprefix(".rodata.cst"))]]
        else:
            dest, = [v for (k, tag), v in calls.items() if kind == k and tag in name]
        struct.pack_into("<i", placed, off, dest + add - start - off)
        print("RELA", off, kind, add, name or sec, data.hex(), hex(dest), placed[off:off+4].hex())
    target = im.get(start, stop-start)
    print("placed", elf.sha(placed), placed.hex())
    print("FDE", hex(start), hex(stop), elf.sha(target), target.hex())
    assert placed == target
    for j in range(len(body)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != target
    for off in sites:
        bad = placed.copy()
        struct.pack_into("<i", bad, off, struct.unpack_from("<i", placed, off)[0]+8)
        assert bad != target
    print(json.dumps(dict(start=hex(start), before=sum(x == y for x,y in zip(body,target)),
                          equal=len(body), masks=0, mutations=len(body), wrong_targets=len(refs))))


if __name__ == "__main__":
    ref = "_ZN14hl_i3908_b9_l19spot_meta12reference_px17hdf7a11ee966249ceE"
    slot = callee(witness(0x3c488fa, "call"), True)
    assert dyn[slot][1] == 0x3c49360
    check(ref, 0x3c49360, 0x3c49433, [175,181,188,194,201,207], {
        (9, "unwrap_failed"): callee(witness(0x50bea5f, "call"), True),
        (9, "panic_const_sub_overflow"): callee(witness(0x50bea7f, "call"), True),
    }, {})
    pool = {}
    for site, op, n in [(0x3c0f9ac,"movq",16), (0x3c0f9b8,"movapd",16),
                        (0x3c0f9ed,"addsd",8), (0x1575c48,"xorpd",16), (0x44891be,"movsd",8)]:
        a = witness(site, op)
        pool[im.get(a,n)] = a
    check("_ZN14hl_i3908_b9_l14band19within_band_3c0fe8017ha6e0770ff4dd6eafE",
          0x3c0fe80, 0x3c0fffb, [193,235,248,260,313,326,334,363,375], {
              (9, ref): slot, (9, "panic_bounds_check"): panic,
              (4, "smallmap6search"): callee(witness(0x3c48622, "call")),
          }, pool)
