"""RE-002 #11363. Only run newly compiled arithmetic checks."""
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent/"chrono-long-months/replay.py"))
build = shared["build"]
PROBE = b"""
#![no_std]
#[no_mangle]
pub fn fraction(out:&mut dyn core::fmt::Write, value:u32)->core::fmt::Result {
    write!(out, ".{:0W}", value)
}
"""
CHECK = b"""
fn observed(n:u32)->(usize,u32) {
    if n==0 { (0,0) }
    else if n.wrapping_mul(0x68c26139).rotate_right(6)<=0x10c6 {
        (3, ((n as u64 * 0x431bde83)>>50) as u32)
    } else if n.wrapping_mul(0x26e978d5).rotate_right(3)<=0x418937 {
        (6, ((n as u64 * 0x10624dd3)>>38) as u32)
    } else { (9,n) }
}
fn main() {
    let mut counts=[0u32;4];
    for n in 0..1_000_000_000u32 {
        let expected=if n==0 {(0,0)} else if n%1_000_000==0 {(3,n/1_000_000)}
            else if n%1000==0 {(6,n/1000)} else {(9,n)};
        let (w,v)=observed(n);
        assert_eq!((w,v),expected);
        counts[w/3]+=1;
    }
    println!("{:?}", counts);
}
"""


def main():
    c = shared["Comparison"]()
    layouts = []
    for w, names, _ in c.inputs():
        start = int(w["fde"][0], 16)
        trace = dict(fde=w["fde"], arms=[])
        for width, off, prefix, tail in [
            (9, 0x1d0c, "8b8c24ec00000085c90f84a50b000089c869d13961c268c1ca0681fac6100000"
             "0f86e304000069c9d578e926c1c90381f9378941000f86300b0000488d8424ec000000",
             "e9370b0000"),
            (3, 0x2215, "4869c083de1b4348c1e83289442420488d442420", "e95d060000"),
            (6, 0x2877, "4869c0d34d621048c1e82689442420488d442420", "84c00f85a00f0000")
        ]:
            va = start+off
            head = bytes.fromhex(prefix+"4889442448488b05")
            raw = c.read(".text", va, len(head)+37+len(tail)//2)
            assert raw.startswith(head)
            b = raw[len(head):]
            assert b[4:15].hex() == "48894424504889e7488d35"
            assert b[19:22].hex() == "488d15" and b[26:33].hex() == "488d4c2448ff15"
            assert b[37:].hex() == tail
            display, table, fmt, call = [va+len(head)+i+4+struct.unpack_from("<i", b, i)[0]
                                         for i in (0, 15, 22, 33)]
            assert (display, call) == (0x64e0270, 0x64df6f0)
            assert (c.relative[display][1], c.relative[call][1]) == (0x1688a20, 0x1680500)
            assert fmt == names+36+10*(width//3-1)
            trace["arms"].append(dict(start=hex(va), code=raw.hex(), width=width,
                                      template=hex(fmt), writer=hex(table),
                                      display=c.relative[display], call=c.relative[call]))
        assert len({a["writer"] for a in trace["arms"]}) == 1
        c.traces.append(trace)
        layouts.append({".rodata": names+36})
    assert len(layouts) == 6
    objects = {}
    pools = [bytearray() for _ in layouts]
    for width in (3, 6, 9, 4):
        src = PROBE.replace(b"0W", f"0{width}".encode())
        sites = [{".rodata": x[".rodata"]+len(p)} for x, p in zip(layouts, pools)]
        info, images = build(src, sites)
        assert (info, images) == build(src, sites)
        assert "R_X86_64_PC32" in info["relocations"] and ".rodata." in info["relocations"]
        objects[width] = info
        for pool, image in zip(pools, images, strict=True):
            template = image[".rodata"]
            assert len(template) == 10
            if width == 4:
                assert template not in (pool[:10], pool[10:20], pool[20:])
            else:
                pool.extend(template)
    for layout, data in zip(layouts, pools, strict=True):
        c.compare(".rodata", layout[".rodata"], data)
    with tempfile.TemporaryDirectory(dir="work") as d:
        subprocess.run(["rustc", "-O", "-o", "check", "-"], input=CHECK, cwd=d, check=True)
        counts = subprocess.check_output(["./check"], cwd=d, text=True).strip()
    assert counts == "[1, 999, 999000, 999000000]"
    c.finish(HERE, dict(objects=objects, counts=counts, wrong_width=template.hex()), b"")


if __name__ == "__main__":
    main()
