"""Join the packed weekday calculation to both descriptor tables."""
import calendar
import locale
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent/"chrono-long-months/replay.py"))
build = shared["build"]

SOURCE = b"""
#![no_std]
#[link_section=".abbr"]
static ABBR:[u8;21]=*b"SunMonTueWedThuFriSat";
#[link_section=".names"]
static NAMES:[u8;34]=*b"SundayMondayTuesdayWednesdayFriday";
#[link_section=".thu"]
static THU:[u8;8]=*b"Thursday";
#[link_section=".sat"]
static SAT:[u8;8]=*b"Saturday";
const fn part(start:usize,n:usize)->&'static [u8] {
    NAMES.split_at(start).1.split_at(n).0
}
#[used]
#[link_section=".long"]
static LONG:[&[u8];7]=[part(0,6),part(6,6),part(12,7),part(19,9),&THU,part(28,6),&SAT];
#[used]
#[link_section=".short"]
static SHORT:[&[u8];7]={
    let mut result:[&[u8];7]=[&[];7];
    let mut i=0;
    while i<7 {
        result[i]=ABBR.split_at(i*3).1.split_at(3).0;
        i+=1;
    }
    result
};
"""


def main():
    c = shared["Comparison"]()
    locale.setlocale(locale.LC_TIME, "C")
    layouts = []
    for w, names, desc in c.inputs():
        start = int(w["fde"][0], 16)
        va = start + 0xd7
        b = c.read(".text", va, 0x8a)
        assert b[:102].hex() == (
            "4189ef41c1ef044181e7ff01000089ea83e2074401fa4469ca9324000041c1e910"
            "428d0ccd000000004129c9428d040a4889842420010000468d140a41ffc2440fb7d8"
            "31c9664183fb06418d4307410f43c348898424c8000000440f43d1450fb7d241c1e204")
        layout = {".abbr": names-21, ".names": names+105, ".thu": 0x458e98, ".sat": 0x4597f0}
        for i, (key, slot) in enumerate([(".long", 0x1e8), (".short", 0x1b0)]):
            off = 102+i*18
            op = b[off:off+18]
            assert op[:3].hex() == "4c8d1d"
            assert op[7:] == bytes.fromhex("4d01d34c899c24")+struct.pack("<I", slot)
            layout[key] = va+off+7+struct.unpack_from("<i", op, 3)[0]
        assert layout[".short"] == desc-112 and layout[".long"] == desc+480
        layouts.append(layout)
        loads = {}
        for offset, long in [(0xa69, False), (0xce2, True), (0xf8f, False)]:
            code = c.read(".text", start+offset, 36 if long else 33)
            assert code.startswith(bytes.fromhex("488b8424e80100004c8b30488b5808" if long
                                                else "488b8424b0010000488b18"))
            assert code[-9:-4].hex() == "4839c30f87" if long else code[-10:-4].hex() == "4883f8020f86"
            loads[hex(start+offset)] = code.hex()
        c.traces.append(dict(fde=w["fde"], start=hex(va), code=b.hex(), loads=loads, layout=layout))
    assert len(layouts) == 6
    layouts.append({**layouts[0], ".abbr": layouts[1][".abbr"]})
    info, images = build(SOURCE, layouts)
    assert (info, images) == build(SOURCE, layouts)
    for layout, image in zip(layouts[:-1], images[:-1], strict=True):
        for k, addr in layout.items():
            c.compare(".data.rel.ro" if k in (".short", ".long") else ".rodata", addr, image[k])
        rela = image[".rela.dyn"]
        assert len(rela) == 336
        for i, key in enumerate((".short", ".long")):
            table = layout[key]
            c.compare(".rela.dyn", c.relative[table][0], rela[168*i:168*(i+1)])
            days = []
            for j in range(7):
                ptr = table+16*j
                n = struct.unpack("<Q", c.read(".data.rel.ro", ptr+8, 8))[0]
                days.append(c.read(".rodata", c.relative[ptr][1], n).decode("ascii"))
            reference = calendar.day_abbr if i == 0 else calendar.day_name
            for packed in range(8192):
                value = ((packed >> 4) & 511) + (packed & 7)
                rem = value - 7*((value*0x2493) >> 16)
                index = 0 if rem >= 6 else rem+1
                assert rem == value % 7 and days[index] == reference[value % 7]
    wrong = images[-1]
    assert all(wrong[k] == images[0][k] for k in layouts[0])
    assert [i for i in range(14) if wrong[".rela.dyn"][24*i:24*i+24] !=
            images[0][".rela.dyn"][24*i:24*i+24]] == list(range(7))
    info["patterns_per_table"] = 8192
    c.finish(HERE, info, wrong[".rela.dyn"])


if __name__ == "__main__":
    main()
