"""RE-007 #3916. Same-length negative for the netting caller."""
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from force import A, decode, elf, events, link, need, uw


def reports(data, fields, ins, raw, split):
    obj = ELFFile(BytesIO(data))
    rel = {r["offset"]: r for r in fields}
    pair = []
    native = decode(raw)
    for pc, target, address in [(0xa5, 0xa5, events.GAP), (0x184, 0x182, events.NTL)]:
        lea, call = events.edge(ins, pc, "jo")
        x, y = events.edge(native, target, "jo")
        need(A+x.address+x.size+x.disp == address and
             A+y.address+y.size+y.disp == events.SLOT, "target references")
        site, recorder = rel[lea.address+3], rel[call.address+2]
        need(lea.bytes.hex() == "488d3500000000" and
             (site["kind"], site["addend"]) == (2, -4), "site")
        need("14overflow_event14overflow_event" in recorder["symbol"] and
             (recorder["kind"], recorder["addend"]) == (9, -4), "recorder")
        loc = obj.get_section_by_name(site["symbol"])
        r, = obj.get_section_by_name(".rela"+loc.name).iter_relocations()
        need((r["r_offset"], r["r_info_type"]) == (0, 1), "file pointer")
        sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        off = sym["st_value"]+r["r_addend"]
        zero, size, line, col = struct.unpack("<QQII", loc.data())
        path = obj.get_section(sym["st_shndx"]).data()[off:off+size]
        need(zero == 0 and len(path) == size and path.endswith(b"/side.rs"), "file")
        pair.append((site["symbol"], recorder["symbol"], line, col, address))
    a, b = pair
    need(a[1] == b[1] and a[3] == b[3] == 5 and b[2] == 72, "same recorder")
    need((a[0] != b[0]) == (a[2] != b[2]) == split, "distinct referents")
    return [(line, col, hex(addr)) for _, _, line, col, addr in pair]


def build(root, args, raw, target, split):
    src = events.source(root)
    code = src.read_text()
    code = code[:code.index("    let Position { leverage")] + "    let size = row.size;\n" + code[code.index("    let rest = value"):]
    code = code.replace("if tag == 0 {", "if {row.leverage}.is_cross() { std::hint::cold_path();")
    code = code.replace("if tag == 1 {", "if let Leverage::Isolated {raw_usd: acc, ..} = row.leverage {")
    code = code.replace("tag as u8 ^ 1", "{row.leverage}.is_cross() as u8")
    code += """
impl Leverage {
    #[inline]
    fn is_cross(&self) -> bool { matches!(self, Leverage::Cross(_)) }
}
"""
    if split:
        # Separate the gap subtraction reporter from the position addition.
        code = code.replace("notional_limit();", "gap_limit();", 1)
        code += """
#[inline(always)]
fn gap_limit() {
    overflow_event(Kind::K0);
}
"""
    src.write_text(code.replace("i64::try_from(sum.margin).unwrap()", "convert::convert(sum.margin)")
                   .replace("i64::try_from(*c.qty).unwrap()", "convert::qty::qty(*c.qty)"))
    lib = root / "convert.rs"
    lib.write_text((events.P / "convert.rs").read_text().replace("mod qty", "pub mod qty"))
    subprocess.run(link.LIB + [f"--remap-path-prefix={root}=netting", "--crate-name", "convert",
                              lib, "--out-dir", root], check=True)
    subprocess.run(link.SIDE + args + ["--extern", "convert="+str(root/"libconvert.rlib"),
                                      src, "--out-dir", root], check=True)
    archive = root/"libside.a"
    units = []
    for name in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if name.startswith("side.side."):
            data = subprocess.check_output(["ar", "p", archive, name])
            f = elf.functions(data)
            if "side" in f:
                units.append((data, *f["side"]))
    (data, body, fields), = units
    obj = uw.Object(data)
    (_, sec, off, size), = [f for f in obj.functions() if "side" in f[0]]
    frame = obj.frame(sec, off)
    need(len(body) == size == frame["range"] == target["range"] == len(raw) == 783, "extent")
    ins = decode(body)
    need(len(ins) == len(decode(raw)) == 181 and len(fields) == 26, "counts")
    need(ins[10].op_str == "rsp, 0x1c8" and ins[0x14f].op_str == "ebx, ebx"
         and ins[0x179].op_str == "ebx, 1" and ins[0x272].mnemonic == "jno", "dispatch")
    need(frame["cie"] == target["cie"] and frame["cfa"] != target["cfa"], "frame")
    need(sum(a == b for a, b in zip(body, raw, strict=True)) == 296, "raw")
    need(all(body[r["offset"]:r["offset"]+4] == bytes(4) and r["width"] == 4 for r in fields),
         "object RELA")
    # This register test has no relocation field on either side.
    need(body[0x14f:0x151] != raw[0x14f:0x151] and body[0x14f:0x151] != raw[0x152:0x154],
         "different register and PC")
    cfa, expected = frame["cfa"], target["cfa"]
    need([i for i, (a, b) in enumerate(zip(cfa, expected, strict=True)) if a != b] == [36]
         and cfa[36] == expected[36]+5 and cfa[35] == 3, "restore PC")
    sites = reports(data, fields, ins, raw, split)
    return body, [(r["offset"], r["kind"], r["addend"]) for r in fields], frame, sites


def main():
    t = elf.Target()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    raw, target = t.read(A, t.fde_extent(A)), uw.load_target().frame(A)
    args = events.deps()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        variants = []
        for split in (False, True):
            first = build(Path(tmp)/f"one-{split}", args, raw, target, split)
            need(first == build(Path(tmp)/f"two-{split}", args, raw, target, split), "two builds")
            variants.append(first)
            print("split", split, first[-1])
    body, fields, frame, _ = variants[0]
    need(variants[0][:3] == variants[1][:3], "identical unplaced body, RELA shapes and FDE")
    print(hex(A), "296/783 raw, no placement or mask")
    print("object", body.hex())
    print("target", raw.hex())
    print("fields", fields)
    print("CFA", frame["cfa"].hex(), target["cfa"].hex())


if __name__ == "__main__":
    main()
