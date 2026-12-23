"""Link source-derived panic coordinates and path pointers for six formatter copies."""
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent/"chrono-long-months/replay.py"))
PATHS = {"internals": ("naive/internals.rs", 0x434576),
         "date": ("naive/date/mod.rs", 0x44583a),
         "format": ("format/formatting.rs", 0x43db3d)}
# Source expressions identify sites independently of the target line numbers.
SITES = [
    ("internals", "OL_TO_MDL[ol as usize]", -136),
    ("date", "self.month() - 1", 192),
    ("format", "short_months(english)[dt.month0()", 216),
    ("format", "short_months(self.locale)[d.month0()", 240),
    ("format", "long_months(self.locale)[d.month0()", 456),
]


def source():
    code = """#![no_std]
#[repr(C)]
struct Location { file: &'static [u8], line:u32, column:u32 }
"""
    files = {}
    for key, (suffix, _) in PATHS.items():
        path = "/home/ubuntu/hl/code_Mainnet/z_vendor/chrono/src/"+suffix
        files[key] = (Path("src/node115-base/vendor/chrono-0.4.38/src")/suffix).read_bytes()
        code += f'#[link_section=".{key}"] static {key.upper()}:[u8;{len(path)}]=*b"{path}";\n'
    for i, (key, expr, _) in enumerate(SITES):
        lines = files[key].decode().splitlines()
        [(line, col)] = [(n, s.index(expr)+1) for n, s in enumerate(lines, 1) if expr in s]
        code += f'#[used] #[link_section=".loc{i}"] static L{i}:Location=Location{{'
        code += f'file:&{key.upper()},line:{line},column:{col}}};\n'
    return code.encode(), {k: shared["sha"](v) for k, v in files.items()}


def main():
    c = shared["Comparison"]()
    layouts = []
    for w, _, desc in c.inputs():
        start = int(w["fde"][0], 16)
        layout = {"."+k: v for k, (_, v) in PATHS.items()}
        blocks = {}

        def block(off, size):
            raw = c.read(".text", start+off, size)
            blocks[hex(start+off)] = raw.hex()
            return bytearray(raw)

        def resolve(b, off, pos):
            dest = start+off+pos+4+struct.unpack_from("<i", b, pos)[0]
            b[pos:pos+4] = bytes(4)
            return dest

        init = block(0x701, 15)
        layout[".loc0"] = resolve(init, 0x701, 3)
        assert init.hex() == "488d05000000004889842408010000"
        for off, pattern in [
            (0x87e, "3ddc0200000f87e42f0000488d0d000000000fb60c0801c189c8c1e8060f84e92f0000"
             "ffc881f9400300000f8326300000"),
            (0xb63, "3ddc0200000f87ff2c0000488d0d000000000fb60c0801c189c8c1e8060f84042d0000"
             "ffc881f93f0300000f87232d0000")
        ]:
            b = block(off, len(pattern)//2)
            assert resolve(b, off, 14) == w["address"]
            assert b.hex() == pattern
        assert block(0x1df0, 35).hex() == (
            "48ffc348895c24104489f0c1e8060f84861a0000ffc84181fe3f0300000f87861a0000")
        off = 0x386d
        b = block(off, 137)
        for i, pos in enumerate((32, 60, 90, 120), 1):
            layout[f".loc{i}"] = resolve(b, off, pos)
        calls = [resolve(b, off, pos) for pos in (23, 38)]
        assert calls == [0x64df620, 0x64df848]
        assert [c.relative[a][1] for a in calls] == [0x1680cbf, 0x1681e40]
        arm = "be0c00000048898424a8000000488d05000000004889842408010000"
        assert b.hex() == ("bedd020000488bbc24a8000000488b942408010000ff1500000000eb0d"
                           "488d3d00000000ff15000000000f0b"+arm+"ebbb"+arm+"eb9d"+arm+"e97cffffff")
        # Cold blocks occur in English, long, short order.
        layout[".loc3"], layout[".loc4"] = layout[".loc4"], layout[".loc3"]
        assert all(layout[f".loc{i}"] == desc+delta for i, (_, _, delta) in enumerate(SITES))
        layouts.append(layout)
        c.traces.append(dict(fde=w["fde"], blocks=blocks, layout=layout,
                             calls=[c.relative[a] for a in calls]))
    assert len(layouts) == 6
    layouts.append({**layouts[0], ".format": layouts[0][".format"]+1})
    src, files = source()
    build = shared["build"]
    info, images = build(src, layouts)
    assert (info, images) == build(src, layouts)
    info.update(files=files, rust=src.decode())
    for layout, image in zip(layouts[:-1], images[:-1], strict=True):
        for key in PATHS:
            c.compare(".rodata", layout["."+key], image["."+key])
        for i in range(5):
            k = f".loc{i}"
            assert len(image[k]) == 24 and c.read(".data.rel.ro", layout[k], 24) == image[k]
        rela = image[".rela.dyn"]
        assert len(rela) == 120
        for i, count in ((0, 1), (1, 3), (4, 1)):
            c.compare(".rela.dyn", c.relative[layout[f".loc{i}"]][0], rela[i*24:(i+count)*24])
    wrong = images[-1]
    assert all(images[0][k] == wrong[k] for k in layouts[0])
    assert [i for i in range(5) if wrong[".rela.dyn"][24*i:24*i+24] !=
            images[0][".rela.dyn"][24*i:24*i+24]] == [2, 3, 4]
    c.finish(HERE, info, wrong[".rela.dyn"])


if __name__ == "__main__":
    main()
