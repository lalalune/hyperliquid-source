"""Independent ELF links for the second month selection in six formatter FDEs."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / "chrono-month-slices/replay.py"))
SHA, sha, sections = (base[k] for k in ("SHA", "sha", "sections"))

MONTHS = b"""
#![no_std]
#[link_section=".pool"]
static LOCAL:[u8;39]=*b"JanuaryMarchAprilAugustSeptemberOctober";
#[link_section=".feb"]
static FEB:[u8;8]=*b"February";
#[link_section=".may"]
static MAY:[u8;3]=*b"May";
#[link_section=".jun"]
static JUN:[u8;4]=*b"June";
#[link_section=".jul"]
static JUL:[u8;4]=*b"July";
#[link_section=".nov"]
static NOV:[u8;8]=*b"November";
#[link_section=".dec"]
static DEC:[u8;8]=*b"December";
const fn part(start:usize,n:usize)->&'static [u8] {
    LOCAL.split_at(start).1.split_at(n).0
}
#[used]
#[link_section=".long"]
static MONTHS:[&[u8];12]=[
    part(0,7),&FEB,part(7,5),part(12,5),&MAY,&JUN,&JUL,
    part(17,6),part(23,9),part(32,7),&NOV,&DEC
];
"""


def build(source, layouts):
    lld = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    lld /= "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    with tempfile.TemporaryDirectory(dir="work") as d:
        def run(*args, **kwargs):
            return subprocess.check_output(args, cwd=d, **kwargs)
        run("rustc", "--crate-type=lib", "--emit=obj", "-O", "-o", "o", "-", input=source)
        info = dict(source=sha(source), object=sha(Path(d, "o").read_bytes()),
                    relocations=run("readelf", "-Wr", "o").decode())
        images = []
        for layout in layouts:
            run(lld, "-flavor", "gnu", "-shared", "-Bsymbolic", "-o", "lib.so", "o",
                *(f"--section-start={k}={v:#x}" for k, v in layout.items()))
            b = Path(d, "lib.so").read_bytes()
            h = sections(b)
            assert all(h[k][0] == v for k, v in layout.items())
            images.append({k: b[h[k][1]:h[k][1]+h[k][2]] for k in [*layout, ".rela.dyn"]})
        return info, images


class Comparison:
    def __init__(self):
        if not __debug__:
            raise RuntimeError("Replay requires assertions")
        self.node = Path("artifacts/node/115/hl-node").read_bytes()
        assert sha(self.node) == SHA
        self.h = sections(self.node)
        va, off, n = self.h[".rela.dyn"]
        self.relative = {a: (va+24*i, v) for i, (a, t, v) in enumerate(
            struct.iter_unpack("<QQq", self.node[off:off+n])) if t == 8}
        self.data = bytearray()
        self.windows = []
        self.traces = []

    def read(self, section, va, n):
        start, off, size = self.h[section]
        assert start <= va and va+n <= start+size
        return self.node[off+va-start:off+va-start+n]

    def inputs(self):
        rows = {r[0]: r for r in (line.split() for line in
                Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:])}
        def prior(directory):
            result = json.loads((HERE.parent/directory/"records.json").read_text(encoding="utf-8"))
            assert result["node115"] == SHA
            return result
        for w, s in zip(prior("chrono-ordinal")["windows"],
                        prior("chrono-month-slices")["comparisons"], strict=True):
            a, end, fde = w["fde"]
            assert rows[a][1:5] == [end, "14641", ".text", fde]
            assert s["site"] == w["sites"][0]["va"]
            names, desc, _ = [r["address"] for r in s["windows"]]
            assert self.relative[desc][1] == names
            yield w, names, desc

    def compare(self, section, addr, data):
        n = len(data)
        raw = self.read(section, addr, n)
        assert data == raw, (section, hex(addr), n)
        for i in (0, n-1):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert bad != data
        for w in self.windows:
            if addr == w["address"] and n == w["size"]:
                assert w["target_body_sha256"] == sha(data)
                return
            assert addr+n <= w["address"] or w["address"]+w["size"] <= addr
        self.windows.append(dict(address=addr, section=section, size=n,
                                 offset=len(self.data), target_body_sha256=sha(raw)))
        self.data.extend(data)

    def finish(self, directory, info, wrong):
        (directory/"linked.hex").write_text(self.data.hex()+"\n", encoding="utf-8")
        print(json.dumps(dict(node115=SHA, builds=2, **info, traces=self.traces,
                              windows=self.windows, unique_bytes=len(self.data),
                              rejected_flips=2*len(self.windows), wrong_rela=wrong.hex()), indent=2))


def main():
    c = Comparison()
    layouts = []
    for w, names, short in c.inputs():
        site = int(w["sites"][1]["va"], 16)
        block = c.read(".text", site-11, 101)
        assert block[:7].hex() == "3ddc0200000f87"
        b = block[11:]
        assert b[:3].hex() == "488d0d" and site+7+struct.unpack_from("<i", b, 3)[0] == w["address"]
        assert b[7:20].hex() == "0fb60c0801c189c8c1e8060f84"
        assert b[24:34].hex() == "ffc881f93f0300000f87"
        assert b[38:45].hex() == "48c1e004488d0d"
        assert b[49:58].hex() == "4c8b3408488b5c0808"
        desc = site+49+struct.unpack_from("<i", b, 45)[0]
        assert desc == short+264
        layout = {".long": desc, ".pool": names+66, ".may": names+12,
                  ".feb": 0x458fb0, ".jun": 0x459f24, ".jul": 0x45a040,
                  ".nov": 0x4593d8, ".dec": 0x4599f0}
        layouts.append(layout)
        c.traces.append(dict(fde=w["fde"], start=hex(site-11), code=block.hex(), layout=layout))
    assert len(layouts) == 6
    layouts.append({**layouts[0], ".pool": layouts[1][".pool"]})
    info, images = build(MONTHS, layouts)
    assert (info, images) == build(MONTHS, layouts)
    for layout, image in zip(layouts[:-1], images[:-1], strict=True):
        for k, addr in layout.items():
            if k == ".may":  # already included in the short-month packet
                assert c.read(".rodata", addr, 3) == image[k]
                continue
            c.compare(".data.rel.ro" if k == ".long" else ".rodata", addr, image[k])
        rela = image[".rela.dyn"]
        assert len(rela) == 288
        c.compare(".rela.dyn", c.relative[layout[".long"]][0], rela)
    wrong = images[-1]
    assert all(wrong[k] == images[0][k] for k in layouts[0])
    assert [i for i in range(12) if wrong[".rela.dyn"][24*i:24*i+24] !=
            images[0][".rela.dyn"][24*i:24*i+24]] == [0, 2, 3, 7, 8, 9]
    c.finish(HERE, info, wrong[".rela.dyn"])


if __name__ == "__main__":
    main()
