"""Static comparison of six short-month descriptor arrays."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = b"""
#![no_std]
#[link_section=".months"]
static NAMES:[u8;36]=*b"JanFebMarAprMayJunJulAugSepOctNovDec";
#[used]
#[link_section=".slices"]
static SHORT:[&[u8];12]={
    let mut slices:[&[u8];12]=[&[];12];
    let mut i=0;
    while i<12 {
        slices[i] = NAMES.split_at(i*3).1.split_at(3).0;
        i+=1;
    }
    slices
};
"""


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sections(b):
    base = struct.unpack_from("<Q", b, 40)[0]
    count, names = struct.unpack_from("<HH", b, 60)
    headers = [struct.unpack_from("<IIQQQQ", b, base+i*64) for i in range(count)]
    strings = headers[names][4]
    return {b[strings+n:strings+n+128].split(b"\0", 1)[0].decode(): (va, off, size)
            for n, _, _, va, off, size in headers}


def link(lld, arrays):
    with tempfile.TemporaryDirectory(dir="work") as d:
        def run(*args, **kw):
            return subprocess.check_output(args, cwd=d, **kw)
        run("rustc", "--crate-type=lib", "--emit=obj", "-O", "-o", "month.o", "-", input=SOURCE)
        result = [run("readelf", "-Wr", "month.o").decode(), sha(Path(d, "month.o").read_bytes())]
        for descriptors, names in arrays:
            run(lld, "-flavor", "gnu", "-shared", "-Bsymbolic",
                f"--section-start=.slices={descriptors:#x}", f"--section-start=.months={names:#x}",
                "-o", "month.so", "month.o")
            image = Path(d, "month.so").read_bytes()
            h = sections(image)
            assert h[".slices"][0] == descriptors and h[".months"][0] == names
            result.append(tuple(image[o:o+n] for _, o, n in
                                (h[".months"], h[".slices"], h[".rela.dyn"])))
        return result


def main():
    assert __debug__
    node = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(node) == SHA
    h = sections(node)

    def read(section, va, count):
        base, offset, size = h[section]
        assert base <= va and va+count <= base+size
        return node[offset+va-base:offset+va-base+count]

    base, off, size = h[".rela.dyn"]
    entries = {a: (base+24*j, v) for j, (a, kind, v) in
               enumerate(struct.iter_unpack("<QQq", node[off:off+size])) if kind == 8}
    prior = json.loads((HERE.parent/"chrono-ordinal/records.json").read_text(encoding="utf-8"))
    assert prior["node115"] == SHA
    arrays, traces = [], []
    for w in prior["windows"]:
        site = int(w["sites"][0]["va"], 16)
        block = read(".text", site, 53)
        assert block[:3] == block[42:45] == bytes.fromhex("488d0d")
        assert site+7+struct.unpack_from("<i", block, 3)[0] == w["address"]
        assert block[38:42].hex() == "48c1e004" and block[49:].hex() == "488b1c08"
        desc = site+49+struct.unpack_from("<i", block, 45)[0]
        arrays.append((desc, entries[desc][1]))
        traces.append(dict(site=hex(site), code=block.hex()))
    assert len(set(arrays)) == len(arrays) == 6
    lld = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    lld /= "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    builds = link(lld, arrays)
    assert builds == link(lld, arrays)
    evidence = bytearray()
    for j, ((desc, names), parts) in enumerate(zip(arrays, builds[2:])):
        rela = entries[desc][0]
        ranges = []
        for (section, addr, n), data in zip(((".rodata", names, 36), (".data.rel.ro", desc, 192),
                                             (".rela.dyn", rela, 288)), parts):
            raw = read(section, addr, n)
            assert data == raw
            for pos in (0, n-1):
                damaged = bytearray(raw)
                damaged[pos] ^= 1
                assert damaged != data
            ranges.append(dict(section=section, address=addr, size=n, offset=len(evidence),
                               target_body_sha256=sha(raw)))
            evidence.extend(data)
        assert parts[2] == b"".join(struct.pack("<QQq", desc+16*i, 8, names+3*i) for i in range(12))
        assert parts[1] == builds[2+(j-1)%6][1] and parts[2] != builds[2+(j-1)%6][2]
        traces[j]["windows"] = ranges
    wrong = link(lld, [(arrays[0][0], arrays[1][1])])[2]
    assert wrong[:2] == builds[2][:2] and wrong[2] != builds[2][2]
    (HERE/"linked.hex").write_text(evidence.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=SHA, source=sha(SOURCE), obj=builds[1], static_relocations=builds[0],
                          comparisons=traces, flips_rejected=36, wrong_names_rela=wrong[2].hex()), indent=2))


if __name__ == "__main__":
    main()
