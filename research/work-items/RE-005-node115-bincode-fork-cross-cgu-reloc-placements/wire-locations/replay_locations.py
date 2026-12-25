"""Static Rust Location and relocation comparison for the eight-reader PIE."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "wire-record-link"))
import compare_wire as w
from compare_wire import c, section, original

SITES = [
    (0x2cd7f92, ".unwrap", 0x644f218, 0x437b43, "impls.rs", 499, 20),
    (0x2cd7f9f, ".refund", 0x644f3a0, 0x434850, "decoder.rs", 93, 13),
]


def sources(out):
    # Reproduce diagnostic coordinates as controlled build inputs.
    src = (w.HERE / "wire.rs").read_text()
    de = out / "z_forks/bincode-fork/src/de"
    de.mkdir(parents=True)
    start = src.index("#[inline(never)]")
    end = src.index("impl Signature")
    body = src[start:end].replace("d.bytes_read -= 8;", "refund(d);").replace(
        "    collect_into_array(&mut words).unwrap()",
        "    let values = collect_into_array(&mut words);\n            values.unwrap()")
    (de / "impls.rs").write_text("\n" * (498 - body[:body.index("values.unwrap")].count("\n")) + body)
    (de / "decoder.rs").write_text("\n" * 90 + """#[inline(always)]
fn refund(d: Dec<SliceReader<'_>>) {
            d.bytes_read -= 8;
}
""")
    (out / "wire.rs").write_text(src[:start] + """include!("z_forks/bincode-fork/src/de/decoder.rs");
include!("z_forks/bincode-fork/src/de/impls.rs");
""" + src[end:])
    (out / "cuts.rs").write_bytes((w.HERE / "cuts.rs").read_bytes())


def compile_pair(out):
    c.compile_object(out)
    sources(out)
    for src, mode, name in [(w.HERE.parent / "u64-reader-links/scalar.rs", "pic", "word"),
                            ("wire.rs", "pie", "wire")]:
        subprocess.run(c.FLAGS + ["--crate-name=wire", "--extern", "bincode_fork=libbincode_fork.rlib",
                       "-Crelocation-model=" + mode, "--emit=obj", src, "-o", name + ".o"],
                       check=True, cwd=out)


def link(out, std, base):
    layout = (w.HERE / "wire.ld").read_text().replace("Lanon.*.2", "Lanon.*.3")
    layout = layout.replace(" .tf ", f" .paths {base:#x} : {{ wire.o(.rodata.str1.1) }}\n .tf ")
    (out / "map.ld").write_text(layout)
    subprocess.run([c.LLD, "-flavor", "gnu", "-pie", "-e", "0", "--gc-sections", "--no-relax",
                    "--allow-multiple-definition", "-T", "map.ld", "-o", "graph",
                    "word.o", "wire.o", std], check=True, cwd=out)
    return (out / "graph").read_bytes()


def compare(target, ends, graph):
    for name, (a, n) in w.RANGES.items():
        start, code = section(graph, name)
        assert start == a and len(code) == n and ends[a] == a + n
        want = original(target, a, n)
        diff = [i for i in range(n) if code[i] != want[i]]
        print(name, hex(a), n, code.hex(), want.hex(), diff)
        assert diff == w.GAPS.get(name, [])
    matches = []
    for ins, name, addr, path, file, line, col in SITES:
        lea = original(target, ins, 7)
        assert lea[:3] == bytes.fromhex("488d3d") and ins + 7 + int.from_bytes(lea[3:], "little", signed=True) == addr
        assert original(graph, ins, 7) == lea
        a, data = section(graph, name)
        want = original(target, addr, 24)
        expected = ("z_forks/bincode-fork/src/de/" + file).encode()
        assert a == addr and data == want == c.struct.pack("<QQII", 0, len(expected), line, col)
        kind, dest = c.rows(graph, a, a+8)[a]
        assert kind == 8 and c.rows(target, a, a+8) == {a: (8, path)}
        string = original(graph, dest, len(expected)+1)
        assert string == original(target, path, len(expected)+1) == expected + b"\0"
        print(hex(ins), lea.hex(), name, hex(a), data.hex(), want.hex(), "RELATIVE",
              hex(dest), hex(path), string.hex())
        if dest == path:
            matches.append(name)
        for i in (8, 16, 20):
            bad = bytearray(data)
            bad[i] ^= 1
            assert bad != want
        assert original(target, path+1, len(expected)) != expected
        print("rejected length, line, column flips and shifted target path", name)
    return matches


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    target = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(target) == c.SHA
    print(c.SHA, sys.version.split()[0], c.capstone.__version__)
    for cmd in [c.RUST + ["-Vv"], [c.LLD, "-flavor", "gnu", "--version"]]:
        print(subprocess.check_output(cmd, text=True).strip())
    lib = Path(subprocess.check_output(c.RUST + ["--print", "target-libdir"], text=True).strip())
    std, = lib.glob("libstd-*.so")
    print(std.name, c.sha(std.read_bytes()))
    ends = {r["start"]: r["end"] for r in c.fde_extents(target)[1]}
    with tempfile.TemporaryDirectory(dir=c.ROOT / "work") as tmp:
        for i in range(2):
            out = Path(tmp) / str(i)
            out.mkdir()
            compile_pair(out)
            graphs = [link(out, std, base) for base in (0x434850, 0x437b43-39)]
            hashes = [c.sha((out / f).read_bytes()) for f in ("wire.o", "word.o")] + list(map(c.sha, graphs))
            print(i, hashes)
            if not i:
                first = hashes
            assert hashes == first
        for graph, site in zip(graphs, [".refund", ".unwrap"]):
            matches = compare(target, ends, graph)
            print("exact path relocation", matches)
            assert matches == [site]
        subprocess.run(c.RUST + ["--edition=2021", "--test", "-O", "-Coverflow-checks=yes",
                       "--extern", "bincode_fork=libbincode_fork.rlib", "cuts.rs",
                       "-o", "cuts"], cwd=out, check=True)
        print(subprocess.check_output(["./cuts"], cwd=out, text=True).split("; finished in")[0].strip())


if __name__ == "__main__":
    main()
