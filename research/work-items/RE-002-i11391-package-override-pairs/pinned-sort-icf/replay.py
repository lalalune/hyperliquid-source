"""RE-002 #11391. Compare native sort groups without forcing placement."""
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import runpy

base = Path("research/work-items/RE-002-i11391-package-override-pairs/pinned-pair-sort")
parent = runpy.run_path(str(base / "replay.py"))
rows, names, calls, digest = (parent[k] for k in ("ROWS", "NAMES", "calls", "digest"))
sizes = (413, 213, 680)


def run(*args):
    return check_output(args, text=True).strip()


def get_text(path):
    fields = next(line.split() for line in run("readelf", "-SW", path).splitlines()
                  if " .text " in line)
    i = fields.index(".text")
    va, off, n = (int(x, 16) for x in fields[i+2:i+5])
    b = path.read_bytes()
    print(path.name, digest(b), "text", hex(va), hex(off), n)
    return va, b[off:off+n]


def bodies(text, group):
    start, buf = text
    result = []
    for addr, n in zip(group, sizes, strict=True):
        assert start <= addr <= start + len(buf) - n
        result.append(buf[addr-start:addr-start+n])
    heap, _, loop = group
    assert list(calls(result[2], loop)) == [loop, heap, heap]
    return result


def main(tmp):
    if not __debug__:
        raise RuntimeError("Assertions required")
    lld = Path(run("rustc", "--print", "sysroot")) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld"
    for tool in ("python3", "g++", "nm", "readelf", "rustc", lld, "ld.gold"):
        print(run(tool, "--version").splitlines()[0])
    node = Path("artifacts/node/115/hl-node")
    assert digest(node.read_bytes()) == parent["SHA"]
    target = get_text(node)
    frames = {}
    for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
        a, end, _, sec, fde, *_ = line.split()
        if sec == ".text":
            frames[int(a, 16)] = int(end, 16), fde
    assert len(set(sum(rows, ()))) == 27
    expected = []
    for group in rows:
        data = bodies(target, group)
        expected.append(data)
        for a, b in zip(group, data):
            end, fde = frames[a]
            assert end == a + len(b)
            print("target", hex(a), hex(end), fde, digest(b))
        print("edges", *(data[2][i:i+5].hex() for i in (489, 573, 639)))
    src = base / "probe.cc"
    print(src.name, digest(src.read_bytes()))
    objects = []
    for i in range(9):
        obj = tmp / f"{i}.o"
        run("g++", "-std=c++17", "-fPIC", "-ffunction-sections", "-O3",
            f"-Dreorder=reorder{i}", "-c", src, "-o", obj)
        print(obj.name, digest(obj.read_bytes()))
        objects.append(obj)
    for linker in (lld, "ld.gold"):
        for mode in ("none", "safe", "all"):
            out = tmp / f"{Path(linker).name}-{mode}.so"
            run(linker, "-shared", "--icf=" + mode, *objects, "-o", out)
            text = get_text(out)
            symbols = run("nm", "-S", out).splitlines()
            families = []
            for name, size in zip(names, sizes):
                entries = set()
                for line in symbols:
                    if "__" + name in line:
                        a, n, kind, _ = line.split()
                        assert kind == "t" and int(n, 16) == size
                        entries.add(int(a, 16))
                families.append(sorted(entries))
            count = 1 if mode == "all" or (mode == "safe" and linker == "ld.gold") else 9
            assert all(len(x) == count for x in families)
            scores = [0, 0, 0]
            reference = None
            for i, group in enumerate(zip(*families, strict=True)):
                data = bodies(text, group)
                print("linked", *(hex(a) for a in group), *(digest(b) for b in data))
                if i == 0:
                    reference = data
                    print("sample", *(b.hex() for b in data))
                assert data == reference
                delta = [k for k, (x, y) in enumerate(zip(data[2], expected[i][2])) if x != y]
                assert set(delta) <= set(range(574, 578)) | set(range(640, 644))
                print("loop diff offsets", hex(rows[i][2]), delta)
                for j, b in enumerate(data):
                    scores[j] += b == expected[i][j]
                damaged = bytearray(data[2])
                damaged[0x23e] ^= 1
                assert list(calls(damaged, group[2])) != [group[2], group[0], group[0]]
                assert all(damaged != e[2] and data[2][:-1] != e[2] for e in expected)
            matches = [hex(row[2]) for row, e in zip(rows, expected) if data == e]
            assert scores == [count, count, 3 if count == 9 else 0], scores
            print("distinct", count, "per family, ordered raw", scores,
                  "linked triple identical at", *matches, "flip/truncation rejected", count)


if __name__ == "__main__":
    with TemporaryDirectory(dir="work") as d:
        main(Path(d))
