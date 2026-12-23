"""Follow the nonce find panic calls through both complete panic FDEs."""
import tempfile
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import replay as r


def inspect(elf, target, fdes):
    parent = r.entry.analyse(elf, target, fdes)
    find = parent["helpers"]["0x3ee6e80"]["compiled_start"]
    calls = {}
    for off, kind, add, name, sym, size in r.fields(elf, find, 300):
        if kind != 9:
            continue
        slot = r.entry.dest(target.read(0x3ee6e80, 300), 0x3ee6e80, off)
        endpoint = target.relative(slot)
        assert elf.relative(r.entry.dest(elf.read(find, 300), find, off)) == sym
        assert calls.setdefault(endpoint, (sym, size)) == (sym, size)
        print("find", off, hex(slot), hex(endpoint), hex(sym))
    assert set(calls) == {0x1680cbf, 0x1681da0}
    assert parent["helpers"]["0x1680cbf"]["compiled_start"] == calls[0x1680cbf][0]
    for va in (0x1680cbf, 0x1681da0, 0x1680e80, 0x1689420):
        start, size = calls[va]
        assert fdes[va]["end"] == va + size
        left, right = elf.read(start, size), target.read(va, size)
        print(hex(va), size, left.hex(), right.hex())
        sites = {61:{32,51,57}, 25:{10,21}, 44:{40}, 266:{20,255}}[size]
        mask = set()
        refs = []
        for off, kind, add, name, sym, length in r.fields(elf, start, size):
            sites.remove(off)
            a = r.entry.dest(left, start, off)
            b = r.entry.dest(right, va, off)
            refs.append((off, a, b))
            mask.update(range(off, off+4))
            print(off, kind, add, hex(a), hex(b), end=" ")
            if off in (10,20,51):
                assert kind == 2 and a == sym + add + 4
                count = {10:28,20:200,51:55}[off]
                if off == 10:
                    assert left[14:19] == right[14:19] == bytes.fromhex("be39000000")
                else:
                    assert length == count
                data = target.read(b, count)
                assert elf.read(a, count) == data
                if off == 20:
                    assert data == b"".join(b"%02d" % i for i in range(100))
                for j in range(count):
                    changed = data[:j] + bytes([data[j]^1]) + data[j+1:]
                    assert elf.read(a, count) != changed
                print(data.hex(), "data mutations rejected", count)
            else:
                endpoint, label = {32:(0x1689420,"Display3fmt"), 21:(0x1680e80,"panic_fmt"),
                                   57:(0x1680e80,"panic_fmt"), 40:(0x5c826c0,"rust_begin_unwind"),
                                   255:(0x167e9d0,"pad_integral")}[off]
                assert label in name
                assert calls.setdefault(endpoint, (sym,length)) == (sym,length)
                assert kind == 9 and add == -4
                assert elf.relative(a) == sym and target.relative(b) == endpoint
                assert length == fdes[endpoint]["end"] - endpoint
                print(name, hex(sym), hex(endpoint), length)
        assert not sites
        diff = {i for i in range(size) if left[i] != right[i]}
        assert diff <= mask
        print("raw", size-len(diff), "unmasked", size-len(mask), sorted(diff))

        def matches(x, y):
            return (all(x[i] == y[i] for i in range(size) if i not in mask)
                    and all(r.entry.dest(x,start,i) == a and r.entry.dest(y,va,i) == b
                            for i,a,b in refs))

        assert matches(left,right)
        for i in range(size):
            def flip(data):
                return data[:i] + bytes([data[i]^1]) + data[i+1:]
            assert not matches(flip(left),right)
            assert not matches(left,flip(right))
        print("mutations rejected", 2*size)


def pair(one, two):
    import contextlib
    import io
    target, fdes = r.target_data()
    reports = []
    for elf in (one, two):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            r.check(elf, target, fdes)
            inspect(elf, target, fdes)
        reports.append(out.getvalue())
    assert reports[0] == reports[1]
    print("two matching builds")
    print(reports[0], end="")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        pair(r.build(Path(tmp)/"one"), r.build(Path(tmp)/"two"))
