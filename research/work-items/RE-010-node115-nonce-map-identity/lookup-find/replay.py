"""RE-010 #3914. Compare the actual find callee selected by Tracker::lookup."""
import struct

if not __debug__:
    raise RuntimeError("assertions required")
import sys
from pathlib import Path
import tempfile

root = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(root / "research/work-items/RE-001-node115-l1shared-low-nonce-entry"))
import verify as entry

def build(folder):
    # Preserve the versioned hashbrown basename when mapping the vendor root.
    import os
    import subprocess
    home = folder / "cargo"
    home.mkdir(parents=True)
    flags = [f"--remap-path-prefix={entry.VENDOR}/indexmap-2.7.1={entry.PREFIX}/indexmap",
             f"--remap-path-prefix={entry.VENDOR}/hashbrown-0.15.2={entry.PREFIX}/hashbrown-0.15.2"]
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(folder / "out"),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    subprocess.run(entry.lookup.CARGO, cwd=entry.BASE / "probe", env=env, check=True,
                   capture_output=True)
    return entry.Elf((folder / "out/release/nonce_lookup").read_bytes())


def fields(elf, start, size):
    names = elf.table(".strtab")
    syms = list(struct.iter_unpack("<IBBHQQ", elf.table(".symtab")))
    for a, info, add in struct.iter_unpack("<QQq", elf.table(".rela.text")):
        if start <= a < start + size:
            n, _, _, _, value, length = syms[info >> 32]
            yield a-start, info & 0xffffffff, add, names[n:names.index(0,n)].decode(), value, length

def location(elf, address):
    count, line, col = struct.unpack("<QII", elf.read(address+8,16))
    return elf.read(elf.relative(address),count), line, col

def check(elf, target, fdes):
    parent = entry.analyse(elf, target, fdes)
    first = parent["compiled_start"]
    start = entry.dest(elf.read(first,313), first,111)
    va = 0x3ee6e80
    assert target.relative(0x64e7ee8) == entry.START
    assert start == parent["helpers"][hex(va)]["compiled_start"]
    assert fdes[va]["end"] == va+300
    left, right = elf.read(start,300), target.read(va,300)
    print("linked .text", entry.digest(elf.table(".text")))
    print("lookup/find",hex(first),hex(start),hex(entry.START),hex(va))
    print("compiled",left.hex())
    print("target",right.hex())
    expected = {226:0x647a958,232:0x64df520,261:0x647a970,267:0x64df520,
                274:0x647a850,283:0x64df620,290:0x647a940,296:0x64df520}
    sites = []
    mask = set()
    assert fdes[entry.START]["end"] == entry.START + 313
    assert parent["helpers"][hex(va)]["compiled_size"] == 300
    print("caller +111", elf.read(first+110,5).hex(),target.read(entry.START+110,5).hex())
    for off, kind, add, name, sym, length in fields(elf,start,300):
        a,b = entry.dest(left,start,off),entry.dest(right,va,off)
        assert b == expected.pop(off) and add == -4
        assert kind == (2 if off in (226,261,274,290) else 9)
        sites.append((off,a,b))
        mask.update(range(off,off+4))
        print(off,kind,add,hex(a),hex(b),end=" ")
        if kind == 2:
            assert sym == a and length == 24
            path,line,col = location(elf,a)
            assert (path,line,col) == location(target,b)
            print("Location",path.decode(),len(path),line,col)
        else:
            assert kind == 9 and elf.relative(a) == sym
            dest = target.relative(b)
            assert dest == (0x1680cbf if off == 283 else 0x1681da0)
            assert ("panic_bounds_check" if off == 283 else "panic_const_add_overflow") in name
            assert fdes[dest]["end"] == dest + length
            print(name.split("17h")[0],hex(sym),hex(dest),length,fdes[dest]["end"]-dest)
    assert not expected
    diff = {i for i in range(300) if left[i]!=right[i]}
    def matches(x,y):
        return (len(x) == len(y) == 300 and
                all(x[i] == y[i] for i in range(300) if i not in mask) and
                all(entry.dest(x,start,o) == a and entry.dest(y,va,o) == b
                    for o,a,b in sites))

    assert matches(left,right) and len(mask) == 32
    for i in range(300):
        def flip(data):
            return data[:i] + bytes([data[i]^1]) + data[i+1:]
        assert not matches(flip(left),right)
        assert not matches(left,flip(right))
    print("rejected 600 single-byte mutations including 64 displacement mutations")
    print("raw",300-len(diff),"unmasked",300-len(mask),"differences",sorted(diff))

def target_data():
    data = (root/"artifacts/node/115/hl-node").read_bytes()
    assert entry.digest(data) == entry.lookup.sweep.SHA
    print("RE-010 #3914",entry.digest(data))
    target = entry.Elf(data)
    return target,{r["start"]:r for r in entry.lookup.sweep.eh_frame_records(data,target.secs)[1]}


def compare_pair(one, two):
    import contextlib
    import io
    target, fdes = target_data()
    reports = []
    for elf in (one, two):
        report = io.StringIO()
        with contextlib.redirect_stdout(report):
            check(elf, target, fdes)
        reports.append(report.getvalue())
    assert reports[0] == reports[1]
    print("two matching builds")
    print(reports[0], end="")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=root/"work") as tmp:
        compare_pair(build(Path(tmp)/"one"), build(Path(tmp)/"two"))
