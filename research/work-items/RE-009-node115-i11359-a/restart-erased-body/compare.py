# SPDX-License-Identifier: MIT
"""Offline full-FDE comparison of the existing MIT boxed candidate."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
import sys
import tempfile

sys.path.insert(0, "tools")
from unwind_compare_115 import Image

src = Path("research/work-items/RE-009-i3923-abci-ownership-erased-owner/boxed.rs")
node = Path("artifacts/node/115/hl-node")
base = 0x3cf0200
slot = 0x64df4a0
resume = 0x63f0a50


def digest(data):
    return sha256(data).hexdigest()


def run(*args):
    return check_output(args).decode()


def build(folder, name, inline):
    obj = folder / (name + ".o")
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-Copt-level=3",
           "-Cpanic=unwind", "-Ccodegen-units=1", "--emit=obj"]
    if inline:
        cmd.append("-Cllvm-args=-inline-cold-callsite-threshold=1000")
    print(*cmd, src, "-o", obj.name)
    run(*cmd, src, "-o", obj)
    print(name, digest(obj.read_bytes()))
    return obj


def section(obj, key):
    out = obj.with_suffix(".bin")
    run("objcopy", "-O", "binary", "-j", key + ".release_owner", obj, out)
    data = out.read_bytes()
    print(obj.name, key, len(data), digest(data), data.hex())
    return data


def check(source, target, records, table, frame):
    assert len(source) == len(target) == frame["range"] == 135, "extent"
    assert records == [(72, "R_X86_64_GOTPCREL", "release", "-", "4"),
                       (123, "R_X86_64_GOTPCREL", "release", "-", "4"),
                       (131, "R_X86_64_PLT32", "_Unwind_Resume", "-", "4")], "records"
    skip = set()
    for pos, _, symbol, _, _ in records:
        assert source[pos:pos+4] == bytes(4), "placeholder"
        dest = base + pos + 4 + int.from_bytes(target[pos:pos+4], "little", signed=True)
        assert dest == (slot if symbol == "release" else resume), "binding"
        skip.update(range(pos, pos+4))
    assert all(x == y for i, (x, y) in enumerate(zip(source, target)) if i not in skip), "body"
    assert table == frame["lsda"], "LSDA"


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def audit():
    assert __debug__
    raw = node.read_bytes()
    assert digest(raw) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("RE-009 #115", digest(raw), src, digest(src.read_bytes()))
    print(run("rustc", "+1.95.0", "-vV").strip(), run("objcopy", "--version").splitlines()[0])
    frame = Image(raw).frame(base)
    print("VA FDE LSDA", *(hex(frame[k]) for k in ("start", "fde", "lsda_va")),
          frame["lsda"].hex(), frame["sites"])
    assert frame["sites"] == [(24, 5, 82, 0), (29, 106, 0, 0)]
    target = raw[base-4096:base-4096+frame["range"]]
    print("target", len(target), digest(target), target.hex())
    for va, op, dest in [(0x3c2f31b, b"\xe8", base), (resume, b"\xff\x25", 0x64ee178)]:
        code = raw[va-4096:va-4096+len(op)+4]
        assert code.startswith(op) and va+len(code)+int.from_bytes(code[-4:], "little", signed=True) == dest
        print(hex(va), code.hex(), hex(dest))
    bindings = [s.split() for s in run("readelf", "-Wr", node).splitlines()
                if s.startswith(("00000000064df4a0 ", "00000000064ee178 "))]
    print(bindings)
    assert [x[2:] for x in bindings] == [["R_X86_64_RELATIVE", "635de30"],
        ["R_X86_64_JUMP_SLOT", "0000000000000000", "_Unwind_Resume@GCC_3.0", "+", "0"]]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        old = section(build(folder, "default", False), ".text")
        assert len(old) == 104
        a, b = [build(folder, n, True) for n in ("first", "second")]
        assert a.read_bytes() == b.read_bytes()
        source = section(a, ".text")
        table = section(a, ".gcc_except_table")
        rel = run("readelf", "-Wr", a).split("'.rela.text.release_owner'", 1)[1].split("\n\n")[0]
        print(rel)
        records = [(int(x[0], 16), x[2], *x[4:]) for line in rel.splitlines()[2:] if (x := line.split())]
    check(source, target, records, table, frame)
    print("raw equal bytes", sum(x == y for x, y in zip(source, target)), "of 135; outside relocation fields 123/123")
    for i in range(135):
        try:
            check(source, flip(target, i), records, table, frame)
        except AssertionError as err:
            assert str(err) == ("binding" if i in (*range(72,76), *range(123,127), *range(131,135)) else "body")
        else:
            raise AssertionError(i)
    for expected, r, t in [("records", records[:-1], table), ("LSDA", records, flip(table, 6))]:
        try:
            check(source, target, r, t, frame)
        except AssertionError as err:
            assert str(err) == expected
        else:
            raise AssertionError(expected)
    print("rejected 135 single-byte changes, missing relocation and redirected LSDA pad")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    audit()
