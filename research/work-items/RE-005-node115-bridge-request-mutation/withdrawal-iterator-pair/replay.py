"""RE-005 #3917. Compile only, compare full sections, never load the target."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

if not __debug__:
    raise SystemExit("assertions required")

d = Path(__file__).resolve().parent
src = d.parent / "withdrawal-into-kv"
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = sha(image)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest)


def run(*args, cwd=None):
    return subprocess.check_output(args, text=True, cwd=cwd)


def unique(lines, token):
    line, = [x for x in lines.splitlines() if token in x]
    print(line.rstrip())
    return line


print(run("rustc", "+1.95.0", "-Vv"))
print(run("readelf", "--version").splitlines()[0])
sections = run("readelf", "-WS", node)
for marker in [".text             PROGBITS        0000000001419300 1418300",
               ".rodata           PROGBITS        0000000000430400 430400",
               ".data.rel.ro      PROGBITS        00000000063f3c20 63f1c20",
               ".got              PROGBITS        00000000064df458 64dd458"]:
    unique(sections, marker)
frames = run("readelf", "-wf", node)
relative = {}
for line in run("readelf", "-Wr", node).splitlines():
    if "R_X86_64_RELATIVE " in line:
        fields = line.split()
        relative[int(fields[0], 16)] = int(fields[-1], 16)
unwrap = "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed"
slot, = [a for a, v in relative.items() if v == 0x1680c10 and 0x64df458 <= a < 0x64ee158]
assert slot == 0x64df830
print(hex(slot), hex(relative[slot]))
windows = json.loads(Path("research/byte-windows.json").read_bytes())["windows"]
cases = [("wide", 0x37c6450, 316, 0x368a1ef, 0x35c1c20, 202),
         ("narrow", 0x37c9b00, 276, 0x3689b48, 0x35c1cf0, 162)]


def body(a, n):
    unique(frames, f"pc={a:016x}..{a+n:016x}")
    return image[a-4096:a-4096+n]


core, = [w for w in windows if w["start"] == relative[slot]]
assert unwrap in core["label"]
assert sha(body(core["start"], core["end"]-core["start"])) == core["target_body_sha256"]
kv = bytes.fromhex((src / "compiler.hex").read_text(encoding="utf-8"))
assert len(kv) == 19
kv_va = 0x34affe0
assert sha(body(kv_va, 19)) == json.loads((src / "record.json").read_text(encoding="utf-8"))["target_body_sha256"]


def compile_pair(tmp):
    def cmd(*args):
        return run(*args, cwd=tmp)

    cmd("rustc", "+1.95.0", "-O", "--crate-name", "hard_quorum_policy",
        "--crate-type", "rlib", src / "policy.rs")
    cmd("rustc", "+1.95.0", "--edition", "2021", "--extern",
        "hard_quorum_policy=libhard_quorum_policy.rlib", "--crate-type", "lib",
        "-O", "-Ccodegen-units=2", "--emit=obj", src / "probe.rs")
    helpers, obj = sorted(Path(tmp).glob("*.rcgu.o"))
    rel = cmd("readelf", "-Wr", obj)
    symbols = cmd("readelf", "-Ws", obj)
    fdes = cmd("readelf", "-wf", obj)

    def extract(section, file=obj):
        cmd("objcopy", "-O", "binary", "-j", section, file, "dump")
        return (Path(tmp) / "dump").read_bytes()

    def rows(section):
        block = rel.split(repr(".rela" + section))[1].split("\n\n")[0]
        return [line.split() for line in block.splitlines() if "R_X86_64" in line]

    path = extract(".rodata.str1.1")
    assert path.endswith(b"/btree/navigate.rs\0") and image.count(path) == 1
    file_va = image.index(path)
    assert file_va == 0x43a956
    print(hex(file_va), path)
    result = []
    for name, start, size, caller, edge, edge_size in cases:
        symbol = unique(symbols, " " + name).split()
        assert int(symbol[1], 16) == 0 and int(symbol[2]) == size
        unique(fdes, f"pc=0000000000000000..{size:016x}")
        raw = extract(".text." + name)
        assert len(raw) == size
        entries = rows(".text." + name)
        assert [r[2] for r in entries] == ["R_X86_64_" + k for k in
            ("PC32", "GOTPCREL", "PLT32", "PLT32", "PC32", "GOTPCREL")]
        assert entries[1][4] == entries[5][4] == unwrap
        assert "14next_leaf_edge" in entries[2][4] and "7into_kv" in entries[3][4]
        assert extract(".text." + entries[2][4], helpers) == body(edge, edge_size)
        helper_symbols = cmd("readelf", "-Ws", helpers)
        alias = unique(helper_symbols, " " + entries[3][4]).split()
        assert alias[1:4] == ["0000000000000000", "19", "FUNC"]
        section = unique(helper_symbols, " .text.unlikely.").split()
        assert section[6] == alias[6] and extract(section[7], helpers) == kv
        destinations = []
        for i in (0, 4):
            loc = entries[i][4]
            ptr, = rows(loc)
            assert int(ptr[0], 16) == 0 and ptr[2:] == [
                "R_X86_64_64", "0000000000000000", ".rodata.str1.1", "+", "0"]
            data = extract(loc)
            assert len(data) == 24 and struct.unpack("<QQII", data)[:2] == (0, len(path)-1)
            candidates = [a for a, v in relative.items() if v == file_va
                   and 0x63f3c20 <= a < 0x64df248 and image[a-8192:a-8192+24] == data]
            va = 0x646aa60 if i == 0 else 0x646ebd8
            print("equivalent locations", list(map(hex, candidates)))
            assert va in candidates
            print(name, hex(va), data.hex(), struct.unpack("<QQII", data))
            destinations.extend([va, slot])
        destinations[2:2] = [edge, kv_va]
        fixes = []
        for r, va in zip(entries, destinations, strict=True):
            print(*r, hex(va))
            assert r[5:] == ["-", "4"]
            fixes.append(dict(offset=int(r[0], 16), kind=r[2], symbol=r[4],
                              destination=va, addend=-4))
        result.append((raw, fixes))
    return result


def place(raw, start, fixes, wrong=None):
    out = bytearray(raw)
    for j, fix in enumerate(fixes):
        off = fix["offset"]
        assert out[off:off+4] == bytes(4)
        delta = fix["destination"] + (j == wrong) + fix["addend"] - start - off
        struct.pack_into("<i", out, off, delta)
    return out


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    builds = compile_pair(a)
    assert builds == compile_pair(b)
records = []
combined = b""
for (name, start, size, caller, edge, edge_size), (raw, fixes) in zip(cases, builds, strict=True):
    target = body(start, size)
    call = image[caller-4096:caller-4096+5]
    assert call[0] == 232 and caller + 5 + struct.unpack("<i", call[1:])[0] == start
    print(hex(caller), call.hex(), hex(start))
    assert place(raw, start, fixes) == target
    for j in range(6):
        assert place(raw, start, fixes, j) != target
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert bad != raw and bad != target
        if raw[i] == target[i]:
            assert place(bad, start, fixes) != target
    equal = sum(x == y for x, y in zip(raw, target))
    assert equal == size - 24
    print(name, raw.hex(), target.hex(), equal, size, "rejected", equal + 6)
    records.append(dict(target_sha256=digest, start=start, end=start+size, size=size,
        offset=len(combined), source="compiler.hex", label="BTreeMap::Iter::next NoVoter " + name,
        dependency="rust-alloc", component="bridge", source_sha256=sha(raw),
        target_body_sha256=sha(target), raw_equal=equal, placed_equal=size,
        caller=caller, relocations=fixes, rejected=equal+6,
        inputs={p: sha((src / p).read_bytes()) for p in ("probe.rs", "policy.rs")}))
    combined += raw
(d / "compiler.hex").write_text(combined.hex() + "\n", encoding="utf-8")
(d / "records.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
