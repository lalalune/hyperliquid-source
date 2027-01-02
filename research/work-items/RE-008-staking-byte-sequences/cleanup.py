"""RE-008 node 115 validator cleanup and its three direct tree helpers."""
import struct
import subprocess
import tempfile
from pathlib import Path

from census import ROOT, HERE, matches, rel, sha, state, unwind

START = 0x18a60e0
CALLS = {
    0x183a3b0: [0x183a788, 0x183a88e],
    0x1977170: [0x1978a39, 0x1979113],
    0x1b95190: [0x1b9648a, 0x1b9656a, 0x1b96a1f, 0x1b971ec, 0x1b97206, 0x1b9734d],
}
CALLEES = {0x246e590: "BTreeMap", 0x2447f90: "dying_next", 0x246e3a0: "BTreeSet"}
GOT = {
    0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64df4c0: ("panic_in_cleanup", 0x1680cab),
    0x64df830: ("unwrap_failed", 0x1680c10),
}


def build(folder, units):
    subprocess.run([
        "rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-Copt-level=3",
        f"-Ccodegen-units={units}", "-Csave-temps", "-Coverflow-checks=yes",
        "--out-dir", folder, str(HERE/"cleanup.rs"),
    ], check=True)
    roots = []
    for path in sorted(Path(folder).glob("*.rcgu.o")):
        obj = state.Obj(path)
        for fn in obj.funcs:
            if "CValidatorStakes" in fn[0] and "drop_in_place" in fn[0]:
                roots.append((obj, fn))
    root, = roots
    return root


def compare_cleanup(t, obj, fn, a, rows):
    name, b, fields, section, pos = fn
    end = t.fde[a]
    assert pos == 0 and len(b) == end-a
    raw = t.read(a, len(b))
    masks, refs = [], []
    for x, k, s, add in fields:
        assert k in (2, 4, 9) and add == -4 and b[x:x+4] == bytes(4)
        masks.append(dict(offset=x, kind=k, addend=add, width=4))
        dst = rel(t, a+x)
        label = s.name
        if k == 9:
            expected, target = GOT[dst]
            assert expected in label and t.rel[dst] == target and target in t.fde
        elif k == 2:
            assert dst in (0x642fba8, 0x642fc20)
            j = s["st_shndx"]
            assert s["st_value"] == 0 and obj.bytes(j)[8:] == t.read(dst+8, 16)
            kind, source, offset = obj.relocs[j][0]
            assert kind == 1 and offset == source["st_value"] == 0
            path = obj.bytes(source["st_shndx"]).removesuffix(b"\0")
            assert path.endswith(b"alloc/src/collections/btree/navigate.rs")
            assert len(path) == struct.unpack("<Q", t.read(dst+8, 8))[0]
            assert path == t.read(t.rel[dst], len(path))
            label = path.decode()
        elif label == "_Unwind_Resume":
            assert dst == 0x63f0a50 and t.read(dst, 2) == b"\xff\x25"
            assert rel(t, dst+2) == 0x64ee178
        else:
            assert b[x-1] == 0xe8 and s["st_value"] == 0
            child, = [f for f in obj.funcs if f[3] == s["st_shndx"]]
            label = child[0]
            assert CALLEES[dst] in label
            if dst in rows:
                assert rows[dst]["symbol"] == label
            else:
                compare_cleanup(t, obj, child, dst, rows)
        refs.append([x, hex(dst), hex(t.rel[dst]) if dst in t.rel else None, label])
    assert matches(b, raw, masks)
    assert not matches(b, t.read(a+1, len(b)), masks)
    assert not matches(b[:-1], raw, masks)
    assert not matches(bytes([b[0]^1])+b[1:], raw, masks)
    for mask in masks:
        assert not matches(b, raw, [m for m in masks if m != mask])
    eh = unwind(t, a, obj, section)
    same = sum(x == y for x, y in zip(b, raw))
    print(f"{a:#x}..{end:#x} raw={same}/{len(b)} fields={len(fields)} outside_diff=0 "
          f"CFI={len(eh['cfi'])//2} LSDA={len(eh['table'])//2}")
    rows[a] = dict(start=a, end=end, symbol=name, source_body_sha256=sha(b),
                   target_sha=sha(raw), raw_equal=same, unwind=eh, relocations=masks,
                   references=refs, source_hex=b.hex())


def cleanup(t):
    assert t.fde[START] == 0x18a61b8
    for parent, calls in CALLS.items():
        for call in calls:
            assert parent <= call <= t.fde[parent]-5
            assert t.read(call, 1) == b"\xe8" and rel(t, call+1) == START
    runs = []
    for units in (2, 2, 1):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            obj, fn = build(tmp, units)
            code = fn[1]
            if units == 1:
                masks = [dict(offset=x) for x, *_ in fn[2]]
                assert len(code) == 216 and not matches(code, t.read(START, 216), masks)
                print("single CGU rejected", sha(code))
                break
            rows = {}
            compare_cleanup(t, obj, fn, START, rows)
            assert rows.keys() == CALLEES.keys() | {START}
            runs.append(rows)
    assert runs[0] == runs[1]
    root = runs[0].pop(START)
    root.update(name="CValidatorStakes", calls={hex(a): list(map(hex, sites)) for a, sites in CALLS.items()},
                helpers=list(runs[0].values()))
    return root, bytes.fromhex(root.pop("source_hex"))
