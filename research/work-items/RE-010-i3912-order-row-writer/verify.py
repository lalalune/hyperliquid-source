#!/usr/bin/env python3
"""Node #115 order row writer 0x3be5030: bytes, destinations, callees, CFI and LSDA.

--check    compare bodies.bin / records.json with the pinned node (default)
--rebuild  build the probe twice offline, compare with the node and with bodies.bin, run source controls
--extract  as --rebuild, but write bodies.bin and records.json

The ELF, CFI and LSDA readers are those of RE-010-i3912-compact-order-decoder.
"""
import argparse, importlib.util, json, os, shutil, subprocess, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("order_verify", HERE.parent / "RE-010-i3912-compact-order-decoder/verify.py")
lib = importlib.util.module_from_spec(spec); spec.loader.exec_module(lib)
START, END = 0x3BE5030, 0x3BE5338
# part of the symbol the probe names -> destination in the node; the three functions also need an equal body
SLOTS = {"_rjem_malloc": 0x64DF480, "_rjem_sdallocx": 0x64DF4A0, "handle_error": 0x64DF498, "grow_one": 0x64DF688, "_Unwind_Resume": 0x63F0A50}
CALLEES = {"6concat": (0x3D9E820, 406), "do_reserve_and_handle": (0x43BD910, 142), "drop_in_place": (0x3D102E0, 69)}
ENCODE = "encode/src/lib.rs"
CONTROLS = [
    ("cloid bit in the same expression", ENCODE, "code << 2;\n    if cloid.is_some() {\n        flags |= 1 << 6;\n    }", "code << 2;\n    flags |= (cloid.is_some() as u8) << 6;"),
    ("price read after the asset", ENCODE, "    let px = row.px;\n", ""),
    ("another code for Ioc", "wire/src/lib.rs", "Tif::Ioc => 3", "Tif::Ioc => 4"),
]


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(src, tmp, tag):
    home = tmp / "home"; home.mkdir(exist_ok=True)
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_INCREMENTAL="0", RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "-q", "--release", "--offline", "--locked", "--manifest-path", str(src / "Cargo.toml"),
                    "-p", "app", "--bin", "app", "--target-dir", str(tmp / tag), "--", "-Csave-temps"], check=True, env=env)
    return [lib.Elf(p.read_bytes()) for p in sorted((tmp / tag / "release/deps").glob("app-*.rcgu.o.rcgu.o"))]


def writer(objs):
    return lib.find(objs, "6encode6encode", END - START)


def callee(objs, symbol, size):
    name = symbol.replace(".text.", "")
    for e in objs:
        if any(s[0] == name and s[1] == 2 and s[2] and s[4] == size for s in e.syms()):
            got = lib.object_function(e, name, size)
            if got:
                return got


def judge(node, objs, got):
    bad, fixed, frame = lib.compare(node, START, END, got); assert not bad and frame, (bad[:6], frame)
    dest, rows, checked = lib.destinations(node, START, END - START, got[1]), [], set()
    for r in got[1]:
        to, name = dest[r["offset"]], next(n for n in (*SLOTS, *CALLEES) if n in r["symbol"])
        if name in SLOTS:
            assert to == SLOTS[name], (r["symbol"], hex(to))
        else:
            at, size = CALLEES[name]; assert to == at, (r["symbol"], hex(to))
            body = callee(objs, r["symbol"], size); assert body, r["symbol"]
            assert not lib.compare(node, at, at + size, body)[0], name
            checked.add(name)
        rows.append(dict(offset=hex(r["offset"]), symbol=name, node=hex(to)))
    assert checked == set(CALLEES)
    rel = [dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"]) for r in got[1]]
    target = node.va(START, END - START)
    return dict(id="node115-i3912-order-row-writer-3be5030", start=START, end=END, length=END - START, source_offset=0, source_body_sha256=lib.sha(got[0]),
                target_body_sha256=lib.sha(target), fixed_bytes=fixed, raw_equal_bytes=sum(a == b for a, b in zip(got[0], target)),
                cfi=got[2][0], call_sites=got[2][1], relocations=rel, destinations=rows)


def rebuild(node, write):
    with tempfile.TemporaryDirectory(prefix="i3912-row-") as td:
        tmp = Path(td); shutil.copytree(HERE / "probe", tmp / "probe", ignore=shutil.ignore_patterns("target"))
        objs = build(tmp / "probe", tmp, "a"); got = writer(objs); assert got, "no body of the node's size"
        assert got[0] == writer(build(tmp / "probe", tmp, "b"))[0], "builds differ"
        rec = judge(node, objs, got)
        if write:
            (HERE / "bodies.bin").write_bytes(got[0])
            (HERE / "records.json").write_text(json.dumps(dict(target="node115", target_sha256=lib.SHA, records=[rec]), indent=1) + "\n")
        assert (HERE / "bodies.bin").read_bytes() == got[0] and json.loads((HERE / "records.json").read_text())["records"] == [rec]
        print(f"REBUILD: two equal builds; {START:#x} {rec['fixed_bytes']}/{rec['fixed_bytes']} fixed bytes, {len(got[1])} destinations, CFI and LSDA equal; "
              f"{len(CALLEES)} direct callees equal")
        for what, path, old, new in CONTROLS:
            src = tmp / "mut"; shutil.rmtree(src, ignore_errors=True); shutil.copytree(tmp / "probe", src)
            text = (src / path).read_text(); assert text.count(old) == 1, what
            text = text.replace(old, new)
            if not new:
                text = text.replace("    let sz = row.sz;\n", "    let sz = row.sz;\n" + old)
            (src / path).write_text(text)
            m = writer(build(src, tmp, "m")); bad = lib.compare(node, START, END, m)[0] if m else None
            assert m is None or bad, what
            print(f"  control: {what}: " + ("other size" if m is None else f"{len(bad)} bytes differ")); shutil.rmtree(tmp / "m")


def check(node):
    rec, = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_214_2134)["records"]
    src, dst, rel = (HERE / "bodies.bin").read_bytes(), node.va(START, END - START), rec["relocations"]
    assert lib.sha(src) == rec["source_body_sha256"] and lib.sha(dst) == rec["target_body_sha256"] and len(src) == END - START
    bad, fixed = lib.differ(src, dst, rel); assert not bad and fixed == rec["fixed_bytes"]
    assert {hex(o): hex(v) for o, v in lib.destinations(node, START, len(src), rel).items()} == {d["offset"]: d["node"] for d in rec["destinations"]}
    assert (rec["cfi"], rec["call_sites"]) == lib.node_frame(node, START, END)
    mask = {o for r in rel for o in range(r["offset"], r["offset"] + 4)}
    for i in set(range(len(src))) - mask:
        assert lib.differ(src[:i] + bytes([src[i] ^ 1]) + src[i + 1:], dst, rel)[0] == [i]
    for k in range(len(rel)):
        assert lib.differ(src, dst, rel[:k] + rel[k + 1:])[0]
    for d in (-1, 1):
        assert lib.differ(src, node.va(START + d, len(src)), rel)[0]
    print(f"PASS: {START:#x}, {len(src)} bytes, {rec['raw_equal_bytes']} raw equal, {fixed}/{fixed} equal outside {len(rel)} relocations, destinations, "
          f"CFI and {len(rec['call_sites'])} call-site rows equal; controls {fixed} flips, {len(rel)} relocation drops, 2 shifts")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    for f in ("check", "rebuild", "extract"):
        ap.add_argument("--" + f, action="store_true")
    a = ap.parse_args()
    data = lib.NODE.read_bytes(); assert lib.sha(data) == lib.SHA
    elf = lib.Elf(data)
    if a.rebuild or a.extract:
        rebuild(elf, a.extract)
    check(elf)
