#!/usr/bin/env python3
"""Node #115 clones of SetGlobalAction.pxs, 0x3da03c0 and 0x5b49490: bytes, destinations, CFI and LSDA.

--check    compare bodies.bin / records.json with the pinned node (default)
--rebuild  build both contexts offline, compare with the node and with bodies.bin, run the tuple control
--extract  as --rebuild, but write bodies.bin and records.json

The 0x3da03c0 context is the probe of RE-001-i3912-payload-clones with one type changed (EDIT). The ELF, CFI and LSDA
readers are those of RE-010-i3912-compact-order-decoder.
"""
import argparse, importlib.util, json, os, shutil, subprocess, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("order_verify", HERE.parent / "RE-010-i3912-compact-order-decoder/verify.py")
lib = importlib.util.module_from_spec(spec); spec.loader.exec_module(lib)
SIBLING = HERE.parent / "RE-001-i3912-payload-clones/probe"
TUPLE, ARRAY = "(Option<DecimalString>, Option<DecimalString>)", "[Option<DecimalString>; 2]"
VEC = "$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone"
MALLOC, MEMCPY, ERR, FREE, RESUME = 0x64DF480, 0x64DF508, 0x64DF498, 0x64DF4A0, 0x63F0A50
# start, end, drop of the partly built Vec, its end, the SetGlobalAction clones that call it
FUNCS = {"action": (0x3DA03C0, 0x3DA0655, 0x3D8B7D0, 0x3D8B87F, {0x3D1E300: 0x3D1E323}),
         "alone": (0x5B49490, 0x5B4973F, 0x5B18AD0, 0x5B18B7F, {0x51FECE0: 0x51FED03, 0x5B55CF0: 0x5B55D13})}
NAMES = {"handle_error": ERR, "_rjem_malloc": MALLOC, "memcpy": MEMCPY, "_rjem_sdallocx": FREE, "_Unwind_Resume": RESUME}


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(which, form, tmp):
    """Objects of one build. which: 'action' is the payload-clones probe, 'alone' the probe of this packet."""
    src, out, home = tmp / which, tmp / "target", tmp / "home"
    for d in (src, out):
        shutil.rmtree(d, ignore_errors=True)
    home.mkdir(exist_ok=True)
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_INCREMENTAL="0", RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
    if which == "action":
        shutil.copytree(SIBLING, src)
        toml = src / "Cargo.toml"; toml.write_text(toml.read_text().replace('path = "../../../../', f'path = "{ROOT}/'))
        path, sel, glob = src / "src/action.rs", ["--bin", "payload_clones_probe"], "payload_clones_probe-*.payload_clones*.rcgu.o"
    else:
        shutil.copytree(HERE / "probe", src, ignore=shutil.ignore_patterns("target"))
        path, sel, glob = src / "set_global/src/lib.rs", ["-p", "app", "--bin", "app"], "app-*.set_global-*.rcgu.o.rcgu.o"
    text = path.read_text(); assert text.count(TUPLE) + text.count(ARRAY) == 1
    path.write_text(text.replace(TUPLE, form).replace(ARRAY, form))
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "-q", "--release", "--offline", "--locked", "--manifest-path", str(src / "Cargo.toml"),
                    *sel, "--target-dir", str(out), "--", "-Csave-temps"], check=True, env=env, stderr=subprocess.PIPE)
    objs = [lib.Elf(p.read_bytes()) for p in sorted((out / "release/deps").glob(glob))]
    assert objs
    return objs


def functions(objs, part):
    """name -> (body, relocations, frame) for whole function sections whose symbol contains part."""
    got = {}
    for e in objs:
        for n, t, x, v, size in e.syms():
            if t == 2 and x and v == 0 and part in n and len(e.sec(x)) == size:
                got.setdefault(n, lib.object_function(e, n, size))
    return got


def pair_clone(objs, size):
    return [f for f in functions(objs, VEC).values() if len(f[0]) == size]


def match(node, which, objs):
    start, end, drop, drop_end, _ = FUNCS[which]
    hits = [f for f in pair_clone(objs, end - start) if not lib.compare(node, start, end, f)[0]]
    if not hits:
        return None
    body, rel, frame = hits[0]
    bad, fixed, same = lib.compare(node, start, end, hits[0]); assert same, "CFI or LSDA"
    dest, rows = lib.destinations(node, start, end - start, rel), []
    for r in rel:
        to = dest[r["offset"]]
        name = next((n for n in NAMES if n in r["symbol"]), None)
        if name:
            assert to == NAMES[name], (hex(start + r["offset"]), r["symbol"], hex(to))
        else:
            # the only other callee frees the partly built Vec: same body as the node's, and it drops this Vec type
            assert "drop_in_place" in r["symbol"] and "SetGlobalOracleKindMap" in r["symbol"] and to == drop, r["symbol"]
            callee = functions(objs, r["symbol"].replace(".text.", ""))
            assert any(len(f[0]) == drop_end - drop and not lib.compare(node, drop, drop_end, f)[0] for f in callee.values()), "drop body"
            name = "drop_in_place<Vec<SetGlobalOracleKindMap>>"
        rows.append(dict(offset=hex(r["offset"]), symbol=name, node=hex(to)))
    return body, [dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"]) for r in rel], frame, fixed, rows


def rebuild(node, write):
    bodies, records = b"", []
    with tempfile.TemporaryDirectory(prefix="i3912-global-") as td:
        for which, (start, end, *_) in FUNCS.items():
            got = match(node, which, build(which, ARRAY, Path(td))); assert got, which
            assert got[0] == match(node, which, build(which, ARRAY, Path(td)))[0], "builds differ"
            body, rel, frame, fixed, rows = got
            target = node.va(start, end - start)
            records.append(dict(id=f"node115-i3912-set-global-pxs-clone-{start:x}", start=start, end=end, length=end - start, source_offset=len(bodies),
                                source_body_sha256=lib.sha(body), target_body_sha256=lib.sha(target), fixed_bytes=fixed,
                                raw_equal_bytes=sum(a == b for a, b in zip(body, target)), cfi=frame[0], call_sites=frame[1], relocations=rel, destinations=rows))
            bodies += body
            print(f"REBUILD {which}: {start:#x} {fixed}/{fixed} fixed bytes, {len(rel)} destinations, drop callee, CFI and LSDA equal; two equal builds")
            objs = build(which, TUPLE, Path(td)); assert match(node, which, objs) is None
            sizes = sorted(len(f[0]) for f in functions(objs, VEC).values()); assert end - start not in sizes
            print(f"  control: tuple of two instead of an array of two: no body of {end - start} bytes, Vec clones have {sizes}")
    if write:
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(dict(target="node115", target_sha256=lib.SHA, records=records), indent=1) + "\n")
    assert (HERE / "bodies.bin").read_bytes() == bodies
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)["records"] == records


def check(node):
    bodies = (HERE / "bodies.bin").read_bytes()
    for rec, (start, end, _, _, callers) in zip(json.loads((HERE / "records.json").read_text())["records"], FUNCS.values(), strict=True):
        assert (rec["start"], rec["end"]) == (start, end)
        src, dst, rel = bodies[rec["source_offset"]:][:end - start], node.va(start, end - start), rec["relocations"]
        assert lib.sha(src) == rec["source_body_sha256"] and lib.sha(dst) == rec["target_body_sha256"]
        bad, fixed = lib.differ(src, dst, rel); assert not bad and fixed == rec["fixed_bytes"]
        dest = lib.destinations(node, start, end - start, rel)
        assert {hex(o): hex(v) for o, v in dest.items()} == {d["offset"]: d["node"] for d in rec["destinations"]}
        assert (rec["cfi"], rec["call_sites"]) == lib.node_frame(node, start, end)
        for at in callers.values():
            assert node.va(at, 1) == b"\xe8" and at + 5 + int.from_bytes(node.va(at + 1, 4), "little", signed=True) == start
        mask = {o for r in rel for o in range(r["offset"], r["offset"] + 4)}
        for i in set(range(len(src))) - mask:
            assert lib.differ(src[:i] + bytes([src[i] ^ 1]) + src[i + 1:], dst, rel)[0] == [i]
        for k in range(len(rel)):
            assert lib.differ(src, dst, rel[:k] + rel[k + 1:])[0]
        for d in (-1, 1):
            assert lib.differ(src, node.va(start + d, len(src)), rel)[0]
        print(f"PASS: {start:#x}, {len(src)} bytes, {rec['raw_equal_bytes']} raw equal, {fixed}/{fixed} equal outside {len(rel)} relocations, "
              f"CFI and LSDA equal, called by {', '.join(map(hex, callers))}; controls {fixed} flips, {len(rel)} relocation drops, 2 shifts")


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
