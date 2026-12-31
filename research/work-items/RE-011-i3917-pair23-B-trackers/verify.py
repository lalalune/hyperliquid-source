"""Static #3917 disambiguation of bridge copy and proximity claims. Run in repository root."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
import json
import shutil
import struct
import subprocess
import sys

import capstone

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u

WAVE = ITEMS / "RE-011-i3917-bridge-fde-wave8"
MANIFEST = WAVE / "bridge_w8_harness/Cargo.toml"
ENTRY = ITEMS / "RE-010-node115-validator-vacant/entry.rs"
TRIPLE = "x86_64-unknown-linux-gnu"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
check = u.require


def digest(data):
    return sha256(data).hexdigest()


def run(*args):
    subprocess.run(args, check=True)


def build(path):
    """Post-ThinLTO objects only. Keep native allocator references unresolved."""
    path.mkdir()
    shutil.copy(ENTRY, path / "entry.rs")
    shutil.copy(HERE / "probe.rs", path)
    run("cargo", "+1.95.0", "build", "--quiet", "-j1", "--offline", "--locked",
        "--manifest-path", MANIFEST, "--target", TRIPLE, "--target-dir", path,
        "--release", "-p", "tikv-jemallocator", "--config",
        'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]')
    deps = path / TRIPLE / "release"
    run("rustc", "+1.95.0", "--target", TRIPLE, "--edition=2021", "-O",
        "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin",
        f"-Ldependency={deps}/deps", "--extern",
        f"tikv_jemallocator={deps}/libtikv_jemallocator.rlib",
        "--emit=obj", "--out-dir", path, path / "probe.rs")
    return [u.Object(p.read_bytes()) for p in sorted(path.glob("probe*.o"))]


# Target addresses below are observed expectations, not placement predictions.
SPECS = {
    0x3f1a200: ("5entry5store17h", 213, 2),
    0x3705490: ("12insert_entry17h", 483, 11),
    0x34f2b10: ("16insert_recursing17h", 5086, 57),
    0x34ab8e0: ("entry..Value$GT$17h", 155, 2),
    0x34aecb0: ("entry..Value$RP$$GT$17h", 155, 2),
    0x36dc040: ("entry..Value$GT$17h", 155, 2),
}
DIRECT = {
    "12insert_entry17h": {0x3705490}, "10insert_mut17h": {0x454d120},
    "16insert_recursing17h": {0x34f2b10}, "10dying_next17h": {0x3905690},
    "entry..Value$GT$17h": {0x34ab8e0, 0x36dc040},
    "entry..Value$RP$$GT$17h": {0x34aecb0},
    "_Unwind_Resume": {0x63f0a50},
}
GOT = {
    "memmove": (0x64df568, "memmove"), "memcpy": (0x64df508, "memcpy"),
    "_rjem_malloc": (0x64df480, 0x6355830), "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "18handle_alloc_error": (0x64df490, 0x141e251),
    "16panic_in_cleanup": (0x64df4c0, 0x1680cab), "5panic": (0x64df730, 0x1680e60),
    "16slice_index_fail": (0x64df570, 0x16817e0), "13unwrap_failed": (0x64df830, 0x1680c10),
}


def selected(objects, pattern, length):
    choices = []
    for obj in objects:
        for names, sec, off, n in obj.functions():
            if n == length and any(pattern in name for name in names):
                check(off == 0 and len(obj.section(sec)) == n, "function section")
                choices.append((obj, sec))
    check(len({obj.section(sec) for obj, sec in choices}) == 1, "missing or ambiguous " + pattern)
    return choices


def read(image, va, n):
    for section in (".data.rel.ro", ".rodata"):
        s = image.secs[section]
        delta = va - s["address"]
        if 0 <= delta <= s["size"] - n:
            p = s["offset"] + delta
            return image.data[p:p+n]
    raise ValueError(f"unexpected data {va:#x}")


def data_reference(image, objects, obj, sym, dst):
    name = obj.symbol(sym)
    if not obj.syms[sym][2]:
        (obj, sym), = [(o, i) for o in objects for i, (k, _, sec, _, _) in enumerate(o.syms)
                       if sec and k and o.text(k) == name]
    _, _, sh, at, _ = obj.syms[sym]
    check(at == 0, "data section offset")
    blob = obj.section(sh)
    refs = obj.relocations(sh)
    target = read(image, dst, len(blob))
    if not refs:
        check(blob.startswith(b"assertion failed") and target == blob, "panic literal")
        return blob.decode()
    check(set(refs) == {0} and len(blob) == 24 and target[8:] == blob[8:], "Location payload")
    kind, idx, addend = refs[0]
    _, _, file_sec, file_at, _ = obj.syms[idx]
    length, line, col = struct.unpack_from("<QII", blob, 8)
    path = obj.section(file_sec)[file_at+addend:file_at+addend+length]
    check(kind == 1 and len(path) == length and path.startswith(b"/rustc/"), "Location path")
    check(read(image, int(image.slots[dst], 16), length) == path, "relocated path")
    return f"{path.decode()}:{line}:{col}"


def imports(image):
    symbols = [name for name, *_ in image._symtab(".dynsym", ".dynstr")]
    result = {}
    for name in (".rela.dyn", ".rela.plt"):
        s = image.secs[name]
        for at, info, add in struct.iter_unpack("<QQq", image.data[s["offset"]:s["offset"]+s["size"]]):
            if info & 0xffffffff in (6, 7):
                check(add == 0 and at not in result, "dynamic import")
                result[at] = symbols[info >> 32]
    return result


def fields(code, start):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    out = {}
    stop = start + len(code)
    pos = start
    for i in cs.disasm(code, start):
        check(i.address == pos, "linear gap")
        pos += i.size
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                check(i.disp_offset + 4 == i.size, "RIP width")
                out[pos-start-4] = pos + i.disp
            if op.type == capstone.x86.X86_OP_IMM and (i.mnemonic == "call" or i.mnemonic.startswith("j")):
                if not start <= op.imm < stop:
                    check(i.imm_size == 4, "external rel32")
                    out[pos-start-4] = op.imm
    check(pos == stop, "incomplete function")
    return out


def compare(image, objects, obj, sec, start, expected, dyn):
    raw = obj.section(sec)
    target = image.body(start, len(raw))
    fr = image.frame(start)
    state = u.cause(obj.frame(sec, 0), fr)
    check(state in ("equal", "padding"), "unwind " + state)
    refs = fields(target, start)
    rela = obj.relocations(sec)
    check(len(refs) == expected and refs.keys() == rela.keys(), "field geometry")
    rows = []
    fixed = bytearray(raw)
    for n, (kind, idx, addend) in sorted(rela.items()):
        check(raw[n:n+4] == bytes(4) and addend == -4, "not a zero rel32 with -4 addend")
        dst = refs[n]
        symbol = obj.symbol(idx)
        if kind == 4:
            label, = [key for key in DIRECT if key in symbol]
            check(dst in DIRECT[label], "wrong direct callee")
            if label == "entry..Value$GT$17h":
                wanted = 0x36dc040 if (start, n) == (0x3705490, 0x1d1) else 0x34ab8e0
                check(dst == wanted, "wrong destructor copy")
            if dst == 0x63f0a50:
                at = image._offset(".plt", dst)
                check(image.data[at:at+2] == b"\xff\x25", "PLT stub")
                slot = dst + 6 + struct.unpack_from("<i", image.data, at+2)[0]
                check(dyn[slot] == label, "PLT import")
            else:
                check(dst in image.fdes, "callee FDE")
        elif kind == 9:
            label, = [key for key in GOT if symbol.endswith(key)]
            slot, expected_target = GOT[label]
            check(dst == slot, "GOT slot")
            if isinstance(expected_target, int):
                check(image.slots[slot] == hex(expected_target), "GOT RELATIVE")
                label += "->" + hex(expected_target)
            else:
                check(dyn[slot] == expected_target, "GLOB_DAT")
        else:
            check(kind == 2, "unhandled relocation")
            label = data_reference(image, objects, obj, idx, dst)
        fixed[n:n+4] = struct.pack("<i", dst + addend - start - n)
        rows.append([hex(n), kind, hex(dst), label])
    check(bytes(fixed) == target, "body mismatch")
    return dict(start=hex(start), bytes=len(raw), raw_equal=sum(a == b for a, b in zip(raw, target)),
                outside_fields=len(raw)-4*len(refs), target_sha256=digest(target), unlinked_sha256=digest(raw),
                frame=state, lsda_ranges=len(fr["sites"] or []), fields=rows)


def inspect(image, objects, dyn):
    records, bodies = [], bytearray()
    for start, (pattern, n, count) in SPECS.items():
        choices = selected(objects, pattern, n)
        candidates = [compare(image, objects, obj, sec, start, count, dyn) for obj, sec in choices]
        check(all(row == candidates[0] for row in candidates), "conflicting copies")
        row = candidates[0]
        row.update(offset=len(bodies))
        records.append(row)
        bodies.extend(choices[0][0].section(choices[0][1]))
    for pat, start, size in (("10dying_next17h", 0x3905690, 938), ("10insert_mut17h", 0x454d120, 319)):
        (obj, sec), = selected(objects, pat, size)
        raw = obj.section(sec)
        length = image.frame(start)["range"]
        target = image.body(start, length)
        row = dict(start=hex(start), bytes=length, probe_bytes=size, offset=len(bodies),
                   unlinked_sha256=digest(raw), target_sha256=digest(target), status="extent mismatch")
        if length == size:
            mask = {n+k for n in obj.relocations(sec) for k in range(4)}
            bad = [i for i in range(size) if i not in mask and raw[i] != target[i]]
            check(bool(bad), "expected a mismatched iterator")
            row.update(status="unmatched", differences_outside_probe_fields=len(bad), first=hex(bad[0]))
        records.append(row)
        bodies.extend(raw)
    return records, bytes(bodies)


SITES = {
    0x2c06da0: (0x2c070bc,),
    0x36c8a10: (0x36c9236, 0x36c928d, 0x36c92be, 0x36c9325),
    0x44d7b10: (0x44d7df5,), 0x3f0eb10: (0x3f0eb42,), 0x368c5b0: (0x368cca7,),
    0x3f161e0: (0x3f1627e,), 0x370e7d0: (0x370e833,),
    0x34a5c20: (0x34a5c86, 0x34a5c8a), 0x34ab8e0: (0x34ab936, 0x34ab93c),
    0x2e098e0: (0x2e0a7e4,), 0x5a722f0: (0x5a7230d, 0x5a72347),
    0x4de2150: (0x4de21d0, 0x4de2321, 0x4de2335, 0x4de236a, 0x4de2391, 0x4de2416, 0x4de24db),
    0x514ef40: (0x514ef9f, 0x514efb0, 0x514efc3, 0x514efe5, 0x514efe9,
                0x514eff5, 0x514f002, 0x514f00b, 0x514f17b, 0x514f2cc, 0x514f2d0, 0x514f2f7,
                0x5150507, 0x515050b, 0x5150543, 0x5150558, 0x515057c, 0x51505a5),
    0x44d2370: (0x44d2744,),
}


def xrefs(image):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result = {}
    for start, sites in SITES.items():
        size = image.frame(start)["range"]
        raw = image.body(start, size)
        inst = {i.address: i for i in cs.disasm(raw, start)}
        check(sum(i.size for i in inst.values()) == size, "incomplete xref owner")
        rows = []
        for pc in sites:
            i = inst[pc]
            row = [hex(pc), i.bytes.hex(), i.mnemonic, i.op_str]
            if i.bytes[:2] == b"\xff\x15":
                slot = pc + 6 + struct.unpack_from("<i", i.bytes, 2)[0]
                row.extend((hex(slot), image.slots[slot]))
            rows.append(row)
        result[hex(start)] = dict(bytes=size, sha256=digest(raw), xrefs=rows)
    return result


def twin(image, a, b, size):
    check(image.frame(a)["range"] == image.frame(b)["range"] == size, "twin size")
    left, right = image.body(a, size), image.body(b, size)
    x, y = fields(left, a), fields(right, b)
    check(x.keys() == y.keys(), "twin geometry")
    mask = {n+k for n in x for k in range(4)}
    check(all(i in mask or left[i] == right[i] for i in range(size)), "non-field twin mismatch")
    rows = []
    for n in sorted(x):
        if x[n] == y[n]:
            continue
        if x[n] in image.fdes and y[n] in image.fdes:
            note = [image.frame(t)["range"] for t in (x[n], y[n])]
            check(note[0] != note[1], "expected unequal callees")
        else:
            check(left[n-3:n] == right[n-3:n] == b"\x48\x8d\x35" and
                  left[n+4:n+9] == right[n+4:n+9] == b"\xba\x01\0\0\0", "one-byte key")
            note = read(image, x[n], 1).decode()
            check(note.encode() == read(image, y[n], 1), "wrong literal")
        rows.append([hex(n), hex(x[n]), hex(y[n]), note])
    return dict(left=hex(a), right=hex(b), bytes=size, left_hash=digest(left),
                right_hash=digest(right), fields=len(x), changed_destinations=rows)


def controls(image, objects, dyn):
    """Bypass whole-file hash and substitute other real destinations in a local copy."""
    import copy
    probe = copy.copy(image)
    start = 0x34f2b10
    obj, sec = selected(objects, *SPECS[start][:2])[0]
    saved = bytearray(image.body(start, 5086))
    probe.body = lambda va, n: bytes(saved) if va == start else image.body(va, n)
    effects = []
    for n, wrong in ((0x1324, 0x34a5c20), (0x13a9, 0x34a6ad0), (0x118, 0x64df508),
                     (0x11f7, 0x6465128), (0x1324, 0x36dc040), (0, None)):
        keep = saved[n:n+4]
        if wrong is None:
            saved[n] ^= 1
        else:
            struct.pack_into("<i", saved, n, wrong-start-n-4)
        try:
            compare(probe, objects, obj, sec, start, 57, dyn)
        except ValueError as err:
            effects.append((hex(n), str(err)))
        else:
            raise ValueError("accepted mutation")
        saved[n:n+4] = keep
    check(len(effects) == 6, "controls")
    return effects


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(raw) == SHA, "node #115")
    print(HERE.name, "node #115", SHA, flush=True)
    inputs = [ENTRY, MANIFEST, MANIFEST.with_name("Cargo.lock")]
    sources = {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in inputs}
    check(sources[str(ENTRY.relative_to(ROOT))] ==
          "f18e2258f442dcec90e3fb155087b5cc6ebc6c74af7c3948ee0a5e6773defb66", "entry source")
    sources["probe.rs"] = digest((HERE / "probe.rs").read_bytes())
    image = u.Image(raw, u.TARGET_NAMES)
    dyn = imports(image)
    with TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "a")
        records, bodies = inspect(image, first, dyn)
        check(inspect(image, build(Path(tmp) / "b"), dyn) == (records, bodies), "second build")
        rejected = controls(image, first, dyn)
        run("rustc", "+1.95.0", "--edition=2021", "--test", ENTRY, "-o", Path(tmp) / "test")
        run(Path(tmp) / "test", "--test-threads=1", "--quiet")
    prior = (WAVE / "unlinked.bin").read_bytes()
    witness, = [r for r in json.loads((WAVE / "comparison.json").read_text())["records"]
                if r["start"] == 0x34e97b0]
    off = witness["unlinked_offset"]
    insertion, = [r for r in records if r["start"] == "0x34f2b10"]
    begin = insertion["offset"]
    check(bodies[begin:begin+5086] == prior[off:off+5086], "wave 8 compiler section differs")
    pairs = [twin(image, 0x34f2b10, 0x34e97b0, 5086), twin(image, 0x44f9bd0, 0x5b6aa70, 407)]
    check([len(r["changed_destinations"]) for r in pairs] == [7, 15], "twin counts")
    report = dict(target=SHA, sources=sources, comparisons=records, pairs=pairs,
                  context=xrefs(image), rejected=rejected)
    for name, data in (("unlinked.bin", bodies), ("records.json", (json.dumps(report, indent=1, sort_keys=True)+"\n").encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, "drift " + name)
        print(name, digest(data))
    print("Two Linux object builds agree. Complete FDEs, raw and outside RELA, frame:")
    for row in records:
        if "status" in row:
            print(row["start"], row["status"], "node", row["bytes"], "Rust", row["probe_bytes"])
        else:
            print(row["start"], str(row["raw_equal"])+"/"+str(row["bytes"]),
                  row["outside_fields"], "fixed bytes", len(row["fields"]), "fields", row["frame"])
    print("Rejected", rejected)
    print("Caller traces and two distinct pairs checked. No captured executable ran.")


if __name__ == "__main__":
    main()
