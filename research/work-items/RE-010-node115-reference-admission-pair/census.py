"""RE-010 #3924, offline reconstruction of both reference update admissions and controls."""
import argparse
import shutil
import tempfile
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
import x86_115 as X

WINDOW_PREFIX = "node115-fp-ad-reference-pair-"
COPIES = {"timed": (0, 0x54a3a00, 0x92688c, 0x5551540, 0x55f3d50),
          "recording": (0xb70, 0x54a2f90, 0x92671c, 0x5551920, 0x55f4020)}
GOT = {0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab}
DROP = (0x524d480, 0x51b1980)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(name):
    path = HERE.parent / ("RE-010-node115-" + name) / "verify.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read(img, addr, size):
    pos = img.offset(addr)
    return img.blob[pos:pos + size]


def rel32(code, base, offset):
    return base + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def fde(img, start):
    _, end = img.exact_fde(start)
    return read(img, start, end - start)


def caller(img, copy, idx, start):
    _, router, table, _, _ = COPIES[copy]
    code = fde(img, router)
    require(code[0x7c:0x7f] == bytes.fromhex("488d05") and
            rel32(code, router, 0x7f) == table and
            code[0x83:0x8c] == bytes.fromhex("48630c884801c1ffe1"), "switch")
    arm = table + struct.unpack("<i", read(img, table + idx * 4, 4))[0]
    prefix = "4983c7084889e74c89ee4c89e24c89f9" if idx else "4889e74c89ee4c89e2"
    moves = bytes.fromhex(prefix + "e8")
    require(router <= arm <= router + len(code) - len(moves) - 4, "arm range")
    raw = read(img, arm, len(moves) + 4)
    require(raw.startswith(moves) and rel32(raw, arm, len(moves)) == start, "arm call")
    return dict(router=router, table=table, arm=arm, call=arm+len(moves)-1, raw=raw.hex())


def check_shared(img):
    for slot, va in GOT.items():
        require(img.relative()[slot] == va, "GOT pointee")
        img.exact_fde(va)
    plt = read(img, 0x63f0a50, 6)
    require(plt[:2] == b"\xff\x25" and rel32(plt, 0x63f0a50, 2) == 0x64ee178, "PLT")
    # The two dynamically imported functions have symbol-based relocations.
    found = set()
    for section in (".rela.dyn", ".rela.plt"):
        s = img.named[section]
        for slot, info, addend in struct.iter_unpack("<QQq", img.blob[s["offset"]:s["offset"]+s["size"]]):
            if slot in (0x64dfb50, 0x64ee178):
                pos = img.named[".dynsym"]["offset"] + 24 * (info >> 32)
                name = img.named[".dynstr"]["offset"] + struct.unpack_from("<I", img.blob, pos)[0]
                found.add((slot, info & 0xffffffff, img.blob[name:img.blob.index(0, name)], addend))
    require(found == {(0x64dfb50, 6, b"memcmp", 0), (0x64ee178, 7, b"_Unwind_Resume", 0)}, "imports")
    loc = 0x6493b30
    require(img.relative()[loc] == 0x449ca9 and read(img, 0x449ca9, 57).endswith(b"/indexmap/src/map.rs")
            and struct.unpack("<QII", read(img, loc+8, 16)) == (57, 762, 26), "Location")
    # Same compiler symbol, two distinct target cleanup routines.
    for addr in DROP:
        body = fde(img, addr)
        require(len(body) == 139 and body[118] == 0xe8 and rel32(body, addr, 119) == 0x51e4c80,
                "cleanup call")
    a, b = (fde(img, addr) for addr in DROP)
    require(a[:119] == b[:119] and a[123:] == b[123:], "cleanup twins")


def compile_reference(shift, w1, w2, evm, libs, capture, inspect=None):
    ref = load("reference-wrapper")
    val = ref.validator
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        td = Path(folder)
        source = td/"main.rs"
        shutil.copy(val.BASE/"main.rs", source)
        shutil.copy(val.HERE/"boundary.rs", td/"boundary.rs")
        shutil.copy(w1.OTHER_RS, td/"other.rs")
        (td/"res_mod.rs").write_text(w1.RES_MOD_RS, encoding="utf-8")
        for path in (val.HERE/"handlers.patch", ref.HERE/"reference.patch"):
            subprocess.run(["patch", "-s", "--fuzz=0", "main.rs"], cwd=td, check=True, input=path.read_bytes())
        src, n = w2.shift_exchange(source.read_text(encoding="utf-8"), shift)
        require(n == 1, "alias override")
        if not capture:
            # Opaque boundary only. Keep the mutable context live without escaping it.
            old = "black_box((ex, &mut caller, act));"
            require(src.count(old) == 1, "reference boundary")
            src = src.replace(old, "ex.mode = ex.mode.wrapping_add(caller.0[0]); "
                                   "black_box((&mut caller, act as *const _ as usize));")
        source.write_text(src, encoding="utf-8")
        inputs = {p.name: sha(p.read_bytes()) for p in sorted(td.glob("*.rs"))}
        subprocess.run(["rustc", "+1.95.0", "-O", "--edition=2021", "-Coverflow-checks=yes",
                        "--crate-type=lib", "boundary.rs"], cwd=td, check=True)
        args = ["rustc", "+1.95.0", *w2.BASE_FLAGS, "-L", f"dependency={libs}",
                "--extern", "boundary=libboundary.rlib"]
        for name in ("eq_lib", "indexmap", "tikv_jemallocator"):
            lib, = libs.glob(f"lib{name}-*.rlib")
            args.extend(["--extern", f"{name}={lib}"])
        subprocess.run([*args, "main.rs"], cwd=td, check=True)
        if inspect is not None:
            inspect(td)
        return inputs, w2.extract_objects(evm, td, [("e2b_reference17h", 24)])[24]


def build():
    w1 = load("timed-recording-account-wrappers-wave1")
    w2 = load("timed-recording-wrappers-wave2")
    evm = load("evm-handlers")
    libs, _, _ = w1.ensure_deps(evm)
    img = X.load_image()
    check_shared(img)
    entries = w1.load_entries()
    doc = dict(target_sha256=X.SHA256, cargo=evm.CARGO, flags=w2.BASE_FLAGS,
               lock_sha256=sha((evm.BASE/"Cargo.lock").read_bytes()), inputs={}, helpers={}, records=[])
    blob = bytearray()
    for copy, (shift, _, _, _, _) in COPIES.items():
        ent = entries[copy, 24]
        start, peer = ent["wrapper"], ent["handler"]
        target = fde(img, start)
        small = fde(img, peer)
        writer = 0x54ce5a0 if copy == "timed" else 0x54cd990
        require(len(small) == 208 and small[23] == 0xe8 and rel32(small, peer, 24) == writer, "peer")
        before, (_, baseline, _) = compile_reference(shift, w1, w2, evm, libs, True)
        require(len(baseline) == 2133 and len(target) == 2076, "baseline extent")
        inputs, (sym, code, fields) = compile_reference(shift, w1, w2, evm, libs, False)
        doc["inputs"][copy] = dict(before=before, after=inputs, baseline_size=len(baseline),
                                  baseline_sha256=sha(baseline))
        record = w2.verify_wrapper(img, copy, "reference", 24, ent, sym, code, fields,
                                   {"9reference17h": writer})
        record.update(compare(code, target, fields))
        require(record["relocation_qualified"], "non-field mismatch")
        record.update(xref=caller(img, copy, 24, start), source_offset=len(blob),
                      peer=peer, peer_call=peer+23, peer_bytes=small[23:28].hex(),
                      writer=writer, target_hex=target.hex())
        for r in record["relocations"]:
            addr, off = r["target_va"], r["offset"]
            kind = 9 if addr in GOT or addr == 0x64dfb50 else 2 if addr == 0x6493b30 else 4
            require((r["kind"], r["width"], r["addend"]) == (kind, 4, -4), "field")
            if kind == 4 and addr != 0x63f0a50:
                helper = fde(img, addr)
                doc["helpers"][hex(addr)] = dict(size=len(helper), sha256=sha(helper))
            bad = bytearray(target)
            bad[off] ^= 1
            require(rel32(bad, start, off) != addr, "redirect")
        for off, raw, change in [(0x5b4, "8b4110", 2), (0x5eb, "3da2010000", 1),
                                 (0x645, "b00c8801", 1), (0x7d8, "b00f8801", 1)]:
            require(target[off:].startswith(bytes.fromhex(raw)), "operand")
            bad = bytearray(target)
            bad[off+change] ^= 1
            require(not compare(code, bad, fields)["relocation_qualified"], "corruption accepted")
        doc["records"].append(record)
        blob.extend(code)
    return doc, bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    base = str(HERE.relative_to(ROOT))
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
            label=f"Action {r['copy']} wrapper [{r['index']}:{r['variant']}]",
            component="action-dispatch", target="node115", start=r["start"], end=r["end"],
            boundary_basis="Complete #115 .eh_frame FDE, router arm and complete rustc function section",
            target_body_sha256=r["target_body_sha256"], source_kind="first-party rebuild",
            source=dict(path=bodies, encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]), evidence=census,
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    doc, bodies = build()
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    print(HERE.name, X.SHA256)
    rows = doc["records"]
    for row in rows:
        print(row["copy"], row["variant"], hex(row["xref"]["call"]), "->", hex(row["start"]),
              hex(row["end"]), "raw", row["raw_equal_bytes"], "/", row["bytes"],
              "fields", len(row["relocations"]))
    print(len(rows), "FDEs", {k: sum(r[k] for r in rows) for k in
          ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes", "raw_equal", "relocation_qualified")})
    print("Rejected", 4*len(rows), "operand changes and", sum(len(r["relocations"]) for r in rows), "redirects")
