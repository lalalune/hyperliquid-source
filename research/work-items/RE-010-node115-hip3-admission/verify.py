"""RE-010 #3924. Complete arm 82 central admission at 0x2c0cb20."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "freeze", HERE.parent / "RE-010-node115-admission-freeze/verify.py")
freeze = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(freeze)
evm, d = freeze.shared.evm, freeze.d
require = d.require
START, END, ARM = 0x2c0cb20, 0x2c0d184, 82
FRAME = 0xca6ed8 + 0x4e2bd4
FLAGS = [*evm.FLAGS, "--crate-name", "ad_val_ref", "-Cllvm-args=-cold-callsite-rel-freq=1"]
LOCATION = 0x6493b30
SLOTS = {0x64e6a68: 0x446af70, 0x64df620: 0x1680cbf,
         0x64df4c0: 0x1680cab}
IMPORTS = {0x64dfb50: "memcmp"}
FIELDS = [
    ("14alias_override17h", 4, 0x2a8ab70), ("4hash17h", 4, 0x4717440),
    ("12get_index_of17h", 4, 0x3ed25b0), ("memcmp", 9, 0x64dfb50),
    ("memcmp", 9, 0x64dfb50), ("dex", 9, 0x64e6a68), ("10insert_key17h", 4, 0x243d590),
    ("6check117h", 4, 0x2c202b0), ("6check217h", 4, 0x2c206b0),
    ("8inner_8217h", 4, 0x285e370), ("10dying_next17h", 4, 0x2443a40),
    ("anon.", 2, LOCATION), ("18panic_bounds_check", 9, 0x64df620),
    ("4drop17h", 4, 0x2474630), ("16panic_in_cleanup", 9, 0x64df4c0),
    ("4drop17h", 4, 0x2474630),
    ("_Unwind_Resume", 4, 0x63f0a50), ("16panic_in_cleanup", 9, 0x64df4c0),
]


def inputs():
    user = (HERE.parent / "RE-010-node115-hip3-liquidator-transfer/main.rs").read_text()
    user = user[user.index("mod other;"):user.index("#[repr(C)]\npub struct Exchange")]
    shared = (HERE.parent / "RE-010-node115-spot-send-admission/main.rs").read_text()
    success = shared[shared.index("// Retain"):shared.index("// These declarations")]
    decl = shared[shared.index("    safe fn resolve"):shared.index("    safe fn spot_send")]
    adapters = shared[shared.index("#[inline(never)]\nfn alias_override"):shared.index('include!("keys.rs")')]
    admission = (success + 'unsafe extern "Rust" {\n' + decl +
                 'safe fn transfer(a:&Transfer,user:&mut User,ex:&mut Exchange)->ActionResultWrap;\n}\n'
                 + adapters)
    return {"main.rs": (HERE / "main.rs").read_bytes(),
            "other.rs": (evm.BASE / "ad_val_ref/src/other.rs").read_bytes(),
            "user.rs": user.encode(), "keys.rs": freeze.shared.inputs()["keys.rs"],
            "admission.rs": admission.encode()}


def build():
    work = d.ROOT / "work"
    target = work / evm.HERE.name / "target"
    subprocess.run(evm.CARGO, cwd=evm.BASE, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="2"))
    deps = target / "release/deps"
    args = ["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={deps}"]
    for name in ("eq_lib", "indexmap", "tikv_jemallocator"):
        lib, = sorted(deps.glob(f"lib{name}-*.rlib"))
        args += ["--extern", f"{name}={lib}"]
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for name, blob in inputs().items():
            (Path(tmp) / name).write_bytes(blob)
        subprocess.run([*args, "main.rs"], cwd=tmp, check=True)
        objects = [d.Object(p.read_bytes()) for p in sorted(Path(tmp).glob("ad_val_ref.ad_val_ref.*.rcgu.o"))]
        (obj, func), = [(obj, f) for obj in objects for f in obj.functions
                       if f[0].startswith("_ZN10ad_val_ref8route_8217h")]
        symbol, idx, offset, size = func
        text, lsda = ".text." + symbol, ".gcc_except_table." + symbol
        body = obj.data[text]
        require(offset == 0 and size == len(body) and obj.sections[idx]["name"] == text, "FUNC")
        refs = [dict(offset=p, width=4, kind=k, addend=a, symbol=s)
                for p, k, s, a in obj.relocations(text)]
        frames = list(obj.relocations(".eh_frame"))
        pc, = [p for p, k, s, a in frames if (k, s, a) == (2, text, 0)]
        require((pc + 9, 2, lsda, 0) in frames and ".rela" + lsda not in obj.data, "LSDA binding")
        pos = pc - 8
        length, = struct.unpack_from("<I", obj.data[".eh_frame"], pos)
        frame = obj.data[".eh_frame"][pos:pos+length+4]
        require(struct.unpack_from("<iIBi", frame, 8) == (0, len(body), 4, 0), "object FDE")
        location, = [r["symbol"] for r in refs if r["kind"] == 2]
        path, line, col = freeze.location(objects, location)
        return body, dict(symbol=symbol, relocations=refs, location=["/".join(Path(path).parts[-3:]), line, col],
                          object_fde=frame.hex(), lsda=obj.data[lsda].hex())


def compare(body, meta, target):
    require(len(body) == len(target) == END - START, "extent")
    ops = evm.operands(body, 0)
    refs = meta["relocations"]
    require(len(ops) == len(refs) == len(FIELDS), "field count")
    placed = bytearray(body)
    for (pos, (kind, _)), ref, (label, expected, dest) in zip(ops.items(), refs, FIELDS, strict=True):
        require(kind == expected == ref["kind"] and ref["offset"] == pos and ref["addend"] == -4
                and ref["width"] == 4 and body[pos:pos+4] == bytes(4), "field")
        name = ref["symbol"]
        if label.endswith("17h") or label.startswith(("anon.", "1")):
            require(label in name, "Rust symbol")
        else:
            require(label == name, "external symbol")
        struct.pack_into("<i", placed, pos, dest - START - pos - 4)
    require(placed == target, "placed text")
    result = d.compare(body, target, refs)
    require(result["relocation_qualified"], "comparison")
    return result


def metadata(node, meta):
    def read(address, size):
        pos = node.offset(address)
        return node.blob[pos:pos+size]

    router, table, size = d.SWITCHES["central"]
    off, = struct.unpack("<i", read(table + 4*ARM, 4))
    call, skip, _, _ = d.walk(d.decode(read(router, size), router), table + off)
    require(not skip and call.address == 0x2bdab62 and d.dest(call) == START, "arm 82")
    relative = node.relative()
    for slot, binding in SLOTS.items():
        require(relative[slot] == binding, "dynamic slot")
    seen = set()
    for pos, kind, addend, symbol in node.relocations():
        if pos in IMPORTS:
            name, = struct.unpack("<I", read(node.named[".dynsym"]["address"] + 24*symbol, 4))
            want = IMPORTS[pos].encode() + bytes(1)
            require((kind, addend) == (6, 0) and
                    read(node.named[".dynstr"]["address"] + name, len(want)) == want, "import")
            seen.add(pos)
    require(seen == IMPORTS.keys(), "missing import")
    zero, length, line, col = struct.unpack("<QQII", read(LOCATION, 24))
    path = read(relative[LOCATION], length)
    require((zero, line, col) == (0, 762, 26) and path.endswith(b"/indexmap/src/map.rs")
            and meta["location"] == ["indexmap-2.5.0/src/map.rs", 697, 26], "bounds location")
    frame = read(FRAME, 84)
    obj = bytes.fromhex(meta["object_fde"])
    require(struct.unpack_from("<IIiIBi", frame) == (
        80, FRAME+4-0x103d604, START-FRAME-8, END-START, 4, 0x26ce2c-FRAME-17), "native frame")
    require(struct.unpack_from("<iIBi", obj, 8) == (0, END-START, 4, 0)
            and obj[21:] == frame[21:], "object frame")
    require(bytes.fromhex(meta["lsda"]) == read(0x26ce2c, 52), "exception table")
    return dict(caller=call.address, frame=frame.hex(), location=["indexmap/src/map.rs", line, col],
                location_path_sha256=d.digest(path), slots={hex(k): v for k, v in (SLOTS | IMPORTS).items()})


def verify(rebuild=False, write=False):
    node = d.read_target(d.NODE.read_bytes())
    require(node.exact_fde(START) == (START, END), "FDE")
    path, code = HERE / "records.json", HERE / "rebuilt.hex"
    if rebuild or write:
        compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
        require(compiler.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in compiler, "compiler")
        body, meta = build()
        require((body, meta) == build(), "repeat build")
        print(compiler.strip())
        print("rustc +1.95.0", *FLAGS, "with locked ad_val_ref dependencies")
        print("Two independent rustc builds agree")
    else:
        body = bytes.fromhex(code.read_text())
        meta = json.loads(path.read_text())["object"]
    offset = node.offset(START)
    target = node.blob[offset:offset+END-START]
    metrics = compare(body, meta, target)
    packet = dict(target_sha256=d.SHA, start=START, end=END, file_offset=offset,
                  target_body_sha256=d.digest(target), source_body_sha256=d.digest(body),
                  flags=FLAGS, compiler="rustc 1.95.0 LLVM 22.1.2", capstone=d.capstone.__version__,
                  object=meta, comparison=metrics, destinations=[dest for _, _, dest in FIELDS],
                  native=metadata(node, meta), source_sha256={k: d.digest(v) for k, v in inputs().items()},
                  harness_sha256={k: d.digest((evm.BASE / k).read_bytes()) for k in evm.INPUTS})
    for dest, data in ((path, json.dumps(packet, indent=2) + "\n"),
                       (code, "\n".join(body[i:i+64].hex() for i in range(0, len(body), 64)) + "\n")):
        if write:
            dest.write_text(data)
        require(dest.read_text() == data, dest.name)
    print("node115", d.SHA)
    print(f"{START:#x}..{END:#x} {metrics['raw_equal_bytes']}/{len(body)} raw, "
          f"{metrics['equal_non_relocation_bytes']} equal outside {len(FIELDS)} relocations")
    print("Arm 82, all placed text, four GOT slots, CFI and 52 LSDA bytes checked")
    print("IndexMap panic location differs at line 697 vs 762")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild, args.write)
