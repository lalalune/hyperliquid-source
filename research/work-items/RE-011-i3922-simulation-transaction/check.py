"""RE-011 #3922. Two estimateGas input clones and two prior helper witnesses. MIT."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT, HERE = Path.cwd(), Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
import unwind_compare_115 as unwind

PACKET = Path("research/work-items") / HERE.name
SHARD = HERE.parents[1] / "byte-windows/evm-rpc-simulation-transaction.json"
DOC, BIN = HERE / "records.json", HERE / "bodies.bin"
DEPS = ROOT / "research/work-items/RE-011-node115-journal-checkpoint-revert/harness"
LOCK = "ce0216d292863f600bcdc2037234269140e5fd797f1dfe2f323263838c15a455"
FEATURES = '"optional_eip3607", "optional_block_gas_limit", "optional_no_base_fee"'
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
TX, ENV, AUTH, DROP, ACCESS = 0x2a00be0, 0x2a18f20, 0x22b1f80, 0x29ed080, 0x23229b0
ESTIMATE, CALL, SETUP = 0x2a07040, 0x2a098b0, 0x2a04660
EXTENT = {TX: 1207, ENV: 433, AUTH: 416, DROP: 128}
LABEL = {TX: "TxEnv clone", ENV: "block and configuration clone"}
ALLOC, FAIL, FREE, PANIC, COPY, RESUME = 0x64df480, 0x64df498, 0x64df4a0, 0x64df4c0, 0x64df508, 0x63f0a50
GOT = {ALLOC: ("_rjem_malloc", 0x6355830), FAIL: ("alloc::raw_vec::handle_error", 0x141e264),
       FREE: ("_rjem_sdallocx", 0x635de30), PANIC: ("core::panicking::panic_in_cleanup", 0x1680cab),
       COPY: ("memcpy", "memcpy")}
DIRECT = {DROP: "core::ptr::drop_in_place<alloy_eip2930::AccessList>",
          ACCESS: "<alloc::vec::Vec<T,A> as core::clone::Clone>::clone", RESUME: "_Unwind_Resume"}
EDGES = {
    TX: [(224, ACCESS), (351, ALLOC), (380, COPY), (474, ALLOC), (500, COPY), (1086, FAIL),
         (1102, FAIL), (1131, FREE), (1149, DROP), (1197, RESUME), (1203, PANIC)],
    ENV: [(0x188, COPY)],
    AUTH: [(74, FAIL), (96, ALLOC), (192, COPY), (297, FREE), (404, FREE), (412, RESUME)],
    DROP: [(32, FREE), (114, FREE)],
}
CALLS = [(ESTIMATE, TX, [0x2a078e0, 0x2a07d81, 0x2a08234, 0x2a08ab6]),
         (ESTIMATE, ENV, [0x2a08254]), (ESTIMATE, SETUP, [0x2a073de]),
         (CALL, SETUP, [0x2a0a3a9]), (SETUP, AUTH, [0x2a054b7]),
         (TX, ACCESS, [0x2a00cbf]), (TX, DROP, [0x2a0105c])]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def dump(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def demangle(name):
    return subprocess.check_output(["c++filt", "-i", "-s", "rust", name], text=True).strip()


def manifest():
    src = (DEPS / "Cargo.toml").read_text()
    check(digest((DEPS / "Cargo.lock").read_bytes()) == LOCK, "Cargo.lock")
    check(src.count('features = ["serde"]') == 1, "journal harness")
    enabled = src.replace('features = ["serde"]', f'features = ["serde", {FEATURES}]').encode()
    check(digest(enabled) == "afd1962a2bd4504d449a00ba6351fa2cd76e779cd2a2fd21ddc5e86558a13e33", "features")
    return enabled


def libraries(cache):
    with tempfile.TemporaryDirectory(dir=cache) as temp:
        package = Path(temp)
        (package / "Cargo.toml").write_bytes(manifest())
        shutil.copyfile(DEPS / "Cargo.lock", package / "Cargo.lock")
        shutil.copytree(DEPS / "src", package / "src")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j1",
                        "--target-dir", cache, "--manifest-path", package / "Cargo.toml",
                        "-p", "revm-context", "-p", "tikv-jemallocator"], check=True)
    deps = cache / "release/deps"
    args = ["-L", f"dependency={deps}"]
    for crate in ("revm_context", "tikv_jemallocator"):
        lib, = sorted(deps.glob(f"lib{crate}-*.rlib"))
        args.extend(["--extern", f"{crate}={lib}"])
    return args


def objects(paths):
    for path in sorted(paths):
        obj = unwind.Object(path.read_bytes())
        for names, sec, pos, length in obj.functions():
            yield obj, names, sec, pos, length


def compile_once(folder, deps, control=False):
    def rustc(src, *extra):
        subprocess.run([*RUSTC, *deps, *extra, HERE / src], cwd=folder, check=True)

    thin = ["-Clto=thin", "-Csave-temps", "-Clinker=true"]
    rustc("transaction.rs", "--crate-name=probe", "-Ccodegen-units=16", *thin,
          *(["--cfg", "plain_vec"] if control else []))
    rustc("environment.rs", "--crate-name=clone", "--crate-type=rlib", "--emit=obj", "-Ccodegen-units=1",
          *(["-Copt-level=2"] if control else []))
    candidates = list(objects(sorted(folder.glob("probe.probe.*.rcgu.o"))))
    tx, = [f for f in candidates if "8tx_clone" in f[1][0]]
    env, = [f for f in objects([folder / "clone.o"]) if "9env_clone" in f[1][0]]
    if control:
        return {TX: tx, ENV: env}
    rustc("authorize.rs", "--crate-type=rlib", "-Ccodegen-units=1")
    rustc("retain.rs", "--extern", "authorize=libauthorize.rlib", "-Ccodegen-units=5", *thin)
    auth, = [f for f in objects(sorted(folder.glob("retain.authorize.*.rcgu.o")))
             if "SpecFromIterNested" in f[1][0] and "from_iter" in f[1][0]]
    # Resolve the actual cross-unit clone symbol and the local drop section.
    obj, _, sec, pos, _ = tx
    rel = obj.relocations(sec)
    cloned = obj.symbol(rel[pos+224][1])
    access, = [f for f in candidates if cloned in f[1]]
    section, value = obj.syms[rel[pos+1149][1]][2:4]
    drop, = [f for f in candidates if f[0] is obj and f[2:4] == (section, value)]
    return {TX: tx, ENV: env, AUTH: auth, DROP: drop, ACCESS: access}


def compiled(func, a):
    obj, names, sec, pos, length = func
    body, mask = obj.body(sec, pos, length)
    frame = obj.frame(sec, pos)
    check(frame["range"] == length, "object FDE")
    fields = []
    for off, width in mask:
        kind, index, addend = obj.relocations(sec)[pos+off]
        check(width == 4 and addend == -4 and kind in (4, 9), "unexpected relocation")
        check(body[off:off+width] == bytes(width), "RELA placeholder")
        fields.append(dict(offset=off, kind=kind, addend=addend, symbol=demangle(obj.symbol(index))))
    record = dict(start=a, end=a+length, symbol=demangle(names[0]),
                  source_body_sha256=digest(body), relocations=fields,
                  compiled_frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()})
    return record, body


def compile_all(cache, deps, control=False):
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        funcs = compile_once(Path(tmp), deps, control)
    blob, rows, gaps = bytearray(), [], []
    for a, f in funcs.items():
        if control or a == ACCESS:
            obj, names, sec, pos, size = f
            body, _ = obj.body(sec, pos, size)
            gaps.append(dict(start=a, size=size, sha256=digest(body), symbol=demangle(names[0])))
        else:
            row, body = compiled(f, a)
            row["source_offset"] = len(blob)
            blob.extend(body)
            rows.append(row)
    return json.loads(dump(dict(records=rows, gaps=gaps))), bytes(blob)


def check_calls(image):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    disasm = {}
    for source, dest, sites in CALLS:
        if source not in disasm:
            code = image.body(source, image.fdes[source]["end"]-source)
            insns = list(md.disasm_lite(code, source))
            check(sum(i[1] for i in insns) == len(code), "incomplete disassembly")
            disasm[source] = {va: f"{mn} {op}" for va, _, mn, op in insns}
        check([va for va, s in disasm[source].items() if s == f"call {dest:#x}"] == sites, "caller")
    anchors = {
        ESTIMATE: {0x2a07257: "lea rdi, [rsp + 0x360]", 0x2a0726e: "mov edx, 0x150",
                   0x2a072ba: "mov word ptr [rsp + 0x4a3], 0x101",
                   0x2a0735e: "mov rax, qword ptr [rsp + 0x3f0]",
                   0x2a07366: "mov rcx, qword ptr [rsp + 0x488]",
                   0x2a07375: "cmp byte ptr [rsp + 0x480], 0",
                   0x2a078e5: "mov qword ptr [rsp + 0x808], 0x5208",
                   0x2a08224: "lea rdi, [rsp + 0x730]", 0x2a0822c: "lea rsi, [rsp + 0xa00]",
                   0x2a08239: "mov qword ptr [rsp + 0x808], r12",
                   0x2a08241: "lea rbx, [rsp + 0xe0]", 0x2a08249: "lea rsi, [rsp + 0x360]",
                   0x2a08251: "mov rdi, rbx", 0x2a08269: "mov edx, 0x120"},
        TX: {0x2a00c1d: "mov rbp, qword ptr [rsi + 0xd8]", 0x2a00c7a: "call qword ptr [rax]",
             0x2a00df0: "mov edx, 0x88", 0x2a00e31: "add r14, 0x90",
             0x2a01086: "call qword ptr [rax + 0x20]"},
        SETUP: {0x2a0547c: "shl rax, 7", 0x2a05480: "lea rax, [rax + rdi*8]",
                0x2a05487: "mov qword ptr [rsp + 0x520], rcx",
                0x2a0549f: "mov qword ptr [rsp + 0x538], rax",
                0x2a054af: "lea rsi, [rsp + 0x520]"},
    }
    for source, facts in anchors.items():
        for va, fact in facts.items():
            check(disasm[source].get(va) == fact, f"anchor {va:#x} {disasm[source].get(va)}")
    return {hex(k): {hex(va): text for va, text in v.items()} for k, v in anchors.items()}


def check_slots(image):
    names = [n for n, _, _ in image._symtab(".dynsym", ".dynstr")]
    def entries(section):
        sec = image.secs[section]
        return struct.iter_unpack("<QQq", memoryview(image.data)[sec["offset"]:sec["offset"]+sec["size"]])
    got = [(at, info, add) for at, info, add in entries(".rela.dyn") if at in GOT]
    check(len(got) == len({x[0] for x in got}) == len(GOT), "GOT count")
    for slot, info, addend in got:
        if slot == COPY:
            check((info & 0xffffffff, names[info >> 32], addend) == (6, "memcpy", 0), "GLOB_DAT")
        else:
            check((info, addend) == (8, GOT[slot][1]), "RELATIVE")
    off = image._offset(".plt", RESUME)
    check(image.data[off:off+2] == b"\xff\x25", "PLT opcode")
    resume_slot = RESUME + 6 + struct.unpack_from("<i", image.data, off+2)[0]
    info, = [kind for slot, kind, add in entries(".rela.plt") if slot == resume_slot and not add]
    check((resume_slot, info & 0xffffffff, names[info >> 32]) == (0x64ee178, 7, "_Unwind_Resume"), "PLT slot")


def bind(a, code, fields):
    for (offset, ref), r in zip(EDGES[a], fields, strict=True):
        to = a + offset + 4 + struct.unpack_from("<i", code, offset)[0]
        check(to == ref, "redirect")
        check((r["offset"], r["addend"]) == (offset, -4), "operand")
        if ref in GOT:
            expected, resolved = GOT[ref]
            kind = 9
        else:
            expected, resolved, kind = DIRECT[ref], ref, 4
        check((r["kind"], r["symbol"]) == (kind, expected), f"binding {a:#x}+{offset} {r}")
        r.update(reference=ref, destination=resolved)


def compare_frame(a, obj, target):
    for key in ("cfa", "lsda", "cie"):
        if obj[key] is not None:
            obj[key] = bytes.fromhex(obj[key])
    # JSON preserves lists rather than tuples. Compare the decoded table too.
    actual = {k: v for k, v in target.items() if k in obj}
    for k in ("types", "sites", "filters"):
        actual[k] = json.loads(dump(actual[k]))
    cause = unwind.cause(obj, actual)
    check(cause in ("equal", "padding") and obj["sites"] == actual["sites"]
          and obj["filters"] == actual["filters"], f"frame {a:#x}: {cause}")
    check(unwind.cause(dict(obj, range=obj["range"]-1), actual) == "range", "short frame")
    if obj["lsda"]:
        corrupt = bytes([obj["lsda"][0] ^ 1]) + obj["lsda"][1:]
        check("lsda" in unwind.differences(dict(obj, lsda=corrupt), actual), "LSDA mutation")
    return cause


def measure(row, body, image):
    a = row["start"]
    frame = image.frame(a)
    check(row["end"] == image.fdes[a]["end"] and len(body) == frame["range"] == EXTENT[a], "range")
    check(row["source_body_sha256"] == digest(body), "source digest")
    code = image.body(a, len(body))
    fields = row["relocations"]
    bind(a, code, fields)
    stats = compare(body, code, fields)
    check(stats["relocation_qualified"], "code")
    check(not compare(bytes([body[0]^1])+body[1:], code, fields)["relocation_qualified"], "opcode")
    for i, field in enumerate(fields):
        off = field["offset"]
        check(body[off:off+4] == bytes(4), "RELA placeholder")
        check(not compare(body, code, fields[:i]+fields[i+1:])["relocation_qualified"], "missing field")
        redirect = bytearray(code)
        redirect[off] ^= 1
        check(compare(body, redirect, fields)["relocation_qualified"], "masked redirect")
        try:
            bind(a, redirect, fields)
        except ValueError as error:
            check(str(error) == "redirect", "redirect control")
        else:
            raise ValueError("accepted redirect")
    if a == TX:
        for site in (0x2a00c7a, 0x2a01086):
            changed = bytearray(code)
            changed[site-a+1] ^= 1
            check(not compare(body, changed, fields)["relocation_qualified"], "Bytes dispatch")
    cause = compare_frame(a, dict(row["compiled_frame"]), frame)
    row.update(fde=frame["fde"], cie=frame["cie_va"], lsda=frame["lsda_va"], frame_result=cause,
               target_body_sha256=digest(code), **stats)


def check_all(image, packet, blob):
    check_slots(image)
    rows = packet["records"]
    check([r["start"] for r in rows] == list(EXTENT), "record order")
    cursor = 0
    for row in rows:
        check(row["source_offset"] == cursor, "offset")
        end = cursor + EXTENT[row["start"]]
        measure(row, blob[cursor:end], image)
        cursor = end
    check(cursor == len(blob), "trailing bytes")
    for mismatch, expected in zip(packet["gaps"] + packet["controls"], (ACCESS, TX, ENV), strict=True):
        check(mismatch["start"] == expected, "control address")
        size = image.fdes[expected]["end"]-expected
        check(size != mismatch["size"], "revisit control")
        mismatch.update(target_size=size, target_sha256=digest(image.body(expected, size)))
    check(packet["gaps"][0]["symbol"] == DIRECT[ACCESS], "direct clone")
    packet.update(target_sha256=unwind.SHA256, calls=CALLS, anchors=check_calls(image),
                  lock_sha256=LOCK, manifest_sha256=digest(manifest()),
                  sources={p.name: digest(p.read_bytes()) for p in sorted(HERE.glob("*.rs"))})


def shard(packet):
    proof = str(PACKET / DOC.name)
    windows = []
    for i, row in enumerate(packet["records"][:2]):
        a = row["start"]
        windows.append(dict(
            id=f"node115-i3922-simulation-clone-{a:x}", component="evm-rpc", target="node115",
            dependency="vendored-crates", label=f"eth_estimateGas REVM 41 {LABEL[a]} ({a:#x})",
            start=a, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=str(PACKET / BIN.name), encoding="binary", offset=row["source_offset"],
                        length=row["bytes"], body_sha256=row["source_body_sha256"]),
            source_kind="Independent clone model over published REVM 41 types, unplaced rustc 1.95.0 object",
            boundary_basis="Complete #115 .eh_frame FDE, STT_FUNC, unwind and estimateGas callers in check.py",
            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=windows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--cache", type=Path, default=ROOT / "work/i3922-simulation-transaction")
    args = parser.parse_args()
    image = unwind.load_target()
    print("RE-011 #3922 Linux x86-64 #115", unwind.SHA256)
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
        print("offline locked dependencies", LOCK, FEATURES)
        print(*RUSTC, "TxEnv cgu=16 thin LTO, Environment cgu=1 rlib, authorization cgu=1+5 thin LTO")
        cache = args.cache.resolve()
        cache.mkdir(exist_ok=True, parents=True)
        deps = libraries(cache)
        packet, blob = compile_all(cache, deps)
        check((packet, blob) == compile_all(cache, deps), "build drift")
        print("two independent probe builds agree")
        packet["controls"] = compile_all(cache, deps, True)[0]["gaps"]
    else:
        packet, blob = json.loads(DOC.read_bytes()), BIN.read_bytes()
    check_all(image, packet, blob)
    result, windows = dump(packet), dump(shard(packet))
    if args.write:
        DOC.write_bytes(result)
        BIN.write_bytes(blob)
        SHARD.parent.mkdir(parents=True, exist_ok=True)
        SHARD.write_bytes(windows)
    check(result == DOC.read_bytes() and blob == BIN.read_bytes(), "packet drift")
    live_shard = json.loads(SHARD.read_bytes())
    expected_shard = json.loads(windows)
    check(live_shard.get("schema_version") == expected_shard["schema_version"], "registry schema")
    check(len(live_shard["windows"]) == len(expected_shard["windows"]), "registry window count")
    for live_w, exp_w in zip(live_shard["windows"], expected_shard["windows"], strict=True):
        cur = live_w
        while cur != exp_w and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        check(cur == exp_w, "registry drift")
        check((live_w["start"], live_w["end"], live_w["target_body_sha256"]) ==
              (exp_w["start"], exp_w["end"], exp_w["target_body_sha256"]), "registry extent drift")
    for name in ("records", "gaps", "controls"):
        for r in packet[name]:
            if name == "records":
                print("new" if r["start"] in LABEL else "prior", hex(r["start"]), r["symbol"])
                print("bytes", r["bytes"], "raw", r["raw_equal_bytes"], "outside", r["equal_non_relocation_bytes"],
                      "frame", r["frame_result"], "LSDA sites", len(r["compiled_frame"]["sites"] or []))
                print("unplaced", r["source_body_sha256"], "target", r["target_body_sha256"])
                for f in r["relocations"]:
                    print(" +", hex(f["offset"]), f["kind"], f["symbol"], hex(f["reference"]),
                          hex(f["destination"]) if isinstance(f["destination"], int) else f["destination"])
            else:
                print(name, hex(r["start"]), "compiled", r["size"], r["sha256"], "target", r["target_size"])
    for source, dest, sites in CALLS:
        print(hex(source), "calls", hex(dest), "at", *map(hex, sites))
    print("rejected short frames, changed LSDA, opcodes, dispatches, missing and redirected fields")
    print("verified", len(LABEL), "new dependency windows,", sum(EXTENT[a] for a in LABEL), "bytes")


if __name__ == "__main__":
    main()
