"""Rebuild the formatter and bind its compiler relocations to node #115 data and code."""
import argparse
import json
import re
from pathlib import Path
import runpy
import struct
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LIFE = runpy.run_path(str(HERE.parent / "RE-001-node115-held-lifecycle/rebuild.py"))
PREV = LIFE["PREV"]
Object, sha, read_va, require = (PREV[k] for k in ("Object", "sha", "read_va", "require"))
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True
INNER = 0x1551df0
REGISTRY = 0x64f0130
# These are the non-local calls/addresses in the inner formatter's ET_REL section.
GOT = {
    0x64e0fd8: ("16lock_shared_slow", 0x5bb1a60),
    0x64e0fe8: ("18unlock_shared_slow", 0x5bb2110),
    0x64e0a98: ("7Display3fmt", 0x1689420),
    0x64df4b8: ("stdio7__eprint", 0x5c9b900),
    0x64df6e8: ("12format_inner", 0x141e3a0),
    0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df6f0: ("4core3fmt5write", 0x1680500),
    0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64df9f0: ("4Once4call", 0x5c87d50),
    0x64df498: ("12handle_error", 0x141e264),
    0x64df4c0: ("16panic_in_cleanup", 0x1680cab),
}
FORMATS = {0x447b71: b"\x10bad lock_id_ref \xc0\x01\n\0", 0x435662: b"\x08unknown(\xc0\x01)\0",
           0x4336a3: b"\x03Id(\xc0\x02, \xc0\x02, \xc0\x01)\0"}
# Native field slots in source order, with the size of the Rust Debug trait object payload.
FIELDS = {
    0x1544000: [(b"inner", 0x63fddf8, 32, INNER), (b"deadlock_detection", 0x63fde18, 8, 0x15ea2d0)],
    0x15440e0: [(b"id", 0x63fddf8, 32, INNER), (b"call_location", 0x63fde50, 8, 0x1500880)],
    0x1500880: [(b"fln", 0x63fc330, 16, 0x15eb8d0), (b"line", 0x63fc350, 8, 0x15eb2a0)],
}


def name(obj, sym):
    return (sym[0] or obj.secs[sym[2]]["name"]).removeprefix(".text.")


def build(out, manifest=HERE / "Cargo.toml"):
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--manifest-path", manifest,
                    "--locked", "--offline", "--release", "--target-dir", out,
                    "--", "-C", "relocation-model=pie", "-C", "save-temps=yes"], cwd=ROOT, check=True)
    paths = sorted((out / "release/deps").glob("lock_name_comparison-*.lock_name_comparison.*.rcgu.o"))
    require(paths, "ThinLTO crate objects")
    return [Object(path.read_bytes()) for path in paths]


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115")
    _, extents, _ = PREV["fde_extents"](image)
    frames = {f["start"]: f for f in extents if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)
    imports = LIFE["dynamic_symbols"](image)
    objects = build(out)
    symbols = {}
    for obj in objects:
        for sym in obj.syms:
            if sym[0] and sym[2] and sym[1] in (1, 2):
                symbols.setdefault(sym[0], []).append((obj, sym))

    def resolve(obj, ref):
        if ref[2]:
            return obj, ref
        found, = symbols[ref[0]]
        return found

    def body(frame, obj, sym):
        actual = read_va(image, frame, frames[frame]["end"] - frame)
        code = obj.symbol_bytes(sym)
        rs = obj.rels(sym[2])
        rels = [dict(offset=x, kind=k, width=4, addend=a) for x, k, a, _ in rs]
        result = PREV["compare"](code, actual, rels)
        require(result["relocation_qualified"], f"whole symbol at {frame:#x}: {result}")
        cfi = LIFE["program_frames"](image, frames[frame], obj, sym)
        source_cie, target_cie = (bytes.fromhex(cfi[k]) for k in ("source_cie", "target_cie"))
        if frame == INNER:
            eh_idx = obj.by_name[".eh_frame"]
            field, = (off for off, kind, add, ref in obj.rels(eh_idx)
                      if kind == 2 and add == 0 and ref[2] == sym[2])
            fde_start = field - 8
            cie_start = fde_start + 4 - struct.unpack_from("<I", obj.section(eh_idx), fde_start+4)[0]
            pos, kind, add, ref = next(r for r in obj.rels(eh_idx) if r[0] == cie_start+19)
            require(kind == 2 and add == 0 and name(obj, ref) == "DW.ref.rust_eh_personality", "CIE RELA")
            _, target_ref, add = data_pointer(obj, ref, 0)
            slot = frames[frame]["cie"] + 19 + struct.unpack_from("<i", target_cie, 19)[0]
            require(name(obj, target_ref) == "rust_eh_personality" and add == 0 and slot == 0x64efa28
                    and links[slot] == 0x5cad7b0, "CIE personality")
            require(source_cie == target_cie[:19] + bytes(4) + target_cie[23:], "CIE personality field")
            cfi["personality"] = dict(source="rust_eh_personality", slot=hex(slot), target=hex(links[slot]))
        else:
            require(source_cie == target_cie, "CIE")
        return dict(start=hex(frame), symbol=sym[0], body_sha256=sha(code), native_sha256=sha(actual),
                    relocations=rels, comparison=result, unwind=cfi)

    def refs(obj, sym, va):
        # Operand ends differ from instruction ends for CMP [rip+disp32], imm8.
        insns = list(MD.disasm(obj.symbol_bytes(sym), va))
        for off, kind, add, ref in obj.rels(sym[2]):
            ins, = (i for i in insns if va + off in (i.address+i.disp_offset, i.address+i.imm_offset)
                    and i.address <= va + off < i.address+i.size)
            after = ins.address + ins.size - (va+off)
            disp, = struct.unpack("<i", read_va(image, va+off, 4))
            yield off, kind, add+after, ref, ins.address+ins.size+disp

    def source_bytes(obj, ref, delta, size):
        owner, s = resolve(obj, ref)
        pos = s[3] + delta
        return owner.section(s[2])[pos:pos+size]

    def data_pointer(obj, ref, relative):
        owner, s = resolve(obj, ref)
        _, kind, add, dest = next(r for r in owner.rels(s[2]) if r[0] == s[3]+relative)
        require(kind == 1, "source R_X86_64_64")
        return owner, dest, add

    def symbol_pair(label):
        pair, = symbols[label]
        return pair

    inner_name, = (n for n in symbols if "Debug" in n and "name..LockIdRef" in n)
    obj, sym = symbol_pair(inner_name)
    packet = body(INNER, obj, sym)
    raw = obj.symbol_bytes(sym)
    edges, functions = [], {INNER: (obj, sym)}
    for off, kind, delta, ref, dst in refs(obj, sym, INNER):
        label = name(obj, ref)
        edge = dict(offset=off, source_symbol=label, operand=hex(dst))
        if "5NAMES" in label:
            require(kind == 2 and dst == REGISTRY+delta and delta in (0, 8, 16, 32, 40), "registry field")
            require(source_bytes(obj, ref, 0, 48) == read_va(image, REGISTRY, 48), "LazyLock initializer")
            own, fn, a = data_pointer(obj, ref, 0)
            require(a == 0 and links[REGISTRY] == 0x154d220 and "7default" in name(own, fn), "initializer")
            functions[links[REGISTRY]] = symbol_pair(name(own,fn))
            edge["field_offset"] = delta
        elif dst in GOT:
            marker, target = GOT[dst]
            require(kind == 9 and delta == 0 and marker in label and links[dst] == target, label)
            edge["target"] = hex(target)
        elif dst in (0x64df9f8, 0x64df508):
            require(kind == 9 and imports[dst] == label == {0x64df9f8:"bcmp", 0x64df508:"memcpy"}[dst], label)
        elif dst in FORMATS:
            literal = FORMATS[dst]
            require(kind == 2 and source_bytes(obj,ref,delta,len(literal)) == read_va(image,dst,len(literal)) == literal,
                    "format string")
            edge["bytes"] = literal.hex()
        elif dst in (0x15433a0, 0x15eba90, 0x1500880):
            require(kind == 2 and delta == 0, "callback address")
            functions[dst] = symbol_pair(label)
        elif dst == 0x63fdb88:
            require(kind == 2 and source_bytes(obj, ref, delta, 32) == read_va(image, dst, 32), "Once vtable")
            own, fn, a = data_pointer(obj, ref, 24)
            require(a == 0 and "vtable.shim" in name(own,fn) and links[dst+24] == 0x154d100, "Once shim")
            edge["call_once"] = hex(links[dst+24])
        elif dst == 0x63fdad0:
            require(kind == 2 and source_bytes(obj,ref,delta,24) == read_va(image,dst,24), "Once Location")
            size, line, col = struct.unpack("<QII",read_va(image,dst+8,16))
            own, ref, a = data_pointer(obj,ref,0)
            path = source_bytes(own,ref,a,size)
            require(path == read_va(image,links[dst],size) and path.endswith(b"/library/std/src/sync/once.rs")
                    and (line,col) == (219,20), "Once source path")
            edge["location"] = [path.decode(),line,col]
        else:
            require(kind == 4 and label == "_Unwind_Resume" and dst == 0x63f0a50, "PLT call")
            stub = read_va(image,dst,6)
            require(stub[:2] == b"\xff\x25" and imports[dst+6+struct.unpack_from("<i",stub,2)[0]] == label, "PLT import")
        edges.append(edge)
    require(len(edges) == 38, "complete inner RELA table")
    packet["edges"] = edges

    fields = []
    for va, title in [(0x1544000,b"LockId"), (0x15440e0,b"LockLocation"), (0x1500880,b"CodeLocation")]:
        matches = []
        for obj0 in objects:
            for s in obj0.syms:
                if s[1] != 2 or s[4] != frames[va]["end"]-va:
                    continue
                _, _, d, ref, dst = next(refs(obj0,s,va))
                if source_bytes(obj0,ref,d,len(title)) == read_va(image,dst,len(title)) == title:
                    matches.append((obj0,s))
        pair, = matches
        owner, s = pair
        require(functions.get(va,pair) == pair, "formatter identity")
        functions[va] = pair
        rels = list(refs(owner,s,va))
        for idx, (literal,vtable,size,method) in zip((1,4),FIELDS[va],strict=True):
            _, k, d, textref, dst = rels[idx]
            require(k == 2 and source_bytes(owner,textref,d,len(literal)) == read_va(image,dst,len(literal)) == literal,
                    "field name")
            _, k, d, ref, dst = rels[idx+1]
            require(k == 2 and d == 0 and dst == vtable, "field vtable operand")
            header = struct.pack("<4Q",0,size,8,0)
            require(source_bytes(owner,ref,d,32) == read_va(image,dst,32) == header, "Debug vtable layout")
            own, fn, a = data_pointer(owner,ref,24)
            callback = symbol_pair(name(own,fn))
            require(a == 0 and links[dst+24] == method and functions.get(method,callback) == callback, "Debug method")
            functions[method] = callback
            fields.append(dict(parent=hex(va), field=literal.decode(), vtable=hex(dst), payload_size=size,
                               align=8, target=hex(method), source_symbol=callback[1][0]))
    others = [body(va,*functions[va]) for va in sorted(functions) if va != INNER]
    # Also test an immediate corruption through the same whole-body comparator.
    require(raw[490:494] == bytes.fromhex("48c1c514"), "20-bit rotation")
    control = bytearray(raw)
    control[493] = 26
    changed = PREV["compare"](control,read_va(image,INNER,len(raw)),packet["relocations"])
    require(changed["non_relocation_difference_offsets"] == [493], "rotation mutation")
    output = dict(target_sha256=sha(image), compiler=subprocess.check_output(["rustc","+1.95.0","-vV"], text=True).strip(),
                  lockfile_sha256=sha((HERE/"Cargo.lock").read_bytes()), fields=fields, windows=[packet,*others],
                  rotation_control=changed["non_relocation_difference_offsets"])
    (out/"comparison.json").write_text(json.dumps(output,indent=2)+"\n", encoding="utf-8")
    (out/"formatter.bin").write_bytes(raw)
    print(f"{len(raw)} formatter bytes, {len(edges)} bound operands, {len(fields)} field references, {len(others)} companion FDEs")


def verify_replay(original, replay):
    """Compare two validated object builds while retaining their raw names and frame records."""
    aliases = {}
    reverse = {}

    def symbol(expected, actual):
        def stem(label):
            label = re.sub(r"17h[0-9a-f]{16}E$", "17h<E>", label)
            return re.sub(r"(?<=\.Lanon\.)[0-9a-f]{32}(?=\.)", "<unit>", label)

        require(stem(expected) == stem(actual), "compiler symbol name")
        require(aliases.setdefault(expected, actual) == actual
                and reverse.setdefault(actual, expected) == expected, "compiler symbol binding")

    def compare_record(expected, actual):
        require(type(actual) is type(expected), "record value type")
        if isinstance(expected, dict):
            require(expected.keys() == actual.keys(), "record keys")
            for key, value in expected.items():
                if key in ("symbol", "source_symbol"):
                    symbol(value, actual[key])
                elif key == "source_fde":
                    # DWARF's 4-byte CIE back-pointer depends on the order of records in
                    # this compiler object's .eh_frame. program_frames resolves both CIEs.
                    left, right = bytes.fromhex(value), bytes.fromhex(actual[key])
                    require(left[:4] == right[:4] and left[8:] == right[8:], "source FDE")
                else:
                    compare_record(value, actual[key])
        elif isinstance(expected, list):
            for left, right in zip(expected, actual, strict=True):
                compare_record(left, right)
        else:
            require(expected == actual, "replayed value differs")

    compare_record(original, replay)


def check_other_release(out):
    # Use the same source and profile. Only the direct hash dependency changes.
    manifest_dir = out / "version-control"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest = manifest_dir / "Cargo.toml"
    config = (HERE / "Cargo.toml").read_text(encoding="utf-8").replace('=2.1.0', '=2.1.1')
    config = config.replace('path = "harness.rs"', f'path = "{HERE}/harness.rs"')
    config = config.replace('../../../src/node115-base', str(ROOT / 'src/node115-base'))
    manifest.write_text(config, encoding="utf-8")
    (manifest_dir / "Cargo.lock").write_bytes((HERE / "Cargo.lock").read_bytes())
    subprocess.run(["cargo", "+1.95.0", "update", "--offline", "--manifest-path", manifest,
                    "-p", "rustc-hash", "--precise", "2.1.1"], check=True)
    control_objects = build(out / "control-build", manifest)
    (obj, sym), = ((o, s) for o in control_objects for s in o.syms
                   if s[1] == 2 and "Debug" in s[0] and "name..LockIdRef" in s[0])
    control = obj.symbol_bytes(sym)
    source = (out / "formatter.bin").read_bytes()
    offsets = [i for i, (a,b) in enumerate(zip(control,source,strict=True)) if a != b]
    require(offsets == [493] and control[493] == 26 and source[493] == 20, "released-hasher distinction")
    (out / "rustc-hash-2.1.1.bin").write_bytes(control)
    print(f"rustc-hash 2.1.1 produced {len(control)} bytes, differing from the positive build only at +0x1ed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir",type=Path)
    parser.add_argument("--also-check-hash-release", action="store_true")
    args = parser.parse_args()
    directory = args.build_dir.resolve()
    run(directory)
    verify_replay(json.loads((HERE / "comparison.json").read_bytes()),
                  json.loads((directory / "comparison.json").read_bytes()))
    print("Committed formatter and companion records verified across checkout-local symbol and CIE placement")
    if args.also_check_hash_release:
        check_other_release(directory)
