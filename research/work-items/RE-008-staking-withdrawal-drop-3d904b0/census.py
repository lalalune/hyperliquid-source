"""RE-008 #3928. Bind both withdrawal cleanup layers to their exception call sites."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
STEP = ITEMS / "RE-008-staking-pending-step-3d6b810"


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pending = module("pending", STEP / "census.py")
lib, check, sha = pending.lib, pending.check, pending.sha
DROP, TREE, PARENT = pending.DROP, pending.TREE, pending.PARENT


def sites(data, start):
    """These two LSDAs use omitted LPStart and ULEB128 call sites."""
    index = 2

    def uleb():
        nonlocal index
        value = 0
        for shift in range(0, 35, 7):
            byte = data[index]
            index += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("oversized LSDA field")

    check(data[0] == 255 and data[1] in (255, 155), "LSDA encoding")
    if data[1] == 155:
        distance = uleb()
        check(index + distance <= len(data), "type table")
    check(data[index] == 1, "call-site encoding")
    index += 1
    size = uleb()
    end = index + size
    result = []
    while index < end:
        pc, length, pad, action = (uleb() for _ in range(4))
        result.append([start + pc, start + pc + length, start + pad if pad else 0, action])
    check(index == end <= len(data), "LSDA length")
    return result


def routes(table, expected):
    for pc, pad, action in expected:
        check([(p, a) for lo, hi, p, a in table if lo <= pc < hi] == [(pad, action)], "landing pad")


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("missed control")


def bounds(base):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        source = base + (STEP/"probe.rs").read_text(encoding="utf-8") + (HERE/"bounds.rs").read_text(encoding="utf-8")
        (Path(tmp)/"check.rs").write_text(source, encoding="utf-8")
        subprocess.run(lib.RUST + ["--cfg", "test", "-Aunused-imports", "check.rs"], cwd=tmp, check=True)
        result = subprocess.check_output(["./check"], cwd=tmp, text=True).strip()
        check(result == "14 complete drains and 648 injected report unwinds checked", "drain count")
        return result


def main():
    node = lib.Node()
    frames = {f["start"]: f for f in lib.frames_of(node.data)[1]}
    check(frames[DROP]["end"] == 0x3d906ee and frames[TREE]["end"] == 0x390b1fa, "extents")
    check(node.relative(pending.FREE) == 0x635de30 and node.relative(pending.PANIC) == 0x1680cab, "slots")
    check(node.read(pending.RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-pending.RESUME-6), "PLT")
    elf = lib.ELFFile(lib.io.BytesIO(node.data))
    slot, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
    check(slot["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
        slot["r_info_sym"]).name == "_Unwind_Resume", "JUMP_SLOT")
    base = "#[allow(dead_code)] mod l1_map {\n"+pending.BASE.read_text(encoding="utf-8")+"\n}\nuse l1_map::L1Map;\n"
    tests = bounds(base)
    print(tests)
    src = base + (STEP/"allocator.rs").read_text(encoding="utf-8") + (STEP/"probe.rs").read_text(encoding="utf-8")
    first = pending.run(node, frames, src)
    check(first == pending.run(node, frames, src), "two builds")
    step, peers, gaps = first
    parent, drop = peers[:2]
    check((parent["start"], drop["start"]) == (PARENT, DROP), "peers")
    check("drop_in_place" in drop["symbol"] and "Inspect" in drop["symbol"], "symbol")
    raw = bytes.fromhex(drop["raw"])
    target = node.read(DROP, len(raw))
    rows = drop["relocations"]
    dest = [int(r["destination"], 16) for r in rows]
    free = pending.FREE
    check(dest == [free, free, TREE, free, TREE, free, free, free, free, free, pending.RESUME], "edges")
    for r, op in zip(rows, ["4c8b35","ff15","e8","4c8b3d","e8","ff15","ff25",
                           "4c8b35","ff15","ff15","e8"], strict=True):
        p = r["offset"]
        check(raw[p-len(op)//2:p] == bytes.fromhex(op), "dispatch")
    check(all(parent["relocations"][i]["symbol"].removeprefix(".text.") == drop["symbol"] for i in (1,7,8,12)), "drop edges")
    mask = {i for r in rows for i in range(r["offset"], r["offset"]+4)}

    def same(buf):
        return len(buf) == len(raw) and all(a == b or i in mask for i,(a,b) in enumerate(zip(raw,buf)))

    hits = [hex(a) for a,f in frames.items() if f["end"]-a == len(raw) and same(node.read(a,len(raw)))]
    check(hits == [hex(DROP)] and not same(target[1:]) and not same(node.read(DROP+1,len(raw))), "boundary")
    for i in range(len(raw)):
        flipped = bytearray(target)
        flipped[i] ^= 1
        check(lib.place(raw, DROP, len(raw), rows, dest) != flipped, "placed mutation")
    for i in range(len(rows)):
        wrong = dest.copy()
        wrong[i] += 1
        check(lib.place(raw, DROP, len(raw), rows, wrong) != target, "destination")
    variants = {}
    for ty, length in [("u32", 574), ("u64", 602)]:
        source = src.replace("amount: u64,", f"amount: u64, extra: {ty},")
        check(source != src, "variant")
        funcs = lib.tools["build"](source, lib.tools["THIN"])
        fn, = [f for k, group in funcs.items() if "Inspect" in k and "drop_in_place" in k for f in group]
        data = fn[3].data()
        check(len(data) == length and (data == raw) == (ty == "u32"), "row width")
        variants[ty] = dict(raw=data.hex(), symbol=fn[2].name, relocations=lib.fields(fn))
        print("extra", ty, "bytes", len(data), "raw section unchanged", data == raw)
    pads = {}
    for record, expected in [
        (drop, [(0x3d9059e,0x3d906a5,0), (0x3d905ee,0x3d906a7,0)]),
        (parent, [(0x3d7047f,0x3d706fe,0), (0x3d70606,0x3d70702,0),
                  (0x3d706af,0x3d70700,0), (0x3d706c3,0x3d706f9,0),
                  (0x3d7070a,0x3d70731,1), (0x3d7073d,0x3d7074a,1)])]:
        start = record["start"]
        table = sites(bytes.fromhex(record["unwind"]["lsda"]), start)
        routes(table, expected)
        for pc, pad, action in expected:
            check(node.read(pc, 1) == b"\xe8", "protected call")
            rejected(routes, table, [(pc, pad+1, action)])
        pads[hex(start)] = table
    print("FDE hits", hits, "raw", drop["raw_equal"], "placed", len(raw), "fields", len(rows))
    print("LSDA routes checked for six collector calls and both tree steps")
    print("Tree same-build non-field differences", len(gaps[hex(TREE)]["non_field_differences"]))
    row = dict(drop, component="staking", dependency="rust-core", offset=0,
               symbol="Withdrawal Inspect<FlatMap> drop glue", compiler_symbol=drop["symbol"],
               target_body_sha256=sha(target), body_sha256=sha(raw))
    doc = dict(target_sha256=lib.NODE, source_sha256=sha(src.encode()), windows=[row],
               flags=lib.tools["FLAGS"]+lib.tools["THIN"], hits=hits, tests=tests, call_sites=pads, controls=variants,
               collector=parent, step_sha256=step["placed_sha256"], tree=gaps[hex(TREE)])
    for file, buf in [("bodies.bin",raw), ("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/file).write_bytes(buf)
        check((HERE/file).read_bytes() == buf, file)
    print(lib.NODE, "two builds and controls passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--register"]:
        registry = module("registry", ITEMS/"RE-008-alt-state-decoders/census.py")
        registry.HERE = HERE
        registry.register()
    else:
        main()
