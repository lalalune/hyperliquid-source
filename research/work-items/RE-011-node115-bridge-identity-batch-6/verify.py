"""Compare the two validator-set tuple encoders and their cleanup edges on node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

PREVIOUS = ROOT / "research/work-items/RE-011-node115-bridge-identity-batch-4"
spec = importlib.util.spec_from_file_location("pair_cleanup", PREVIOUS / "verify.py")
cleanup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cleanup)
FUNCTIONS = {
    "update": (0x44e8f00, 0x44e9694), "unlock": (0x44ea040, 0x44ea7f4),
    "outer": (0x44e1830, 0x44e19c1), "vector": (0x44e3500, 0x44e35c0),
    "recursive": (cleanup.TOKEN, cleanup.TOKEN + 401),
}
CALLS = [(0x4526230, 0x45263b1, 0x3676390), (0x3676390, 0x36763ac, 0x3b5eaf0),
         (0x3b5eaf0, 0x3b5ed5c, 0x44e8f00), (0x4526230, 0x4526ac5, 0x44ea040)]
GOT = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30, "encode_abi": 0x169e350,
       "handle_alloc_error": 0x141e251, "handle_error": 0x141e264, "panic_in_cleanup": 0x1680cab}


def build(directory):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", str(HERE / "Cargo.toml"), "--target-dir", directory,
                    "--lib", "--", "-C", "save-temps"], check=True, cwd=ROOT)
    found = {}
    for obj in (directory / "release/deps").glob("bridge_array_probe.bridge_array_probe.*.rcgu.o"):
        data = obj.read_bytes()
        secs = sections(data)
        tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
        symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
        strings = tables[".strtab"]

        def binding(info):
            n, _, _, idx, _, _ = symbols[info >> 32]
            name = strings[n:strings.index(0, n)].decode() if n else secs[idx]["name"]
            if "Token" in name:
                if name.startswith(".rodata."):
                    return "table"
                if "vec..Vec" in name:
                    return "vector"
                return "recursive" if ".llvm." in name else "outer"
            if name in ("_Unwind_Resume", "encode_abi", "_rjem_malloc", "_rjem_sdallocx"):
                return name
            key, = [k for k in GOT if name.endswith(k)]
            return key

        for idx, sec in enumerate(secs):
            name = sec["name"]
            if name in (".text.update", ".text.unlock"):
                key = name[6:]
            elif name.startswith(".text.") and "drop_in_place" in name and "Token" in name:
                if "vec..Vec" in name and ".llvm." in name:
                    continue
                key = "vector" if "vec..Vec" in name else "recursive" if ".llvm." in name else "outer"
            else:
                continue
            body = tables[name]
            require(key not in found and any(i == idx and info & 15 == 2 and pos == 0
                    and size == len(body) for _, info, _, i, pos, size in symbols), "extent")
            rows = []
            for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + name]):
                role = binding(info)
                kind = 9 if role in GOT else 2 if role == "table" else 4
                require(info & 0xffffffff == kind and add == -4, "unexpected RELA")
                rows.append(dict(offset=off, binding=role, type=kind, addend=add, width=4))
            jumps = []
            if key in ("outer", "recursive"):
                table = name.replace(".text.", ".rodata.")
                require(tables[table] == bytes(36), "switch extent")
                for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + table]):
                    require(info & 0xffffffff == 2 and off == len(jumps) * 4
                            and binding(info) == key, "wrong case target")
                    jumps.append(add - off)
                require(len(jumps) == 9, "switch count")
            found[key] = body, rows, jumps
    require(set(found) == set(FUNCTIONS), "missing symbol")
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == cleanup.SHA, "wrong target")
    secs = {s["name"]: s for s in sections(image)}
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    for start, end in FUNCTIONS.values():
        require(bounds[start] == end, "FDE extent")

    def read(name):
        s = secs[name]
        return image[s["offset"]:s["offset"] + s["size"]]

    text, base = read(".text"), secs[".text"]["address"]
    for caller, site, destination in CALLS:
        require(caller <= site and site + 5 <= bounds[caller], "caller extent")
        require(text[site - base] == 0xe8 and site + 5 +
                struct.unpack_from("<i", text, site + 1 - base)[0] == destination, "call edge")
    rela = list(struct.iter_unpack("<QQq", read(".rela.dyn")))
    got = secs[".got"]["address"]
    targets = {key: start for key, (start, _) in FUNCTIONS.items()}
    targets["_Unwind_Resume"] = 0x63f0a50
    for key, entry in GOT.items():
        slot, = [va for va, kind, add in rela if kind == 8 and add == entry
                 and got <= va < got + secs[".got"]["size"]]
        targets[key] = slot
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        compiled = build(Path(tmp))
    report = dict(sha256=cleanup.SHA, calls=CALLS,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  bindings={k: hex(v) for k, v in targets.items()}, functions={})
    files = {}
    for key in FUNCTIONS:
        body, rows, jumps = compiled[key]
        va = targets[key]
        target = text[va - base:bounds[va] - base]
        symbols = targets.copy()
        if jumps:
            symbols["table"] = cleanup.locate(read(".rodata"), secs[".rodata"]["address"], va, jumps)
        raw = compare(body, target, rows)
        placed = cleanup.place(body, rows, va, symbols)
        final = compare(placed, target, [])
        record = dict(start=va, end=bounds[va], jumps=jumps, table=symbols.get("table"),
                      source_sha256=digest(body), placed_sha256=digest(placed),
                      relocations=rows, object_comparison=raw, comparison=final)
        report["functions"][key] = record
        if key == "unlock":
            require(not raw["relocation_qualified"] and not final["raw_equal"], "unexpected nonce match")
            continue
        require(raw["relocation_qualified"] and final["raw_equal"], f"{key} mismatch")
        if key not in ("update", "outer"):
            continue
        require(len(rows) == (32 if key == "update" else 13), "unexpected fixup count")
        for i, row in enumerate(rows):
            shifted = rows.copy()
            shifted[i] = dict(row, addend=row["addend"] + 8)
            require(cleanup.place(body, shifted, va, symbols) != target, "shift undetected")
        swapped = dict(symbols, recursive=symbols["outer"])
        require(cleanup.place(body, rows, va, swapped) != target, "merged cleanup")
        mutations = [0x18, 0x54, 0x76, 0x132, 0x40e, 0x5b0] if key == "update" else [0, 4, 12, 35]
        for pos in mutations:
            bad = bytearray(body)
            bad[pos] ^= 1
            require(not compare(bad, target, rows)["relocation_qualified"], "missed opcode change")
        record.update(shifts_rejected=len(rows), mutations_rejected=mutations, merged_drop_rejected=True)
        files.update({key + ".o.bin": body, key + ".placed.bin": placed})
    files["records.json"] = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    for name, value in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, name + " drift")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
