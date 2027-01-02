"""Issue #3909. Link the two smallest STATIC_CONFIG users, without running any ELF."""
import argparse
import bisect
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
from elf_index import sections
from fde_extents import eh_frame_records

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ELF = ROOT / "artifacts/node/115/hl-node"
FUNCTIONS = {0x15474D0: "scheduled_factor", 0x1568D80: "scratch_name_pair"}
SLOTS = (0x64E0918, 0x64E0F30, 0x64E23E0, 0x64E23E8, 0x64E23F0, 0x64E23F8,
         0x64E2400, 0x64E2408, 0x64E2418, 0x64F06C0, 0x6411208, 0x64111D8,
         0x64111F0, 0x6411420, 0x6411438, 0x4671D0, 0x63F8788, 0x6410CE8)


def index(image):
    require(digest(image) == SHA, "artifact digest")
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    sec = {s["name"]: s for s in sections(image)}
    rela = sec[".rela.dyn"]
    links = {a: b for a, k, b in struct.iter_unpack("<QQq", image[
        rela["offset"]:rela["offset"]+rela["size"]]) if k == 8}
    return frames, sec, links


def scan(frames):
    """Stream GNU objdump's direct RIP-relative annotations, including zero-hit roots."""
    pattern = "# (" + "|".join(f"{n:x}" for n in SLOTS) + ") "
    env = dict(os.environ, LC_ALL="C")
    with subprocess.Popen(["objdump", "-d", "-j", ".text", "-w", "--no-show-raw-insn",
                           "-Mintel", ELF], stdout=subprocess.PIPE, env=env) as proc:
        output = subprocess.check_output(["grep", "-E", pattern], stdin=proc.stdout, env=env)
        require(proc.wait() == 0, "disassembly incomplete")
    refs = {hex(n): [] for n in SLOTS}
    starts = sorted(frames)
    for line in output.decode().splitlines():
        require("[rip" in line, "unexpected reference")
        va = int(line.split(":")[0], 16)
        slot = int(line.split("#")[1].split()[0], 16)
        start = starts[bisect.bisect_right(starts, va)-1]
        require(start <= va < frames[start]["end"], "reference outside FDE")
        refs[hex(slot)].append([start, va])
    users = refs["0x64e0918"]
    owners = {s for s, _ in users}
    require((len(users), len(owners)) == (213, 188), "config references")
    require(set(sorted(owners, key=lambda a: frames[a]["end"]-a)[:2]) == set(FUNCTIONS),
            "smallest two callers")
    return refs


def bindings(obj, refs, image, sec, links):
    def at(va, length):
        area, = [s for s in sec.values() if s["type"] != 8 and s["flags"] & 2 and
                 s["address"] <= va and va+length <= s["address"]+s["size"]]
        pos = area["offset"]+va-area["address"]
        return image[pos:pos+length]

    def unique_pointer(dest):
        result, = [a for a, b in links.items() if b == dest]
        return result

    # Unique references to the already matched initializer and cell.
    cell = unique_pointer(0x17785F0)
    config = unique_pointer(cell)
    field = refs["config"]
    init, = obj.rels(field[2])
    require(init[:3] == (0, 1, 0) and "StaticConfig4load" in init[3][0], "initializer")
    require(field[4] == 88 and obj.section(field[2]) == at(cell, 88), "LazyLock storage")
    external = HERE.parent / "RE-002-node115-thinlto-external-slots-link/bindings.json"
    call, = [a for k, name, a in json.loads(external.read_bytes(), object_pairs_hook=_strict_object_pairs_269_0204)["bindings"]
             if k == 9 and name == refs["once"][0]]
    require(links[call] == 0x5C87D50, "Once::call")
    # Require the two vtable function sections to match the pinned closure pair.
    report = HERE.parent / "RE-015-i3909-cgu-reloc-placements/linked-comparison.json"
    known = {r["start"]: r for r in json.loads(report.read_bytes(), object_pairs_hook=_strict_object_pairs_269_0204)["records"]}
    vt = refs["vtable"][2]
    methods = list(obj.rels(vt))
    require([m[:3] for m in methods] == [(24, 1, 0), (32, 1, 0)], "vtable fields")
    vtable = unique_pointer(0x1774C80)-24
    require(unique_pointer(0x1774BF0) == vtable+32 and
            obj.section(vt) == at(vtable, 40), "vtable layout")
    for (_, _, _, ref), va in zip(methods, (0x1774C80, 0x1774BF0), strict=True):
        require(digest(obj.section(ref[2])) == known[va]["raw_compiled_sha256"], "method")
    # Adjacent std::sync::Once caller Location, including exact path and coordinates.
    loc = refs["location"][2]
    path, = obj.rels(loc)
    require(path[:2] == (0, 1), "path relocation")
    location = vtable + 40
    length, line, col = struct.unpack_from("<QII", obj.section(loc), 8)
    name = obj.section(path[3][2])[path[2]:path[2]+length]
    require((line, col) == (219, 20) and name.endswith(b"/std/src/sync/once.rs")
            and name == at(links[location], length) and obj.section(loc) == at(location, 24),
            "adjacent Location")
    table = obj.section(refs["factors"][2])
    ro = sec[".rodata"]
    data = at(ro["address"], ro["size"])
    require(len(table) == 79*8 and data.count(table) == 1, "unique factor table")
    return dict(config=config, once=call, vtable=vtable, location=location,
                factors=ro["address"]+data.index(table))


def link(va, raw, fields, targets):
    code = bytearray(raw)
    end = 0
    for off, kind, add, role in fields:
        require(end <= off <= len(raw)-4 and raw[off:off+4] == bytes(4), "field")
        require(kind == (9 if role in ("config", "once") else 2) and add == -4, "relocation")
        struct.pack_into("<i", code, off, targets[role]+add-va-off)
        end = off+4
    return bytes(code)


def generate(deps, image, frames, sec, links):
    prior = runpy.run_path(str(HERE.parent / "RE-001-node115-l1map-pairs/rebuild.py"))
    found = {}
    for path in deps.glob("factor_probe-*.global_constants-*.o"):
        obj = prior["NAME"]["Object"](path.read_bytes())
        for sym in obj.syms:
            if sym[1] != 2 or not sym[2]:
                continue
            for va, name in FUNCTIONS.items():
                if name+"17h" in sym[0]:
                    require(va not in found, "duplicate section")
                    found[va] = obj, sym
    records, source, linked = [], bytearray(), bytearray()
    for va, name in FUNCTIONS.items():
        obj, sym = found[va]
        raw = obj.section(sym[2])
        frame = frames[va]
        require(sym[3] == 0 and sym[4] == len(raw) == frame["end"]-va, "full FDE")
        fields, refs = [], {}
        for off, kind, add, ref in obj.rels(sym[2]):
            if kind == 9:
                role = "config" if "13STATIC_CONFIG" in ref[0] else "once"
            else:
                role = {632: "factors", 40: "vtable", 24: "location"}[len(obj.section(ref[2]))]
            require(role not in refs, "duplicate role")
            refs[role] = ref
            fields.append([off, kind, add, role])
        if not records:
            targets = bindings(obj, refs, image, sec, links)
            shared = {k: v for k, v in refs.items() if k != "factors"}
            owner = obj
        else:
            require(obj is owner and refs == shared, "different LazyLock inputs")
        code = link(va, raw, fields, targets)
        captured = prior["read_va"](image, va, len(raw))
        require(code == captured, "raw code")
        for role in refs:
            other = dict(targets)
            other[role] += 8
            require(link(va, raw, fields, other) != captured, "shift undetected")
        unwind = prior["profile"](image, frame, obj, sym, links)
        fde = bytearray.fromhex(unwind["source_fde"])
        f = frame["fde"]
        struct.pack_into("<Ii", fde, 4, f+4-frame["cie"], va-f-8)
        require(not frame["lsda"] and fde.hex() == unwind["target_fde"], "unwind")
        records.append(dict(**frame, name=name, offset=len(source), fields=fields,
                            source_sha256=digest(raw), linked_sha256=digest(code),
                            fde_sha256=digest(fde), before=sum(x == y for x, y in zip(raw, code))))
        source.extend(raw)
        linked.extend(code)
    return {"target_sha256": SHA, "targets": targets, "records": records}, source, linked


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = ELF.read_bytes()
    frames, sec, links = index(image)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build:
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml"], check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=build, RUSTFLAGS="-Csave-temps"))
        report, source, linked = generate(Path(build)/"release/deps", image, frames, sec, links)
    refs = scan(frames)
    for name, data in [("records.json", (json.dumps(report, indent=2)+"\n").encode()),
                       ("xrefs.json", (json.dumps(refs, sort_keys=True)+"\n").encode()),
                       ("source.bin", source), ("linked.bin", linked)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name+" changed")
        print(name, digest(data))
    for row in report["records"]:
        print(hex(row["start"]), row["before"], "->", row["end"]-row["start"],
              "bytes,", len(row["fields"]), "shift failures")


if __name__ == "__main__":
    main()
