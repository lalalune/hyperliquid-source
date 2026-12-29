"""RE-001 #3906. Compile diagnostic data and verify its #115 users offline."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INVENTORY = HERE.parent / "RE-001-node115-foundation-binary-inventory"
LOCATIONS = HERE.parent / "RE-001-node115-foundation-base-src-locations/target.json"
SHARD = ROOT / "research/data-windows/foundation-diagnostics.json"
COPIES = {
    "rayon": [0x466fe2, 0x60204f, 0x9198b3],
    "ordering": [0x469c49, 0x60206c, 0x7e13ec, 0x9198d0],
    "recursive": [0x469c61, 0x602084, 0x7e1404, 0x9198e8],
}

DEBUG_NAMES = {
    "CodeLocation": [0x465c29, 0x46709d, 0x5f7332, 0x601663, 0x7e16ae, 0x919605, 0x92ab2f],
    "LockId": [0x467033, 0x602172, 0x7e1606, 0x919a04],
    "LockLocation": [0x46707c, 0x602295, 0x7e1693, 0x919a50],
    "LockOrderWitness": [0x4545c0],
    "LockOrderingViolation": [0x46710c, 0x60236f, 0x7e1739, 0x919a96],
    "LogSettings": [0x467101],
    "ZipInnerArgs": [0x465c0c],
    "a_lock_code_location": [0x4670ac, 0x6022d1, 0x7e16bd, 0x919a6e],
    "b_lock_code_location": [0x4670c0, 0x6022e5, 0x7e16d1, 0x919a82],
    "call_location": [0x46708a, 0x6022a3, 0x7e16a1, 0x919a5e],
    "custom_dir": [0x4670f7],
    "deadlock_detection": [0x46703e, 0x60217d, 0x7e1611, 0x919a0f],
    "err_fln": [0x4670d9],
    "fln": [0x465c35, 0x4670a9, 0x5f733e, 0x6022b0, 0x7e16ba, 0x919a6b],
    "id": [0x467088, 0x6022a1, 0x7e169f, 0x919a5c],
    "inner": [0x467039, 0x7e160c, 0x919a0a],
    "level": [0x4670d4],
    "lock_a": [0x46713c, 0x60239f, 0x7e1769, 0x919ac6],
    "lock_b": [0x467142, 0x6023a5, 0x7e176f, 0x919acc],
    "log_to_stdout": [0x4670ea],
    "n_overflow_files": [0x453030],
    "remove_orig": [0x465c1e],
    "reverse_edge": [0x467121, 0x602384, 0x7e174e, 0x919aab],
    "reverse_witness": [0x46712d, 0x602390, 0x7e175a, 0x919ab7],
    "silent": [0x465c18],
    "stdout_fln": [0x4670e0],
    "throttle": [0x458db0],
}

def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, label):
    if not ok:
        raise ValueError(label)


def build(paths):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        lib = [(HERE / "probe.rs").read_text(encoding="utf-8")]
        for i, path in enumerate(sorted(paths)):
            check(path.startswith("base/src/") and ".." not in Path(path).parts, "source path")
            src = root / path
            src.parent.mkdir(exist_ok=True, parents=True)
            src.write_text(f"#[unsafe(no_mangle)] pub fn location_{i}() -> &'static core::panic::Location<'static> "
                           "{ core::panic::Location::caller() }\n", encoding="utf-8")
            lib.append(f'#[path = "{path}"] pub mod site{i};')
        (root / "probe.rs").write_text("\n".join(lib), encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib",
                        "--target=x86_64-unknown-linux-gnu", "-O", "--emit=obj",
                        "-Ccodegen-units=1", "probe.rs"], cwd=root, check=True)
        return (root / "probe.o").read_bytes()


def extract(obj, paths):
    elf = ELFFile(io.BytesIO(obj))
    check(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")
    result = {}
    merged = elf.get_section_by_name(".rodata.str1.1")
    check(merged["sh_flags"] == 0x32 and merged["sh_entsize"] == 1, "merge flags")
    strings = merged.data()
    for name, addr in paths.items():
        payload = name.encode() + b"\0"
        start = strings.index(payload)
        check(start == 0 or strings[start-1] == 0, "partial filename")
        result[addr] = ("Location file", name, strings[start:start+len(payload)])
    for rel in elf.iter_sections():
        if not rel.name.startswith(".rela.text."):
            continue
        name = rel.name.removeprefix(".rela.text.")
        if not (name.startswith("fmt_") or name in COPIES):
            continue
        [field] = [r for r in rel.iter_relocations() if r["r_info_type"] == 2]
        symbol = elf.get_section(rel["sh_link"]).get_symbol(field["r_info_sym"])
        sec = elf.get_section(symbol["st_shndx"])
        pos = symbol["st_value"] + field["r_addend"] + 4
        if name in COPIES:
            check(sec.name.startswith(".rodata.") and sec["sh_flags"] == 2 and pos == 0, name)
            for addr in COPIES[name]:
                result[addr] = ("Lock text", name, sec.data())
        else:
            check(sec.name == merged.name and 0 <= pos < len(strings), name)
            check(pos == 0 or strings[pos-1] == 0, "template boundary")
            end = strings.index(b"\0", pos) + 1
            check(end - pos == symbol["st_size"], "template size")
            result[int(name[4:], 16)] = ("Format template", name, strings[pos:end])
    # Debug derives emit ordinary slices and fixed-size mergeable constants.
    for sec in elf.iter_sections():
        if not sec.name.startswith(".rodata.") or sec["sh_flags"] not in (2, 0x12):
            continue
        step = sec["sh_entsize"] or sec["sh_size"]
        for pos in range(0, sec["sh_size"], step):
            raw = sec.data()[pos:pos+step]
            name = raw.decode("ascii")
            for addr in DEBUG_NAMES.get(name, ()):
                result[addr] = ("Debug label", name, raw)
    return result


def users(node, elf, targets):
    section = elf.get_section_by_name(".text")
    delta = section["sh_offset"] - section["sh_addr"]
    ends = {f["start"]: f["end"] for f in eh_frame_records(node)[1]}
    with (INVENTORY / "inventory.tsv").open() as f:
        owned = {int(r["start"], 16): int(r["end"], 16) for r in csv.DictReader(f, delimiter="\t")
                 if r["decision"] == "foundation"}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    result = {addr: [] for addr in targets}
    check(len(owned) == 5247, "inventory scope")
    for start, end in owned.items():
        check(ends.get(start) == end, f"FDE {start:#x}")
        # Decode whole instructions from the inventory start, never from a guessed disp32 position.
        for ins in md.disasm(node[start+delta:end+delta], start):
            if ins.mnemonic != "lea":
                continue
            src = ins.operands[1]
            if src.type != cs.x86.X86_OP_MEM or src.mem.base != cs.x86.X86_REG_RIP:
                continue
            addr = ins.address + ins.size + src.mem.disp
            if addr in targets:
                result[addr].append([hex(start), hex(ins.address), ins.bytes.hex()])
    return result


def sources(elf):
    rows = json.loads(LOCATIONS.read_bytes())["records"]
    rel = elf.get_section_by_name(".rela.dyn")
    slots = {r["r_offset"]: r["r_addend"] for r in rel.iter_relocations() if r["r_info_type"] == 8}
    ro = elf.get_section_by_name(".data.rel.ro")
    body = ro.data()
    paths, sites = {}, {}
    for row in rows:
        slot = int(row["address"], 16)
        addr = int(row["name_address"], 16)
        name = row["file"]
        check(slots[slot] == addr == paths.setdefault(name, addr), "Location pointer")
        check(struct.unpack_from("<QII", body, slot - ro["sh_addr"] + 8) ==
              (len(name.encode()), row["line"], row["column"]), "Location fields")
        sites.setdefault(addr, []).append(hex(slot))
    return paths, sites


def compare(actual, expected):
    check(actual == expected, "payload differs")


def measure(rebuild_twice):
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(node) == SHA, "target digest")
    elf = ELFFile(io.BytesIO(node))
    paths, sites = sources(elf)
    obj = build(paths)
    if rebuild_twice:
        check(obj == build(paths), "nonrepeatable build")
    parts = extract(obj, paths)
    check(len(parts) == 218 and len(paths) == 33, "probe count")
    refs = users(node, elf, set(parts))
    check(len({x for rows in sites.values() for x in rows}) == 247, "Location count")
    ro = elf.get_section_by_name(".rodata")
    data = ro.data()
    blob, rows = bytearray(), []
    mutations = 0
    for addr, (kind, name, payload) in sorted(parts.items()):
        pos = addr - ro["sh_addr"]
        size = len(payload)
        check(0 < pos < pos + size < len(data), "rodata range")
        if kind in ("Format template", "Location file"):
            check(data[pos-1] == 0 and payload.endswith(b"\0"), "merged extent")
        raw = data[pos:pos+size]
        compare(raw, payload)
        for offset in (0, size//2, size-1):
            corrupt = bytearray(payload)
            corrupt[offset] ^= 1
            try:
                compare(raw, corrupt)
            except ValueError:
                mutations += 1
            else:
                raise ValueError("accepted corruption")
        check(raw != data[pos-1:pos-1+size] and raw != data[pos+1:pos+1+size], "shift control")
        check(addr in sites or refs.get(addr), f"unreferenced {addr:#x}")
        rows.append(dict(address=hex(addr), kind=kind, source=name, offset=len(blob), size=size,
                         sha256=sha(raw), lea=refs.get(addr, []), locations=sites.get(addr, [])))
        blob.extend(payload)
    print(f"{len(rows)} objects, {len(blob)} raw-equal bytes, {mutations} flips rejected")
    print(f"{sum(map(len, refs.values()))} LEAs, {sum(map(len, sites.values()))} Location slots")
    return bytes(blob), dict(target_sha256=SHA, object_sha256=sha(obj),
                             inventory_sha256=sha((INVENTORY / "inventory.tsv").read_bytes()), records=rows)


def shard(records):
    windows = []
    prior = (HERE / "existing.tsv").read_text(encoding="utf-8").splitlines()[1:]
    covered = {int(line.split("\t")[0], 16) for line in prior}
    check(len(covered) == 93, "overlap snapshot")
    for r in records:
        if int(r["address"], 16) in covered:
            continue
        addr = int(r["address"], 16)
        size = r["size"]
        extent = ("entire non-merged Rust string section" if r["kind"] == "Lock text"
                  else "one complete merged string including final NUL")
        if r["kind"] == "Debug label":
            extent = "complete Debug string section or one SHF_MERGE constant of sh_entsize bytes"
        windows.append(dict(id=f"node115-foundation-diagnostic-{addr:x}", component="foundation",
            target="node115", label=f"{r['kind']} {r['source']} ({addr:#x})", section=".rodata",
            address=addr, size=size, target_body_sha256=r["sha256"],
            source=dict(path=REL+"/probe.bin", encoding="binary", offset=r["offset"],
                        length=size, body_sha256=r["sha256"]),
            source_kind="rustc 1.95.0 diagnostic probe using #115 text",
            boundary_basis=extent, evidence=REL+"/records.json", relocations=None))
    return dict(schema_version=1, windows=[], data_windows=windows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--twice", action="store_true")
    args = parser.parse_args()
    print("Node #115", SHA)
    blob, doc = measure(args.twice)
    files = {HERE/"probe.bin": blob, HERE/"records.json": (json.dumps(doc, indent=1)+"\n").encode(),
             SHARD: (json.dumps(shard(doc["records"]), separators=(",", ":"))+"\n").encode()}
    for path, expected in files.items():
        if args.write:
            path.write_bytes(expected)
        check(path.read_bytes() == expected, path.name)
    print("PASS", sha(blob))


if __name__ == "__main__":
    main()
