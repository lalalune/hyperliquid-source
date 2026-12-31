"""Static #115 FDE, ELF relocation and linked jump-table comparisons."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from action_wire_signing_digest_115 import Image, load_image
import action_wire_signing_digest_115 as model
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ACTIVE = ROOT / "src/action-wire/src"
PREVIOUS = HERE.parent / "RE-010-node115-action-logic-byte-matches/std_logic"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
TABLES = [(0x36c2fa0, "delay_priority", 0x18, 0x79ab60),
          (0x36c3000, "is_not_exempt", 0x17, 0x79acd0),
          (0x36c5680, "is_alo_only", 0x1c, 0x79b400)]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def write_sources(directory):
    # Reuse only the earlier independently authored enum and three methods.
    # Replace both predicate placeholders at their call sites.
    prior = (PREVIOUS / "main.rs").read_text()
    types = (PREVIOUS / "e2b_lib.rs").read_text()
    fields = types[types.index("#[repr(C)]\npub struct SingleModifyAction"):types.index("#[inline(never)]\npub fn ext_order")]
    enums = prior[prior.index("#[repr(u64)]\npub enum Inner134"):prior.index("#[inline(never)]\npub fn local_batch_alo")]
    predicate = prior[prior.index("#[inline(never)]\npub fn e2b_action_is_alo_only"):]
    predicate = predicate[:predicate.index("\n}") + 2]
    body = (fields + enums + predicate).replace("A88(OrderAction)", "A88(Batch)").replace(
        "Vec<ModifyWire56>", "Vec<delay::OrderWire>").replace("local_batch_alo(", "delay::orders_alo_only(")
    module = (ACTIVE / "delay.rs").read_text().split("/// Payloads read")[0]
    (directory / "delay.rs").write_text(module[module.index("#[repr(C"):])
    modules = f'''#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path="{ACTIVE}/variants.rs"] mod variants;
mod delay;

'''
    (directory / "lib.rs").write_text(modules + f'#[path="{HERE}/batch.rs"] pub mod batch;\n')
    (directory / "main.rs").write_text(modules + "use e2b_lib::batch::*;\n" + body + """
fn main() {
    use std::hint::black_box;
    let action = black_box(Action::A86);
    black_box(e2b_action_delay_priority(&action));
    let check: fn(&Action) -> bool = e2b_action_is_not_exempt;
    black_box(black_box(check)(&action));
    black_box(e2b_action_is_alo_only(&action));
}
""")


def build(directory):
    write_sources(directory)
    def compile_rust(*args):
        subprocess.run([*RUST, *args], cwd=directory, check=True)
    compile_rust("--crate-type=lib", "--crate-name=e2b_lib", "--emit=obj,link", "lib.rs")
    compile_rust("--crate-name=action_logic_std", "--extern=e2b_lib=libe2b_lib.rlib",
                 "-Clto=thin", "main.rs")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "--lib",
                    "--manifest-path", str(ACTIVE.parent / "Cargo.toml"), "--target-dir", str(directory),
                    "--", "-Coverflow-checks=yes", "--emit=obj"], cwd=ROOT, check=True)
    active, = (directory / "release/deps").glob("action_wire-*.o")
    return directory / "action_logic_std", active, directory / "e2b_lib.o"


def block(image, start, size):
    offset = image.offset(start)
    require(image.offset(start + size - 1) == offset + size - 1, "incomplete block")
    return image.blob[offset:offset + size]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dest(data, va, field):
    return va + field + 4 + struct.unpack_from("<i", data, field)[0]


def offsets(raw, table, entry):
    return [table + n - entry for n in struct.unpack("<92i", raw)]


def extracted(obj, fragment):
    data = obj.read_bytes()
    secs = sections(data)
    sec, = [s for s in secs if s["name"].startswith(".text.") and fragment in s["name"]]
    raw = data[sec["offset"]:sec["offset"] + sec["size"]]
    relocs = []
    for rel in secs:
        if rel["name"] == ".rela" + sec["name"]:
            for off in range(rel["offset"], rel["offset"] + rel["size"], 24):
                offset, info, addend = struct.unpack_from("<QQq", data, off)
                relocs.append(dict(offset=offset, kind=info & 0xffffffff, addend=addend))
    return raw, relocs


def equivalent(original, rebuilt, fields):
    require(len(original) == len(rebuilt), "unequal extent")
    differences = [i for i, (a, b) in enumerate(zip(original, rebuilt)) if a != b]
    require(all(any(f <= d < f + 4 for f in fields) for d in differences), "unexpected body change")
    return differences


def inspect(image, paths):
    binary, active, batch = paths
    linked = Image(binary.read_bytes())
    names = subprocess.check_output(["nm", "-CS", str(binary)], text=True)
    symbols = {}
    for line in names.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ("t", "T"):
            symbols[parts[3]] = int(parts[0], 16), int(parts[1], 16)
    reports, records, tables = [], [], []
    for va, label, field, table in TABLES:
        start, size = symbols["action_logic_std::e2b_action_" + label]
        require(image.exact_fde(va) == (va, va + size), "FDE " + label)
        target, source = block(image, va, size), block(linked, start, size)
        require(dest(target, va, field) == table, "wrong RIP table")
        local = dest(source, start, field)
        t, s = block(image, table, 368), block(linked, local, 368)
        arms = offsets(t, table, va)
        require(arms == offsets(s, local, start) and all(0 <= x < size for x in arms), label)
        tables.append(arms)
        fields = [field]
        if label == "is_alo_only":
            fields.extend((0x57, 0x77))
            require(image.relative()[dest(target, va, 0x57)] == 0x41d5d10, "batch slot")
            require(linked.relative()[dest(source, start, 0x57)] == symbols["e2b_lib::batch::ext_order_is_alo_only"][0], "rebuilt batch")
            require(dest(target, va, 0x77) == 0x38ffea0, "order edge")
            require(dest(source, start, 0x77) == symbols["action_logic_std::delay::orders_alo_only"][0], "rebuilt order")
        reports.append(dict(name=label, start=va, source_va=start, target=target.hex(), linked=source.hex(),
                            displacement_fields=fields, differences=equivalent(target, source, fields),
                            table=table, linked_table=local, target_table_hex=t.hex(), linked_table_hex=s.hex()))
    rebuilt = b""
    for va, path, fragment, name in (
            (0x38ffea0, active, "15orders_alo_only", "action_logic_std::delay::orders_alo_only"),
            (0x41d5d10, batch, "21ext_order_is_alo_only", "e2b_lib::batch::ext_order_is_alo_only")):
        start, size = symbols[name]
        require(image.exact_fde(va) == (va, va + size), "helper FDE")
        target = block(image, va, size)
        source, relocs = extracted(path, fragment)
        raw = block(linked, start, size)
        fields = []
        if va == 0x41d5d10:
            fields = [32]
            require(relocs == [dict(offset=32, kind=4, addend=-4)], "batch relocation")
            require(dest(target, va, 32) == 0x42320d0, "error drop")
            require(dest(raw, start, 32) == symbols["e2b_lib::batch::release"][0], "linked drop")
        else:
            require(relocs == [], "unexpected relocation")
        records.append(dict(start=va, end=va+size, symbol=name, source_offset=len(rebuilt),
                            source_body_sha256=sha(source), target_body_sha256=sha(target),
                            relocations=relocs, target_hex=target.hex(), linked_hex=raw.hex(),
                            differences=equivalent(target, source, fields),
                            linked_differences=equivalent(target, raw, fields)))
        rebuilt += source
    rows = ["index\tpriority\tis_not_exempt\talo"]
    for i, (p, e, a) in enumerate(zip(*tables)):
        priority = {0x25: 2, 0x4b: 0, 0x4e: 1, 0x30: "inner"}[p]
        exempt = {0x24: 1, 0x25: 0}[e]
        alo = {0x29: "false", 0x4d: "batch", 0x80: "modify", 0x5b: "order", 0x30: "inner"}[a]
        rows.append(f"{i}\t{priority}\t{exempt}\t{alo}")
    report = dict(target_sha256=TARGET, records=records, existing_dispatch=reports)
    return {"records.json": json.dumps(report, indent=2, sort_keys=True) + "\n", "rebuilt.hex": rebuilt.hex()+"\n",
            "dispatch.tsv": "\n".join(rows)+"\n"}


def check_records(image):
    rig = model.Rig(image)
    m, ptr, rows = rig.m, model.ACT, model.STR_AREA
    rig.real_extra.add(0x42320d0)
    rig.set_mode(True)
    results = []
    for size, helper in [(56, 0x38ffea0), (80, 0x41d5d10)]:
        for count in (0, 1, 4, 10000, 10001):
            for bad, field, value in [(-1, 0, 0), (0, 9, 3), (2, 9, 1), (3, 0, 255)]:
                if bad >= count:
                    continue
                rig.reset()
                row = bytearray([0xff] * size)
                row[size-56], row[size-47] = 0, 2
                data = row*count
                if bad >= 0:
                    data[bad*size + size-56 + field] = value
                m.memory.put_bytes(rows, data)
                header = (rows, rows+size*count) if size == 56 else (count, rows, count)
                m.memory.put_bytes(ptr, struct.pack("<" + "Q"*len(header), *header))
                m.run(helper, {model.RDI: ptr})
                result = m.regs[model.RAX] & 255
                require(result == (count > 0 and bad == -1 and (size == 56 or count <= 10000)), "predicate")
                advance = "-"
                if size == 56:
                    advance = m.memory.read(ptr, 8) - rows
                    require(advance == (count if bad == -1 else bad+1)*size, "iterator advance")
                results.append((hex(helper), count, bad, field, value, result, advance))
    # The oversized case reaches the return in the real 0x158 drop arm.
    require(0x423228a in m.cache, "0x158 drop edge")
    return "entry\trows\tbad_index\tfield\tvalue\tresult\tadvance\n" + "".join(
        "\t".join(map(str, row)) + "\n" for row in results)


def main():
    image = load_image(expected=TARGET)
    print("RE-010-node115-action-delay-bindings", TARGET, flush=True)
    records = check_records(image)
    path = HERE / "orders.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(records)
    require(path.read_text() == records, "order records")
    print(len(records.splitlines())-1, "predicate cases including 0x158 drop", flush=True)
    for pass_id in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as name:
            data = inspect(image, build(Path(name)))
        for filename, text in data.items():
            path = HERE / filename
            if pass_id == 0 and sys.argv[1:] == ["--write"]:
                path.write_text(text)
            require(path.read_text() == text, "drift in " + filename)
            print(pass_id+1, filename, sha(text.encode()))
    for start, end in ((0x38ffea0, 0x38ffef1), (0x41d5d10, 0x41d5d8c)):
        original = block(image, start, end-start)
        mutant = bytearray(original)
        mutant[0] ^= 1
        try:
            equivalent(original, mutant, [32] if start == 0x41d5d10 else [])
        except ValueError:
            continue
        raise ValueError("accepted opcode mutation")
    print("PASS 276 table entries, order 81 raw, batch 120 + one 4-byte PLT32, two opcode controls")


if __name__ == "__main__":
    main()
