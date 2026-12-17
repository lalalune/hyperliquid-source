"""Static #115 exchange FromIterator comparison and census registration."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/map-cleanups"
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from fde_extents import eh_frame_records, uleb

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-exchange-map-cleanups-"
# start -> end, outer call, inner call, GOT slot, resolved call destinations
SPECS = {
    0x2CFB5E0: (0x2CFB744, 0x2C5B781, 0x278502A, 0x64E7FC8,
                (0x2360B40, 0x2319FE0, 0x23A69C0, 0x24D3BD0, 0x26CDD20,
                 0x4F44320, 0x2DDF890, 0x63F0A50, 0x2DE4D20, 0x63F0A50)),
    0x2CFCF00: (0x2CFD051, 0x28D2835, 0x278550F, 0x64E8030,
                (0x237D110, 0x231A5E0, 0x23A59B0, 0x24D29B0, 0x26CF430,
                 0x4F3C480, 0x2E04250, 0x63F0A50, 0x2DDA400, 0x63F0A50)),
}
ROLES = ("SpecFromIter", "dedup_by", "BTreeMap", "shrink_to", "insertion_sort_shift_left",
         "driftsort_main", "drop_in_place$LT$alloc..vec..Vec", "_Unwind_Resume",
         "drop_in_place$LT$alloc..collections..vec_deque..VecDeque", "_Unwind_Resume")


def build(name, tsp):
    out = WORK / name
    env = dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
    cmd = ["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
           "-j", "5", "--manifest-path", HERE / "probe/Cargo.toml", "-p", "exch",
           "--lib", "--target-dir", out, "--", "-Csave-temps"]
    if tsp:
        cmd.append("-Cllvm-args=-enable-ext-tsp-block-placement")
    subprocess.run(cmd, cwd=ROOT, check=True, env=env)
    found = {}
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        with path.open("rb") as fp:
            elf = ELFFile(fp)
            for section in elf.iter_sections():
                key = section.name
                if not key.startswith(".text.") or not (
                        ("l1x..L1Map" in key and "FromIterator" in key) or "8dedup_by" in key):
                    continue
                size = section.data_size
                require(size not in found, "ambiguous specialization")
                rel = elf.get_section_by_name(".rela" + key)
                operands = []
                for r in rel.iter_relocations():
                    sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
                    symbol = sym.name or elf.get_section(sym["st_shndx"]).name
                    operands.append((r["r_offset"], r["r_info_type"], r["r_addend"], symbol))
                frame, table = b"", b""
                if "FromIterator" in key:
                    refs = elf.get_section_by_name(".rela.eh_frame")
                    mapping = {}
                    for r in refs.iter_relocations():
                        sym = elf.get_section(refs["sh_link"]).get_symbol(r["r_info_sym"])
                        mapping[elf.get_section(sym["st_shndx"]).name] = r["r_offset"]
                    base = mapping[key] - 8
                    lsda = ".gcc_except_table" + key[5:]
                    require(mapping[lsda] == base + 17, "FDE LSDA reference")
                    frame = frame_at(elf.get_section_by_name(".eh_frame").data(), base, size)
                    table = elf.get_section_by_name(lsda).data()
                found[size] = section.data(), operands, frame, table, key[6:]
    return found


def frame_at(data, pos, size):
    n = struct.unpack_from("<I", data, pos)[0]
    frame = data[pos:pos + n + 4]
    require(struct.unpack_from("<I", frame, 12)[0] == size and frame[16] == 4, "FDE range")
    return frame


def decode(table):
    require(table[:3] == bytes.fromhex("ffff01"), "LSDA encoding")
    length, pos = uleb(table, 3, len(table))
    stop = pos + length
    rows = []
    while pos < stop:
        fields = []
        for _ in range(4):
            x, pos = uleb(table, pos, stop)
            fields.append(x)
        rows.append(fields)
    return rows, table[:stop].hex()


def unwind(image, fde, frame, table, ops):
    start = fde["start"]
    linked = frame_at(image.blob, image.offset(fde["fde"]), fde["end"] - start)
    # Ignore only trailing DW_CFA_nop padding in the CFI instruction stream.
    require(frame[21:].rstrip(b"\0") == linked[21:].rstrip(b"\0"), "CFI")
    pos = image.offset(fde["lsda"])
    target, raw = decode(image.blob[pos:pos + 64])
    source, rebuilt = decode(table)
    def entries(rows):
        return [(a, a + n, pad, action) for a, n, pad, action in rows if pad]
    vec, ring = ops[6][0] - 9, ops[8][0] - 9
    dedup = (ops[1][0] - 6, ops[1][0] + 4, vec, 0)
    require(entries(target) == [(ops[3][0] - 8, ops[3][0] + 4, ring, 0), (ops[5][0] - 7, ops[5][0] + 4, vec, 0)],
            "target cleanup intervals")
    require(entries(source) == [dedup] + entries(target), "dedup unwind residual")
    return dict(fde=fde, target_frame=linked.hex(), object_frame=frame.hex(), target_lsda=raw,
                object_lsda=rebuilt, target_rows=target, object_rows=source)


def validate(start, body, operands, linked, image):
    end, _, _, slot, destinations = SPECS[start]
    require(len(body) == len(linked) == end - start, "wrong extent")
    masks, bindings = [], []
    for i, (op, role, expected) in enumerate(zip(operands, ROLES, destinations, strict=True)):
        off, kind, addend, symbol = op
        require(role in symbol, "wrong symbol")
        require(addend == -4 and kind == (9 if i == 5 else 4), "wrong relocation")
        dest = start + off + 4 + struct.unpack_from("<i", linked, off)[0]
        if kind == 9:
            require(dest == slot, "wrong GOT slot")
            dest = image.relative()[slot]
        require(dest == expected, "wrong destination")
        bindings.append(dict(offset=off, symbol=symbol, destination=hex(dest), **({"slot": hex(slot)} if kind == 9 else {})))
        masks.append(dict(offset=off, kind=kind, addend=addend, width=4))
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return metrics, masks, bindings


def controls(start, body, ops, linked, image):
    def reject(data, operands):
        try:
            validate(start, body, operands, data, image)
        except ValueError:
            return
        raise ValueError("accepted mutation")
    reject(linked[:-1], ops)
    reject(linked + b"\xcc", ops)
    for i in range(len(linked)):
        changed = bytearray(linked)
        changed[i] ^= 1
        reject(changed, ops)
    for i, op in enumerate(ops):
        changed = ops.copy()
        changed[i] = (*op[:3], "other")
        reject(linked, changed)
    return dict(changed_bytes=len(body), renamed_symbols=len(ops), wrong_extents=2)


def direct(image, site, target):
    pos = image.offset(site)
    require(image.blob[pos] == 0xe8 and
            site + 5 + struct.unpack_from("<i", image.blob, pos + 1)[0] == target, "direct call")
    return [hex(x) for x in image.fde(site)]


def dedup_control(image, baseline, start, caller_ops):
    end = image.exact_fde(start)[1]
    body, ops, _, _, symbol = baseline[end - start]
    require("dedup_by" in symbol and symbol == caller_ops[1][3], "dedup call")
    masks = []
    for off, kind, addend, name in ops:
        require(kind == 9 and addend == -4, "dedup GOT")
        slot = start + off + 4 + struct.unpack_from("<i", image.blob, image.offset(start) + off)[0]
        if name == "bcmp":
            entry, = [i for s, t, _, i in image.relocations() if s == slot and t == 6]
            index = struct.unpack_from("<I", image.blob, image.named[".dynsym"]["offset"] + 24 * entry)[0]
            pos = image.named[".dynstr"]["offset"] + index
            require(slot == 0x64df9f8 and image.blob[pos:pos + 5] == b"bcmp\0", "bcmp")
        else:
            require(name == "_rjem_sdallocx" and slot == 0x64df4a0 and
                    image.relative()[slot] == 0x635de30, "free")
        masks.append(dict(offset=off, kind=kind, addend=addend, width=4))
    linked = image.blob[image.offset(start):image.offset(start) + len(body)]
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "default dedup")
    return dict(start=start, end=end, comparison=metrics, operands=ops, object_hex=body.hex(),
                target_sha256=digest(linked))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    frames = [row for row in eh_frame_records(image.blob)[1] if row["start"] in SPECS]
    first, second, baseline = build("a", True), build("b", True), build("default", False)
    require(first == second, "rebuild differs")
    bodies, records, controls_only = bytearray(), [], []
    print("node115", TARGET, "rustc 1.95.0, two ExtTSP builds agree")
    for start, (end, outer, inner, _, dests) in SPECS.items():
        fde, = [r for r in frames if r["start"] == start]
        require(fde["end"] == end, "FDE extent")
        caller = direct(image, inner, start)
        handler = direct(image, outer, int(caller[0], 16))
        n = end - start
        body, ops, frame, table, _ = first[n]
        pos = image.offset(start)
        linked = image.blob[pos:pos + n]
        metrics, masks, bindings = validate(start, body, ops, linked, image)
        rejected = controls(start, body, ops, linked, image)
        eh = unwind(image, fde, frame, table, ops)
        old, old_ops, _, _, _ = baseline[n]
        require([op[:3] for op in old_ops] == [op[:3] for op in ops], "baseline operands")
        diff = compare(old, linked, masks)
        require(diff["non_relocation_difference_offsets"] == [n - 35, n - 14] and
                "VecDeque" in old_ops[6][3] and "alloc..vec..Vec" in old_ops[8][3], "baseline pads")
        dedup = dedup_control(image, baseline, dests[1], old_ops)
        controls_only.append(dedup)
        records.append(dict(start=start, end=end, source_offset=len(bodies),
                            source_body_sha256=digest(body), target_body_sha256=digest(linked),
                            target_hex=linked.hex(), comparison=metrics, relocations=masks,
                            bindings=bindings, rejected=rejected, unwind=eh, handler=handler, caller=caller,
                            call_sites=[hex(outer), hex(inner)], default_comparison=diff,
                            default_hex=old.hex(), default_operands=old_ops))
        bodies.extend(body)
        print(hex(start), n, "bytes,", metrics["raw_equal_bytes"], "raw equal,",
              metrics["equal_non_relocation_bytes"], "equal outside", len(ops), "relocations")
        print("  rejected", rejected, "default residuals", diff["non_relocation_difference_offsets"])
        print("  CFI matches after nop padding, extra object cleanup for dedup", hex(dests[1]),
              "default helper equal outside relocations", dedup["comparison"]["equal_non_relocation_bytes"])
    doc = dict(target_sha256=TARGET, records=records, unclaimed_default_helpers=controls_only)
    for name, data in [("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2) + "\n").encode())]:
        if args.save:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "archive changed: " + name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, proof = packet + "/bodies.bin", packet + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        label = {0x2cfb5e0: "outcome u64-keyed", 0x2cfcf00: "vote String-keyed"}[start]
        windows.append(dict(id=WINDOW_PREFIX + format(start, "x"), component="exchange", target="node115",
                            start=start, end=row["end"], label=f"Exchange {label} L1Map::from_iter ({start:#x})",
                            target_body_sha256=row["target_body_sha256"],
                            source=dict(path=path, encoding="binary", offset=row["source_offset"],
                                        length=row["end"] - start, body_sha256=row["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild", evidence=proof,
                            boundary_basis="Complete #115 FDE with direct call chain " + " -> ".join(row["call_sites"]),
                            relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, proof: census_sha})


if __name__ == "__main__":
    main()
