"""Static #115 Vault field visitor unwind placement. MIT, Python 3 standard library."""
from pathlib import Path
import argparse
import json
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREVIOUS = HERE.parent / "RE-008-i3925-alt-vaults-field-placement"
link = runpy.run_path(str(PREVIOUS / "replay.py"))
v = link["V"]
sha = v["sha256"]
check = link["check"]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# The next unselected function in each run. These anchors are .text VAs.
ANCHORS = (0x18282D0, 0x2860910, 0x2FAE150, 0x443E400, 0x443E900, 0x4801680, 0x4D60F00)


def object_frame(obj, fn):
    section = obj.section(".eh_frame")
    index = obj.sections.index(section)
    rels = obj.relocations[index]
    text = fn["shndx"]
    match, = [r for r in rels if obj.symbols[r["symbol"]]["shndx"] == text]
    symbol = obj.symbols[match["symbol"]]
    check(match["kind"] == 2 and match["addend"] + symbol["value"] == fn["value"],
          "initial PC relocation")
    data = obj.body(section)
    pos = match["offset"] - 8
    length, delta, pc, span = struct.unpack_from("<IIII", data, pos)
    raw = data[pos:pos + 4 + length]
    check(len(raw) == length + 4 and pc == 0 and span == len(fn["body"]), "object range")
    check([r for r in rels if pos <= r["offset"] < pos + len(raw)] == [match],
          "unexpected FDE relocation")
    cie_at = pos + 4 - delta
    cie = data[cie_at:cie_at + 24]
    check(cie[:17] == bytes.fromhex("1400000000000000017a5200017810011b")
          and raw[16] == 0, "expected zR and no LSDA")
    return dict(fde_section_offset=pos, file_offset=section["offset"] + pos,
                cie_section_offset=cie_at, cie=cie.hex(), fde=raw.hex(), pc_relocation=match,
                section=obj.sections[text]["name"], symbol=fn["symbol"]["name"])


def compile_visitors():
    source = ROOT / v["SOURCE_REL"]
    temp = ROOT / "work/vaults-data"
    temp.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = str(temp)
    obj, version = v["build"](source)
    repeat, _ = v["build"](source)
    check(obj.data == repeat.data, "independent objects differ")
    return obj, dict(compiler=version, flags=v["FLAGS"], source=v["SOURCE_REL"],
                     source_sha256=sha(source.read_bytes()), object_sha256=sha(obj.data))


def bind_code(obj, image):
    functions = {}
    requests = {}
    for module, name, _, _, _, starts in v["PLAN"]:
        fn = obj.function(module, name)
        for start in starts:
            functions[start] = fn
            if fn["relocations"]:
                requests[start] = link["operands"](obj, fn)
    plans = link["resolve"](image, requests)
    windows = json.loads((ROOT / "research/byte-windows/fp-vaults.json").read_bytes())["windows"]
    by_start = {w["start"]: w for w in windows if w["component"] == "vaults"}
    rows = {}
    for start, fn in sorted(functions.items()):
        w = by_start[start]
        placed = bytearray(fn["body"])
        for field in plans[start]:
            at = field["offset"]
            struct.pack_into("<i", placed, at, field["destination"] - start - at - 4)
        check(w["end"] == start + len(placed) and w["relocations"] is None and
              sha(placed) == w["source"]["body_sha256"] == w["target_body_sha256"]
              and placed == image.read(start, len(placed)), "visitor placement")
        rows[start] = dict(start=hex(start), size=len(placed), window=w["id"],
                           compiler_text_sha256=sha(fn["body"]), text_fields=plans[start],
                           linked_text_sha256=sha(placed), object=object_frame(obj, fn))
    check(len(rows) == 11, "visitor count")
    return rows


def anchors(image):
    hdr = image.section(".eh_frame_hdr")
    base = hdr["addr"]
    blob = image.body(hdr)
    check(blob[:4] == b"\x01\x1b\x03\x3b" and
          len(blob) == 12 + 8 * struct.unpack_from("<I", blob, 8)[0], "header encoding")
    found = {}
    for pc in ANCHORS:
        token = struct.pack("<i", pc - base)
        at, = [i for i in link["occurrences"](blob, token, 0) if i >= 12 and (i - 12) % 8 == 0]
        fde = base + struct.unpack_from("<i", blob, at + 4)[0]
        check(fde + 8 + struct.unpack("<i", image.read(fde + 8, 4))[0] == pc,
              "anchor FDE does not cover anchor PC")
        found[pc] = (base + at, fde)
    return base, found


def predict(rows, base, fixed, cie):
    """The only target metadata inputs are the seven unaffected anchors and two bases."""
    out = {}
    for anchor, (slot, fde) in sorted(fixed.items()):
        run = sorted((pc for pc in rows if pc < anchor and pc not in out), reverse=True)
        check(run, "orphan anchor")
        for pc in run:
            frame = bytearray.fromhex(rows[pc]["object"]["fde"])
            fde -= len(frame)
            slot -= 8
            struct.pack_into("<Ii", frame, 4, fde + 4 - cie, pc - fde - 8)
            table = struct.pack("<ii", pc - base, fde - base)
            out[pc] = dict(next_anchor=hex(anchor), fde_va=hex(fde), fde=frame.hex(),
                           header_va=hex(slot), header=table.hex())
    check(out.keys() == rows.keys(), "missing predictions")
    return out


def compare(rows, proposed, image):
    used = set()
    for pc, prediction in proposed.items():
        target = {}
        for key in ("fde", "header"):
            va = int(prediction[key + "_va"], 16)
            section = image.section(".eh_frame" + ("_hdr" if key == "header" else ""))
            expected = bytes.fromhex(prediction[key])
            check(section["addr"] <= va and va + len(expected) <= section["addr"] + section["size"],
                  "placement outside section")
            check(not used.intersection(range(va, va + len(expected))), "overlap")
            used.update(range(va, va + len(expected)))
            actual = image.read(va, len(expected))
            check(expected == actual, f"{key} mismatch for {pc:#x}")
            target[key] = actual.hex()
        row = rows[pc]
        row.update(prediction=prediction, target=target)
        row["object_difference_offsets"] = [
            i for i, (a, b) in enumerate(zip(bytes.fromhex(row["object"]["fde"]),
                                               bytes.fromhex(target["fde"]), strict=True)) if a != b
        ]
    return len(used)


def restore(image, obj):
    rows = bind_code(obj, image)
    base, fixed = anchors(image)
    section = image.section(".eh_frame")
    common, = {bytes.fromhex(row["object"]["cie"]) for row in rows.values()}
    cie, = link["occurrences"](image.body(section), common, section["addr"])
    return rows, base, fixed, common, cie, predict(rows, base, fixed, cie)


def erase_and_rebuild(image, obj, proposed):
    blank = bytearray(image.data)
    for row in proposed.values():
        for key in ("header", "fde"):
            addr = int(row[key + "_va"], 16)
            sec = image.section(".eh_frame" + ("_hdr" if key == "header" else ""))
            at = sec["offset"] + addr - sec["addr"]
            n = len(bytes.fromhex(row[key]))
            blank[at:at + n] = bytes(n)
    check(restore(v["Elf"](blank), obj)[-1] == proposed, "erased inputs changed predictions")


def rejected(rows, image, pc, record, key, replacement):
    changed = {pc: {**record, key: replacement}}
    try:
        compare(rows, changed, image)
    except ValueError as error:
        if str(error) == f"{key} mismatch for {pc:#x}":
            return
        raise
    raise ValueError(f"corruption survived at {pc:#x}")


def controls(rows, proposed, image):
    failures = 0
    for pc, row in proposed.items():
        for key in ("header", "fde"):
            raw = bytes.fromhex(row[key])
            for i in range(len(raw)):
                changed = bytearray(raw)
                changed[i] ^= 1
                rejected(rows, image, pc, row, key, changed.hex())
                failures += 1
    # The repeated records have identical programs and extents in the same family.
    # Swapping those FDE destinations must nevertheless fail the header comparison.
    for pc, row in proposed.items():
        peer = next(p for p in proposed if p != pc and rows[p]["window"].rsplit("-", 1)[0]
                    == rows[pc]["window"].rsplit("-", 1)[0])
        other = row["header"][:8] + proposed[peer]["header"][8:]
        rejected(rows, image, pc, row, "header", other)
    return dict(single_byte_mutations_rejected=failures, swapped_twins_rejected=len(rows))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raw = (ROOT / v["TARGET_REL"]).read_bytes()
    check(sha(raw) == TARGET, "target digest")
    image = v["Elf"](raw)
    obj, build = compile_visitors()
    rows, base, fixed, common, cie, predictions = restore(image, obj)
    amount = compare(rows, predictions, image)
    check(amount == 308, "unexpected denominator")
    erase_and_rebuild(image, obj, predictions)
    tests = controls(rows, predictions, image)
    tests["erased_then_restored"] = amount
    report = dict(target_sha256=TARGET, build=build, shared_cie_va=hex(cie),
                  target_cie=image.read(cie, len(common)).hex(), header_base=hex(base),
                  anchors={hex(pc):[hex(s),hex(f)] for pc,(s,f) in fixed.items()},
                  records=list(rows.values()), checks=tests)
    path = HERE / "records.json"
    if args.write:
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    check(json.loads(path.read_bytes()) == report, "saved comparison differs")
    print("RE-010 vaults #3925, Linux x86-64 node #115", TARGET)
    print(build["compiler"], "two identical objects", build["object_sha256"])
    print("code bytes", sum(r["size"] for r in rows.values()), "shared CIE", hex(cie))
    print("PC          FDE        header     unchanged object FDE bytes")
    for pc, row in rows.items():
        p = predictions[pc]
        length = len(bytes.fromhex(p["fde"]))
        print(f'{pc:#x}   {p["fde_va"]:<10} {p["header_va"]:<10} {length-len(row["object_difference_offsets"])}/{length}')
    print("placed FDE and header bytes equal", amount, "masks 0", tests)


if __name__ == "__main__":
    main()
