"""Replay #115 placement with the entire callback and new data rows redacted."""
import argparse
from collections import Counter
import io
import json
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

from elf_records import Image, check, encode, i32, only, sha
from place import choose_code, choose_data, effective, instructions, place_body, verify_children
from trials import variants
from unwind import place_unwind

HERE = Path(__file__).resolve().parent
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Fixed exclusion contract, also covers the four bytes of trailing alignment.
EXCLUDED = ((0x1568de0, 0x1569720), (0xba41bc, 0xba41c4), (0x1051954, 0x10519a8),
            (0x17a974, 0x17a9c8), (0x4326aa, 0x4326c1), (0x4676f2, 0x46771d),
            (0x451b60, 0x451b80))
LITERALS = ("source_file", "needle", "assert_text", "vector_47", "vector_109")


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError(("negative control passed", fn.__name__))


def redacted(path):
    # Use ELF program headers only to translate the supplied exclusion list.
    raw = path.read_bytes()
    check(sha(raw) == NODE, "wrong node")
    elf = ELFFile(io.BytesIO(raw))
    spans = [(only(elf.address_offsets(a)), b - a) for a, b in EXCLUDED]
    del elf
    buf = bytearray(raw)
    del raw
    for p, n in spans:
        buf[p:p+n] = bytes([0xcc]) * n
    image = Image(bytes(buf), EXCLUDED)
    for a, b in EXCLUDED:
        rejected(image.read, a, b-a)
    return image


def prior_check(root):
    raw = (HERE / "prior.json").read_bytes()
    check(sha(raw) == "e24ff6b835201f8b1e3dc8da50b6a4351ee29b2a51434b018be9c4878411d851", "prior row")
    prior = json.loads(raw)
    previous = (root / prior["source"]["path"]).read_bytes()
    check(len(previous) == prior["source"]["length"] == 2399 and
          sha(previous) == prior["source"]["body_sha256"], "previous negative evidence")
    return prior


def check_inputs(inputs):
    lines = (HERE / "build.log").read_text().splitlines()
    for k, limit, src in variants():
        row = inputs["a" if k == "b" else k]
        check(row["import_limit"] == limit and row["source_sha256"] == sha(src.encode()), "build source")
        check(f"{k} source={row['source_sha256']} import={limit}" in lines and
              f"{k} linked={row['link_sha256']}" in lines, "build receipt")
    check(len(inputs["a"]["references"]) == 54 and len(inputs["a"]["functions"]) == 16, "input table")


def predict(img, row):
    # The sole operation on the cell is a read of its callback relocation.
    kind, start, _ = img.dynamic[0x64f01c0]
    check(kind == 8 and start not in img.frames, "missing callback redaction")
    helpers, functions, bases = choose_code(img, row, start)
    bases.update(choose_data(img, row["payloads"]))
    edges = verify_children(img, row, helpers, functions, bases)
    code, fields = place_body(row, start, bases)
    unwind, parts = place_unwind(img, row, code, start, functions["personality"])
    for key in LITERALS:
        parts.append((key, ".rodata", bases[key], bytes.fromhex(row["payloads"][key])))
    return dict(start=start, end=start+len(code), fields=fields, helpers=helpers, functions=functions,
                bases=bases, helper_edges=edges, unwind=unwind), code, parts


def flips(expected, actual):
    check(expected == actual, "prediction mismatch")
    buf = bytearray(actual)
    for j in range(len(buf)):
        buf[j] ^= 1
        check(buf != expected, "accepted bit flip")
        buf[j] ^= 1
    return len(buf)


def neq(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def exact(a, b):
    check(a == b, "comparison failed")


def alternatives(img, inputs, records, code):
    results = {}
    row = inputs["a"]
    for key in ("prior_context", "second_needle", "import_only", "open_range"):
        blob = bytes.fromhex(inputs[key]["object_hex"])
        check(len(blob) != len(code), "unexpected control length")
        results[key] = len(blob)
    case = inputs["case_change"]
    changed = neq(bytes.fromhex(case["object_hex"]), bytes.fromhex(row["object_hex"]))
    check(len(changed) == 2 and case["payloads"]["needle"] != row["payloads"]["needle"], "case control")
    results["case_differences"] = changed
    shift = inputs["shift_lines"]
    check(shift["object_hex"] == row["object_hex"] and shift["linked_hex"] == row["linked_hex"],
          "line shift changed text")
    changed = sorted(k for k, v in row["payloads"].items() if shift["payloads"][k] != v)
    check(changed == ["assert_location", "slice_location"], "shifted sites")
    rejected(choose_data, img, shift["payloads"])
    results["shifted_locations"] = changed
    start, bases = records["start"], records["bases"]
    refs = row["references"]
    rejected(place_body, dict(row, references=refs[:-1]), start, bases)
    bad = [dict(f, addend=-4) if f["role"] == "needle" else f for f in refs]
    rejected(place_body, dict(row, references=bad), start, bases)
    wrong = dict(bases, malloc=bases["sdallocx"], sdallocx=bases["malloc"])
    rejected(exact, code, place_body(row, start, wrong)[0])
    decoys = {}
    for role in ("trim", "simd_mask", "args_drop", "string_display", "str_display"):
        desc = records["helpers"][role]
        other = min((v for v in desc["candidates"] if v != bases[role]), key=lambda p: abs(p-start))
        test, _ = place_body(row, start, dict(bases, **{role: other}))
        rejected(exact, code, test)
        decoys[role] = dict(address=other, different_bytes=len(neq(test, code)))
    results["alternate_copies"] = decoys
    for tag in ("fde", "cie", "lsda"):
        rec = row["unwind"].copy()
        value = bytearray.fromhex(rec[tag])
        pos = {"cie": 19, "fde": 12, "lsda": 75}[tag]
        value[pos] ^= 1
        rec[tag] = value.hex()
        rejected(place_unwind, img, dict(row, unwind=rec), code, start, records["functions"]["personality"])
    return results


def audit(image, candidate, code, parts, row, prior):
    start, n = candidate["start"], len(code)
    check((start, start+n) == (prior["start"], prior["end"]), "changed scope")
    fde, cie, lsda = image.unwind(start)
    check((fde, cie, lsda) == tuple(candidate["unwind"][k] for k in ("fde", "cie", "lsda")),
          "unwind addresses")
    check(i32(image.frame(fde), 12) == n, "FDE size")
    target = image.read(start, n)
    check(sha(target) == prior["target_body_sha256"], "wrong target body")
    mask = {f["offset"]+j for f in candidate["fields"] for j in range(4)}
    obj, link = (bytes.fromhex(row[k]) for k in ("object_hex", "linked_hex"))
    diff = neq(obj, target)
    linkdiff = neq(link, target)
    check(len(mask) == 216 and set(diff + linkdiff) <= mask, "non-RELA mismatch")
    candidates = []
    for addr, ptr in image.frames.items():
        if i32(image.read(ptr + 12, 4), 0) == n:
            miss = set(neq(obj, image.read(addr, n))) - mask
            candidates.append(dict(start=addr, non_field_differences=len(miss)))
    check(only(c["start"] for c in candidates if not c["non_field_differences"]) == start,
          "FDE ambiguity")
    for field in candidate["fields"]:
        pos = field["offset"]
        check(effective(target, start, pos) == field["destination"], "operand")
    count = flips(code, target)
    slices, bundle = [], bytearray()
    for key, section, addr, value in parts:
        sec = image.sections[section]
        check(sec["sh_addr"] <= addr and addr+len(value) <= sec["sh_addr"]+sec["sh_size"], "data range")
        native = image.read(addr, len(value))
        count += flips(value, native)
        slices.append(dict(key=key, address=addr, section=section, size=len(value),
                           source_offset=len(bundle), body_sha256=sha(value), target_body_sha256=sha(native)))
        bundle.extend(value)
    expected = {i for a, b in EXCLUDED[1:] for i in range(a, b)}
    measured = {i for _, _, a, data in parts for i in range(a, a+len(data))}
    check(measured == expected and len(measured) == len(bundle), "excluded data partition")
    candidate.update(target_sha256=NODE, target_body_sha256=sha(target), placed_sha256=sha(code),
                     object_equal=n-len(diff), linked_equal=n-len(linkdiff), placed_equal=n,
                     object_differences=diff, linked_differences=linkdiff, non_field_equal=n-len(mask),
                     relocation_kinds=Counter(f["kind"] for f in candidate["fields"]),
                     data_windows=slices, excluded=EXCLUDED, equal_size_fdes=candidates,
                     flip_controls=count, instructions=len(instructions(code)), prior_id=prior["id"])
    return bytes(bundle)


def listing(code, start):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return "".join(f"{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}\n"
                   for i in decoder.disasm(code, start)).encode()


def verify(target, root):
    inputs = json.loads((HERE / "compiler.json").read_bytes())
    check_inputs(inputs)
    row = inputs["a"]
    prior = prior_check(root)
    img = redacted(target)
    record, code, parts = predict(img, row)
    record["controls"] = alternatives(img, inputs, record, code)
    print("Before comparison, predicted", len(code), "bytes", sha(code))
    print("Held-out spans", len(EXCLUDED), "compiler fields", len(record["fields"]))
    del img
    full = Image(target.read_bytes())
    check(sha(full.data) == NODE, "input changed")
    bundle = audit(full, record, code, parts, row, prior)
    print("Node #115", NODE)
    print("Object equal", record["object_equal"], "linked equal", record["linked_equal"],
          "outside fields", record["non_field_equal"], "placed equal", record["placed_equal"])
    print("Instructions", record["instructions"], "same-length FDEs", len(record["equal_size_fdes"]))
    for key, item in sorted(record["helpers"].items()):
        print(f"{key} {item['selected']:#x} {item['non_field_bytes']}/{item['size']} "
              f"non-field bytes, {len(item['candidates'])} candidates, {item['rule']}")
    print("Verified allocator slots, imported memcpy and _Unwind_Resume PLT, 256 Unicode map bytes")
    print("CIE, personality and CFI match,", len(record["unwind"]["call_sites"]), "LSDA entries")
    for p in record["data_windows"]:
        print(f"{p['address']:#x} {p['key']} {p['size']} B matched")
    print("Rejected four extent controls, changed needle, shifted Locations, missing RELA, bad addend,")
    print("swapped allocator slots, five decoy copies, three EH edits and", record["flip_controls"], "byte flips")
    return {"placed.bin": code, "data.bin": bundle, "records.json": encode(record),
            "disassembly.tsv": listing(code, record["start"])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, help="Write fresh products instead of checking committed files")
    args = parser.parse_args()
    output = verify(args.root / "artifacts/node/115/hl-node", args.root)
    for filename, data in output.items():
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            (args.output / filename).write_bytes(data)
        else:
            check((HERE / filename).read_bytes() == data, ("product differs", filename))
