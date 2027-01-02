"""Replay twenty dependency-owned read-only inputs against node #115. Run at repo root."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.dont_write_bytecode = True
sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as uc
from placement import place, require
from users import prior, sha

HERE = Path(__file__).resolve().parent
PACKET = "research/work-items/" + HERE.name
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = f"{PACKET}/compiled.bin"
REPORT = f"{PACKET}/records.json"
KIND = {
    "uppercase": ("rust-alloc", "str::to_uppercase SIMD constant"),
    "nul": ("vendored-crates", "shlex QuoteError debug variant"),
    "once": ("rust-std", "std futex Once invalid state diagnostic"),
    "engine": ("vendored-crates", "base64 STANDARD engine"),
    "utf8": ("vendored-crates", "base64 UTF-8 expectation"),
    "options": ("vendored-crates", "RocksDB get_pinned_opt read options diagnostic"),
    "twice": ("vendored-crates", "Tokio spawn_blocking task repeat diagnostic"),
    "lengths": ("vendored-crates", "EIP-7702 error display length table"),
    "mid": ("rust-core", "split_at bound diagnostic in shlex"),
    "display": ("vendored-crates", "shlex QuoteError display text"),
    "unreachable": ("rust-core", "unreachable! diagnostic in shlex"),
    "empty": ("vendored-crates", "shlex quoted empty argument"),
    "suffix": ("vendored-crates", "shlex progress assertion"),
}


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True)+"\n").encode()


def reject(callback):
    try:
        callback()
    except ValueError:
        return
    raise ValueError("negative control accepted")


def hidden(rodata, base, scope, values, fill):
    blind = bytearray(rodata)
    for src, size in scope["withhold"]:
        start = int(src, 16)-base
        require(0 <= start < start+size <= len(blind), "withheld extent")
        blind[start:start+size] = bytes([fill])*size
    raw = bytes(blind)
    for key, a in scope["anchors"].items():
        i = a["address"]-base
        require(sha(raw[i:i+a["size"]]) == a["target_body_sha256"], "damaged anchor " + key)
    output = place(raw, base, scope["anchors"], values)
    # A single broken disjoint marker or bounding neighbor must remove the prediction.
    if fill == 0xcc:
        damaged = raw.replace(b"ClientBlock::hash_quorum", b"?"*len(b"ClientBlock::hash_quorum"))
        reject(lambda: place(damaged, base, scope["anchors"], values))
        wrong = dict(values, engine=values["engine"][:-1])
        reject(lambda: place(raw, base, scope["anchors"], wrong))
    return output


def match_code(code, raw, fields):
    require(len(code) == len(raw), "consumer extent")
    masked = set()
    for off, (kind, _, _) in fields.items():
        require(kind in (2, 4, 9, 22, 23) and raw[off:off+4] == bytes(4), "unexpected object field")
        mask = set(range(off, off+4))
        if kind == 22:
            extra = bp.relaxation_bytes(raw, code, off, kind, "gottpoff-ie-le")
            require(extra is not None, "TLS relaxation")
            mask.update(extra)
        require(not masked.intersection(mask), "overlapping fields")
        masked.update(mask)
    require(all(i in masked or b == raw[i] for i, b in enumerate(code)), "unmatched instruction")
    return len(code)-len(masked)


def check_users(node, scope, positions, values):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    templates = prior(values)
    require(set(map(hex, templates)) == set(scope["users"]), "consumer membership")
    refs = {role: [] for role in positions}
    sites, owners = [], {}
    for start, (raw, fields, roles) in sorted(templates.items()):
        entry = scope["users"][hex(start)]
        old = entry["source"]
        span = node.fdes[start]
        require(span["end"] == entry["end"] == start+len(raw), "FDE bounds")
        code = node.body(start, len(raw))
        cached = Path(old["path"]).read_bytes()[old["offset"]:][:old["length"]]
        require(cached == code and sha(cached) == old["body_sha256"] == entry["target_body_sha256"],
                "placed code drift")
        checked = match_code(code, raw, fields)
        owners[hex(start)] = {"id": entry["id"], "fde": hex(span["fde"]), "extent": len(code),
                              "input_sha256": sha(raw), "input_fields": len(fields), "nonfield_bytes": checked}
        decoded = list(decoder.disasm(code, start))
        require(sum(i.size for i in decoded) == len(code), "incomplete disassembly")
        # Capstone 5.0.7 reports disp_size=2 for 66 0f 6f /r. Require the complete
        # four-byte ELF field, its explicit end, and RIP addressing on the actual opcode.
        rip = {i.address-start+i.disp_offset: i for i in decoded if i.disp_offset+4 == i.size and
               any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands)}
        for off, role in sorted(roles.items()):
            ins = rip[off]
            require(ins.address+ins.size == start+off+4 and ins.mnemonic in ("movdqa", "lea"), "PC32 site")
            if role == "uppercase":
                require(ins.bytes[:4] == bytes.fromhex("660f6f05") and ins.operands[1].size == 16, "SIMD load")
            kind, add, name = fields[off]
            pos = positions[role][0]
            # Predict the operand from the data location. No observed displacement participates.
            operand = struct.pack("<i", pos + add - (start+off))
            require(kind == 2 and operand == code[off:off+4], f"{ins.address:#x} mismatched reference")
            require(pos == ins.address+ins.size+ins.disp, "RIP destination")
            sites.append([hex(start), hex(ins.address), hex(pos)])
            refs[role].append({"user": hex(start), "pc": hex(ins.address), "instruction": ins.bytes.hex(),
                               "offset": off, "symbol": name, "kind": kind, "addend": add})
    require(sorted(sites) == scope["sites"] and all(refs.values()), "55 historical instructions")
    return refs, owners


def verify():
    scope = json.loads((HERE / "scope.json").read_bytes())
    inputs = json.loads((HERE / "compiler.json").read_bytes())
    values = {k: bytes.fromhex(v["hex"]) for k, v in inputs.items()}
    require(set(values) == set(KIND), "compiler inputs")
    require(all(row["size"] == len(values[k]) and row["addend"] == -4 and row["section"].startswith(".rodata")
                for k, row in inputs.items()), "input shape")
    for k, item in inputs.items():
        require((item["start"], item["size"]) == ((48, 16) if k == "uppercase" else (0, item["section_size"])),
                "whole object or one cst16 element")
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    inverse = bytes(alphabet.index(n) if n in alphabet else 255 for n in range(256))
    require(values["engine"] == bytes([1, 0, 1])+alphabet+inverse, "base64 tables")
    require(values["uppercase"] == bytes([0x9f])*16, "uppercase SIMD lanes")
    order = ["mid", "display", "unreachable", "empty", "suffix"]
    numbers = [int(inputs[k]["section"].rsplit(".", 1)[1]) for k in order]
    require(numbers == sorted(set(numbers)), "shlex section order")
    node = uc.load_target()
    require(uc.SHA256 == NODE, "node #115")
    s = node.secs[".rodata"]
    data, base = node.data[s["offset"]:s["offset"]+s["size"]], s["address"]
    predicted = hidden(data, base, scope, values, 0xcc)
    require(predicted == hidden(data, base, scope, values, 0x90), "different masked placements")
    selected = sorted((a, k, b) for k, (a, b) in predicted.items())
    require([[hex(a), len(values[k.split("/")[0]])] for a, k, _ in selected] == scope["withhold"],
            "predictions do not cover the original requests")
    refs, owners = check_users(node, scope, predicted, values)
    for label, va in [("options", "0x3d5e960"), ("lengths", "0x3046600")]:
        require(inputs[label]["user_sha256"] == owners[va]["input_sha256"], "fresh consumer hash")
    for first, second in [("once/0", "once/1"), ("options/0", "options/1")]:
        swapped = predicted.copy()
        swapped[first], swapped[second] = swapped[second], swapped[first]
        reject(lambda: check_users(node, scope, swapped, values))

    result, blob, prev_end = [], bytearray(), base
    occurrence = {k: data.count(v) for k, v in values.items()}
    for a, key, basis in selected:
        label = key.split("/")[0]
        raw = values[label]
        n, i = len(raw), a-base
        require(prev_end <= a and i+n <= len(data), "overlap or wrong section")
        prev_end = a+n
        have = data[i:i+n]
        cmp = bp.compare_data(raw, have, [], node.slots, a)
        require(cmp["raw_equal"] and cmp["relocation_bytes"] == 0, "unmasked data mismatch")
        require(all(raw != data[i+j:i+j+n] for j in (-1, 1)), "neighbor ambiguity")
        for j in range(n):
            mutation = bytearray(raw)
            mutation[j] ^= 1
            require(bp.compare_data(mutation, have, [], node.slots, a)["raw_difference_offsets"] == [j],
                    "corruption missed")
        result.append({"address": hex(a), "role": key, "basis": basis, "compiler": label,
                       "dependency": KIND[label][0], "size": n, "source_offset": len(blob), "sha256": sha(raw),
                       "rodata_occurrences": occurrence[label], "uses": refs[key]})
        blob.extend(raw)
    require((len(result), len(blob), len(owners), sum(map(len, refs.values()))) == (20, 1288, 16, 55), "counts")
    print("PASS 20 locations, 1288 bytes, two disjoint fills, no data masks or fixups")
    print("PASS 16 FDEs, 55 PC32 instructions,", sum(x["nonfield_bytes"] for x in owners.values()),
          "consumer bytes outside fields")
    print("PASS 1288 one-byte flips, 40 neighboring positions, two swapped copies, marker and extent controls")
    for row in result:
        print(row["address"], row["size"], row["role"], "uses", len(row["uses"]),
              "occurrences", row["rodata_occurrences"], row["sha256"])
    return {"node_sha256": NODE, "owners": owners, "records": result}, bytes(blob)


def additions(report, blob):
    rows = []
    for row in report["records"]:
        address = int(row["address"], 16)
        key = row["compiler"]
        rows.append({"id": f"node115-storage-dep-rodata-{address:x}", "target": "node115",
                     "component": "storage", "dependency": row["dependency"],
                     "label": KIND[key][1] + " for " + row["uses"][0]["user"], "section": ".rodata",
                     "address": address, "size": row["size"], "target_body_sha256": row["sha256"],
                     "source": {"path": SOURCE, "encoding": "binary", "offset": row["source_offset"],
                                "length": row["size"], "body_sha256": row["sha256"]},
                     "source_kind": "rustc 1.95.0 x86-64 relocation-free constant",
                     "boundary_basis": ("One .rodata.cst16 entry, two neighboring objects and SIMD load"
                                        if key == "uppercase" else
                                        "Whole compiler input section, disjoint layout prediction and PC32 uses"),
                     "evidence": REPORT, "relocations": None})
    return {"data_windows": rows, "windows": [],
            "evidence_sha256": {SOURCE: sha(blob), REPORT: sha(encode(report))}}


def registry(delta):
    """Check the full current registry before or after integration without modifying it."""
    scope = json.loads((HERE / "scope.json").read_bytes())
    users = {r["id"]: r for r in scope["users"].values()}
    anchors = scope["anchors"].copy()
    adding = {r["id"]: r for r in delta["data_windows"]}
    # The upstream data sweep also reconstructed two of these constants.
    # Count the respective bytes only once, under the upstream IDs.
    other_ids = {
        "elf-data-core-dec24-w1-section-464a88": "node115-storage-dep-rodata-464a88",
        "elf-data-core-dec24-w1-section-947209": "node115-storage-dep-rodata-947209",
    }
    seen = set()
    files = code = data = 0
    for index in ["research/byte-windows.json", "research/data-windows.json"]:
        root = json.loads(Path(index).read_bytes())
        for file in [None] + root["shards"]:
            doc = root if file is None else json.loads(Path(file).read_bytes())
            files += 1
            for kind in ("windows", "data_windows"):
                for item in doc.get(kind, []):
                    if item.get("target") != "node115":
                        continue
                    key = item["id"]
                    if kind == "windows":
                        code += 1
                        start, end = item["start"], item["end"]
                        if key in users:
                            require(all(item[k] == v for k, v in users.pop(key).items()), "consumer drift")
                    else:
                        data += 1
                        start = item["address"]
                        end = start + item["size"]
                        if key in anchors:
                            require(all(item[k] == v for k, v in anchors.pop(key).items()), "anchor drift")
                    if key in other_ids:
                        original = other_ids[key]
                        expected = adding[original]
                        require(kind == "data_windows" and original not in seen, "duplicate constant")
                        for field in ("component", "dependency", "address", "section", "size",
                                      "relocations", "target", "target_body_sha256"):
                            require(item[field] == expected[field], "upstream constant " + field)
                        source = item["source"]
                        require(source["encoding"] == "binary" and source["length"] == item["size"],
                                "constant source range")
                        pos = source.get("offset", 0)
                        data_bytes = Path(source["path"]).read_bytes()[pos:pos + item["size"]]
                        require(sha(data_bytes) == source["body_sha256"] == expected["target_body_sha256"],
                                "upstream constant bytes")
                        seen.add(original)
                    elif key in adding:
                        require(key not in seen and item == adding[key], "changed or repeated row")
                        seen.add(key)
                    else:
                        require(not any(start < r["address"]+r["size"] and r["address"] < end
                                        for r in adding.values()), "overlap with " + key)
    require(not users and not anchors and len(adding) == 20, "missing inputs")
    print("PASS", files, "indexes and shards,", code, "code and", data, "data rows,", len(seen),
          "already present, zero conflicting extents")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--registry", action="store_true")
    parser.add_argument("--additions", type=Path)
    args = parser.parse_args()
    report, output = verify()
    if args.write:
        (HERE / "compiled.bin").write_bytes(output)
        (HERE / "records.json").write_bytes(encode(report))
    require(output == (HERE / "compiled.bin").read_bytes() and encode(report) == (HERE / "records.json").read_bytes(),
            "saved replay drift")
    delta = additions(report, output)
    if args.registry:
        registry(delta)
    if args.additions:
        args.additions.write_bytes(encode(delta))
    print("PASS evidence digests", delta["evidence_sha256"])
