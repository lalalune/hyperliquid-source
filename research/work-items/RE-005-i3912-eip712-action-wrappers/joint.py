"""Join the five existing comparison packets in one build and verify exception data."""
from samples import HERE, B, model, require
from check import sha, compare, place, ELFFile, BytesIO, span, read
import json

PACKETS = ("type-builders", "struct-hashes", "struct-hash-fields", "struct-hash-bytes", "encode-digests")


def prior_bodies(img):
    records = {}
    for tag in PACKETS:
        folder = HERE.parent/("RE-005-i3912-eip712-"+tag)
        doc = json.loads((folder/"records.json").read_bytes())
        raw = (folder/"rebuilt.bin").read_bytes()
        require(doc["target_sha256"] == model.SHA256 and sha(raw) == doc["rebuilt_sha256"], tag)
        for row in doc["records"]:
            va, off = row["start"], row["source_offset"]
            body = raw[off:off+row["length"]]
            require(va not in records and sha(body) == row["source_body_sha256"], "prior source")
            records[va] = (tag, row, body)
    _, fdes = model.eh_frame_records(img.blob, img.sections)
    selected = [r for r in fdes if r["start"] in records]
    require(len(selected) == len(records) == 120, "extent count")
    for f in selected:
        row = records[f["start"]][1]
        require(row["end"] == f["end"] and row["lsda"] == f["lsda"], "FDE and exception table")
    return records


def typed(path):
    result = {}
    for file in path.glob("e712drv.typed.*.o"):
        elf = ELFFile(BytesIO(file.read_bytes()))
        for f in B.parse_obj_funcs(file):
            name = f["symbol"]
            if "typed..A" not in name:
                continue
            for role in ("type_hash", "struct_hash"):
                if role+"17h" not in name:
                    continue
                key = (int(name.split("typed..A")[1].split("$")[0], 16), role)
                require(key not in result, "duplicate specialization")
                table = elf.get_section_by_name(".gcc_except_table."+name)
                require(elf.get_section_by_name(".text."+name).data() == f["body"], "object extent")
                result[key] = (f, table.data())
    require(len(result) == 80, "typed methods")
    return result


def verify_site(img, site, old, body, fields, table):
    tag, r, original = old
    require(body == original and fields == r["relocations"], ("source and operand map", hex(site)))
    target = span(img, site)
    require(sha(target) == r["target_body_sha256"] and r["start"] == site, "prior target")
    result = compare(body, target, fields)
    require(result["relocation_qualified"] and result == r["comparison"], "unmasked bytes")
    bound = []
    for field, saved in zip(fields, r["resolved_relocations"], strict=True):
        require(all(saved[k] == v for k, v in field.items()), "operand identity")
        dest = int(saved["target_va"], 16)
        if "got_target_va" in saved:
            require(img.relative()[dest] == int(saved["got_target_va"], 16), "GOT")
        bound.append(dict(field, destination=dest))
    require(place(body, site, bound) == target, "placed body")
    native = read(img, r["lsda"], len(table))
    require(table and native == table, ("exception bytes", hex(site)))
    for j in range(len(table)):
        bad = bytearray(table)
        bad[j] ^= 1
        require(native != bad, "exception data corruption")
    return dict(packet=tag, start=site, lsda=r["lsda"], lsda_hex=table.hex(),
                source_sha256=sha(body), target_sha256=sha(target), bytes=len(body),
                raw_equal=result["raw_equal_bytes"], relocations=len(fields))


def validate(img, prior, row, typed_functions, wrapper):
    checks = {}
    for method, addr in [("type_hash", row["builder"]), ("struct_hash", row["struct_hash"])]:
        fn, table = typed_functions.pop((row["builder"], method))
        checks[method] = verify_site(img, addr, prior.pop(addr), fn["body"], fn["relocations"], table)
    addr = row["start"]
    fields = [{k: f[k] for k in ("offset", "width", "kind", "addend")} for f in row["relocations"]]
    checks["encode_eip712"] = verify_site(img, addr, prior.pop(addr), wrapper, fields,
                                          bytes.fromhex(row["lsda_hex"]))
    return checks
