"""RE-010 #3912. Check all ten #115 first-party comparisons in each standard link."""
from collections import Counter
import json
import re
import struct

from compare_hashes import BUILD, HERE, PRIOR, SHA, Object, bind, model, read, reject, require, sha
from byte_progress import compare

PUBLIC = HERE.with_name("RE-010-node115-action-public-recovery")
SEND_TYPE = 0x3bca050
# Pairs are target and alternate lengths, never an aligned prefix.
ALTERNATES = {0x36aadf0: (286, 270), 0x421bb70: (1300, 1288),
              0x46e1cb0: (1380, 1354), 0x14cef90: (561, 555), 0x41c5490: (852, 788)}


def first_party():
    records = {}
    for packet in (PRIOR, HERE, PUBLIC):
        saved = json.loads((packet / "records.json").read_bytes())
        require(saved["target_sha256"] == SHA, "record digest")
        for row in saved["records"]:
            if row["dependency"] is None:
                require(row["start"] not in records, "duplicate FDE")
                records[row["start"]] = row
    require(len(records) == 10, "first-party signer set")
    return records


def objects(path):
    return [Object(f) for crate in ("typed", "signing")
            for f in sorted(path.glob(f"signing.{crate}.*.o"))]


def locate(group, record):
    # A change in Chain's definition changes Rust hashes. Keep crate, impl,
    # function and size. In particular the two Typed instances must be unique.
    fragment = record["symbol"].split("17h")[0] + "17h"
    start = record["start"]
    n = record["end"] - start
    (obj, section), = [(o, s) for item in group for o, s in item.candidates(fragment, n, start)
                       if s.startswith(".text." + fragment)]
    return obj, section


def name_shape(name):
    # Compare names only as an extra diagnostic across the two crate layouts.
    # The symbol and section bytes themselves never enter a code mask.
    name = re.sub(r"17h[0-9a-f]{16}E", "17hE", name)
    name = re.sub(r"\.llvm\.[0-9]+", ".llvm", name)
    return re.sub(r"\.Lanon\.[0-9a-f]{32}\.", ".Lanon.", name)


def send_data(obj, actual, old):
    # Anonymous sections and the offset in the string pool changed in this link.
    offset, name = actual["value"], actual["section"]
    if actual["offset"] == 20:
        text = old["data"]["text"].encode()
        field, = obj.relocs(name)
        require((field["kind"], field["offset"], field["addend"], field["value"]) == (1, 0, 0, 0),
                "prefix pointer")
        require(obj.bytes(name) == struct.pack("<QQ", 0, len(text)) and
                obj.bytes(field["section"]) == text, "prefix bytes and length")
    else:
        text = bytes.fromhex(old["data"]["bytes_hex"])
        require(obj.bytes(name)[offset:offset+len(text)] == text, "SendMultiSig literal")
    return offset, len(text)


def check_link(image, group, records):
    result = []
    for start, r in sorted(records.items()):
        size = r["end"] - start
        require(image.exact_fde(start) == (start, start + size), "function boundary")
        obj, section = locate(group, r)
        body = obj.bytes(section)
        target = read(image, start, size)
        require((sha(body), sha(target)) == (r["source_body_sha256"], r["target_body_sha256"]),
                "unmodified code digests")
        lsda_name = ".gcc_except_table." + section[6:]
        table = obj.bytes(lsda_name) if lsda_name in obj.names else b""
        require(table.hex() == r.get("lsda_hex", ""), "exception table")
        if table:
            require(read(image, r["lsda"], len(table)) == table, "exception table bytes")
        fields = list(obj.relocs(section))
        data = []
        for f, old in zip(fields, r["relocations"], strict=True):
            require(all(f[key] == old[key] for key in ("offset", "kind", "addend")), "RELA layout")
            if start == SEND_TYPE and f["kind"] == 2 and "data" in old:
                data.append(send_data(obj, f, old))
            else:
                require(f["value"] == old["value"], "symbol value")
                for key in ("symbol", "section"):
                    require(name_shape(f[key]) == name_shape(old[key]), f"{start:#x} +{f['offset']} {key}")
        if start == SEND_TYPE:
            require(len(data) == 5, "five literal edges")
            print("SendMultiSig literals (section offset, length)", data)
        stats = compare(body, target, fields)
        require(stats == r["comparison"] and stats["relocation_qualified"], "fixed bytes")
        # Check the previously observed #115 destinations separately. Never
        # register the rebound bytes or derive a field mask from the target.
        bind(body, target, start, r["relocations"])
        for f in r["relocations"]:
            wrong = [dict(g, destination=g["destination"]+1) if g is f else g for g in r["relocations"]]
            reject(bind, body, target, start, wrong)
        result.append((start, sha(body), fields, table, stats))
        print(f"{start:#x} {stats['raw_equal_bytes']}/{size} raw, {stats['non_relocation_bytes']} fixed,"
              f" {len(fields)} RELA, {len(table)} LSDA, {sha(body)}")
    kinds = Counter(f["kind"] for _, _, fields, _, _ in result for f in fields)
    require(kinds == {2: 47, 4: 54, 9: 91}, "field counts")
    return result


def main():
    image = model.load_image(expected=SHA)
    print("Linux x86-64 node #115", SHA)
    records = first_party()
    _, fdes = model.eh_frame_records(image.blob, image.sections)
    tables = {w["start"]: w["lsda"] for w in fdes if w["start"] in records}
    require(tables == {addr: r.get("lsda") for addr, r in records.items()}, "LSDA ownership")
    one, two = [check_link(image, objects(BUILD / i), records) for i in ("1", "2")]
    require(one == two, "different standard links")
    for i in ("1", "2"):
        alt = objects(BUILD / i / "field")
        for start, (size, other) in ALTERNATES.items():
            r = records[start]
            require(r["end"] - start == size, "negative target extent")
            reject(locate, alt, r)
            locate(alt, dict(r, end=start + other))
            print(f"field link {i} {start:#x} rejected {other} vs {size}")
    print("Two standard links, 10 first-party bodies, all 192 shifted destinations rejected per link")


if __name__ == "__main__":
    main()
