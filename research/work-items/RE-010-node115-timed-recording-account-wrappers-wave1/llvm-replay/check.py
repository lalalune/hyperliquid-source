"""Replay the lossless report deltas and independently check the #115 ELF fields."""
import hashlib
import json
import runpy
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402


def require(ok, name):
    if not ok:
        raise ValueError(name)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def replay(packet, capture):
    raw = (packet / "records.json").read_bytes()
    require(sha(raw) == capture["archive_sha256"], "archived report")
    doc = json.loads(raw)
    mapping = {a: b for a, b, n in capture["changes"]}
    counts = Counter()
    for row in doc["records"]:
        for field in row["relocations"]:
            name, sep, suffix = field["symbol"].rpartition(".llvm.")
            if sep and suffix in mapping:
                counts[suffix] += 1
                field["symbol"] = name + sep + mapping[suffix]
    require(counts == {a: n for a, b, n in capture["changes"]}, "module reference counts")
    fresh = (json.dumps(doc, indent=2) + "\n").encode()
    require(sha(fresh) == capture["fresh_sha256"], "raw fresh report")
    verifier = runpy.run_path(str(packet / "verify.py"))["verify_report"]
    require(verifier(raw, doc) == mapping, "suffix correspondence")
    require((json.dumps(doc, indent=2) + "\n").encode() == fresh, "fresh input mutated")
    print(packet.name, sha(fresh), sum(counts.values()), "changed suffixes")
    return doc


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    require(sha(image) == digest, "node #115 digest")
    print("Linux x86-64 node #115", digest)
    sec = {s["name"]: s for s in sections(image)}
    text = sec[".text"]
    fdes = Counter((r["start"], r["end"]) for r in eh_frame_records(image)[1])
    dyn = sec[".rela.dyn"]
    table = image[dyn["offset"]:dyn["offset"] + dyn["size"]]
    got = {s: a for s, info, a in struct.iter_unpack("<QQq", table) if info & 0xffffffff == 8}
    bounds = []
    for name, capture in json.loads((HERE / "capture.json").read_bytes()).items():
        packet = HERE.parents[1] / name
        doc = replay(packet, capture)
        data = (packet / "rebuilt.hex").read_bytes()
        require(sha(data) == capture["rebuilt_hex_sha256"], "fresh compiler output")
        blob = bytes.fromhex(data.decode())
        require(doc["target_sha256"] == digest and doc["rebuilt_sha256"] == sha(blob), "report digests")
        spans = set()
        size = raw = unmasked = fields = slots = 0
        for row in doc["records"]:
            a, b = row["start"], row["end"]
            bounds.append((a, b))
            require(fdes[a, b] == 1 and text["address"] <= a < b <= text["address"] + text["size"], "FDE")
            n = b - a
            # Wave 1 intentionally stores common wrapper templates once.
            start = row["source_offset"]
            require(row["size"] == row["source_length"] == n and 0 <= start <= len(blob) - n, "extent")
            spans.add((start, start + n))
            off = text["offset"] + a - text["address"]
            target = image[off:off + n]
            source = blob[start:start + n]
            require(sha(target) == row["target_body_sha256"] and sha(source) == row["source_body_sha256"], "body")
            covered = set()
            for r in row["relocations"]:
                k = r["offset"]
                require(0 <= k <= n - 4 and r["width"] == 4 and r["addend"] == -4
                        and r["kind"] in (2, 4, 9, 41, 42), "compiler relocation")
                require(covered.isdisjoint(range(k, k + 4)), "overlapping fields")
                covered.update(range(k, k + 4))
                va = a + k + 4 + struct.unpack_from("<i", target, k)[0]
                require(va == r["target_va"] and got.get(va) == r.get("got_target_va"), "ELF referent")
                slots += int(va in got)
                fields += 1
            diffs = {k for k in range(n) if target[k] != source[k]}
            require(diffs <= covered and n - len(diffs) == row["raw_equal_bytes"], "raw comparison")
            require(n - len(covered) == row["non_reloc_equal_bytes"] == row["non_reloc_total_bytes"], "mask")
            size += n
            raw += n - len(diffs)
            unmasked += n - len(covered)
        cursor = 0
        for lo, hi in sorted(spans):
            require(lo == cursor, "source overlap or gap")
            cursor = hi
        require(cursor == len(blob), "unclaimed source bytes")
        print(len(spans), "stored source slices", len(blob), "bytes")
        print(len(doc["records"]), "FDEs", size, "bytes", raw, "raw equal", unmasked,
              "non-relocation equal", fields, "relocations", slots, "relative slots")
    bounds.sort()
    require(len(bounds) == 120 and all(x[1] <= y[0] for x, y in zip(bounds, bounds[1:])), "joint coverage")


if __name__ == "__main__":
    main()
