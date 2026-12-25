"""Check the 55e6c914e8 layout against the original Storage compiler comparison."""
import csv
from functools import lru_cache
import io
import json
import struct

from disjoint import H, F, L
from scope import HERE, ROOT, require, sha

W6 = "research/work-items/RE-002-i11364-elf-layout-data-w6-buildsh-unwinds/"
FROZEN = {
    "fde.bin": "87892118ffa3bbc86aa3e3e235504df1031b409cf874ce7ea0e5a2323fee240c",
    "lsda.bin": "08d0f9c5848664ff23347fd297414c5372458558e132a12d3484cf0386eb510a",
    "hdr/hdr.bin": "a0a05efc486f43d43da0ced2aaf34efcd87fba6ef7c29b1f9df97a80e4627594",
}
WAVE = "research/work-items/RE-009-i3910-storage-integration/wave32.json"
LEDGER = "dd4ba7753465a5f95f2eed652fad9da7f56d49b5d2b32673b19da8758ac9e2ed"
RETAINED = "a2f997286344fdf927b47961503c6a15a0fb16a7079fb0a51ec1b83de8be6f62"


@lru_cache(maxsize=None)
def historical(path, raw):
    """Invert the W6 record insertions. Authenticate the entire prior file."""
    if not path.startswith(W6):
        return raw, ()
    suffix = path[len(W6):]
    digest = FROZEN[suffix]
    if sha(raw) == digest:
        return raw, ()
    mapping = (HERE / "projection.tsv").read_bytes()
    require(sha(mapping) == "6fe219bce17fdff372a97da2bc2adb71592ae5e208511193ac2fbac749d1e7f9", "offset map")
    old, runs, end = bytearray(), [], 0
    for r in csv.DictReader(io.StringIO(mapping.decode()), delimiter="\t"):
        if r["file"] != suffix:
            continue
        start, pos, size = (int(r[key]) for key in ("frozen_offset", "live_offset", "bytes"))
        require(start == len(old) and pos >= end and size > 0 and pos + size <= len(raw), "nonmonotone mapping")
        runs.append((start, pos, size))
        old.extend(raw[pos:pos + size])
        end = pos + size
    require(sha(old) == digest, "historical W6 bytes")
    return bytes(old), tuple(runs)


def offsets(frozen, pinned):
    """Translate only the source offset of each affected registration."""
    result = []
    changed = 0
    sources = {}
    for line in frozen.splitlines():
        fields = line.split("\t")
        path = fields[5]
        if path.startswith(W6):
            if path not in sources:
                raw = (ROOT / path).read_bytes()
                require(pinned[path] == sha(raw), "W6 source digest")
                sources[path] = historical(path, raw)[1]
            runs = sources[path]
            if runs:
                at, n = int(fields[7]), int(fields[2])
                new, = [b + at - a for a, b, size in runs if a <= at and at + n <= a + size]
                fields[7] = str(new)
                changed += 1
        result.append("\t".join(fields))
    require(changed == (98 if any(sources.values()) else 0), "incomplete W6 registration map")
    return "\n".join(result) + "\n"


def compiler_records(image, compiled, positions):
    """Individual, unpadded predictions keyed by section and starting address."""
    start = image.secs[H]["address"]
    items = {}
    for va, frame in compiled.items():
        p = positions[va]
        hdr = start + 12 + 8 * p["index"]
        items[H, hdr] = struct.pack("<ii", va - start, p["fde"] - start)
        items[F, p["fde"]] = p["encoded"]
        if p["lsda"]:
            items[L, p["lsda"]] = frame["lsda"]
    require(len(items) == 1601, "compiler intervals")
    return items


def retained(rows, pinned, image, compiled, positions):
    """Validate exact whole semantic records on both sides before comparing original identities."""
    file = ROOT / WAVE
    if not file.exists():
        return rows
    raw = file.read_bytes()
    require(sha(raw) == LEDGER, "unreviewed coverage ledger")
    sheet = json.loads(raw)
    names = {r["kept"] for r in sheet}
    current = sorted((r for r in rows if r["id"] in names), key=lambda r: r["address"])
    require(len(sheet) == len(names) == len(current) == 60 and
            sha(json.dumps(current, sort_keys=True).encode()) == RETAINED, "retained metadata identities")
    kept = {r["id"]: r for r in current}
    expected = compiler_records(image, compiled, positions)
    original, seen, files = [], set(), {}
    suffixes = 0

    def load(path):
        if path not in files:
            content = (ROOT / path).read_bytes()
            require(sha(content) == pinned[path], "registration source or evidence digest")
            files[path] = content
        return files[path]

    def checked(r):
        src, size = r["source"], r["size"]
        require(r["target"] == "node115" and r["component"] == "storage" and r.get("relocations") is None
                and src["encoding"] in ("binary", "hex") and src.get("length", size) == size,
                "registered metadata shape")
        load(r["evidence"])
        data = load(src["path"])
        if src["encoding"] == "hex":
            data = bytes.fromhex(data.decode())
        offset = src.get("offset", 0)
        require(0 <= offset and offset + size <= len(data), "registered source length")
        body = data[offset:offset + size]
        where = image._offset(r["section"], r["address"])
        require(sha(body) == src["body_sha256"] == r["target_body_sha256"]
                and body == image.data[where:where + size], "registered bytes disagree")
        return body

    for note in sheet:
        former, live = note["corroboration"], kept[note["kept"]]
        key = live["section"], live["address"]
        require(key not in seen and key in expected and note["slots"] == note["kept_offset"] == 0
                and note["kept_size"] == live["size"] and former["size"] == note["size"]
                and former["target_body_sha256"] == note["sha256"] and note["address"] == hex(key[1])
                and (former["section"], former["address"]) == key
                and former.get("dependency") == live.get("dependency"), "coverage correspondence")
        seen.add(key)
        earlier, semantic = checked(former), checked(live)
        require(semantic == expected[key] and earlier.startswith(semantic), "different compiler record")
        if len(earlier) != len(semantic):
            # The newer table ends immediately after its semantic terminator.
            # Only the earlier source and reference include the alignment.
            require(key[0] == L and len(earlier) == (len(semantic) + 3) & ~3 and semantic[-1] == 0
                    and earlier[len(semantic):] == bytes(3), "invalid LSDA alignment")
            suffixes += 1
        original.append(former)
    require(suffixes == 6, "alignment count")
    # Keep this projection internal. The caller must still inspect the real
    # registry and evidence pins, including all unaffected records.
    return [r for r in rows if r["id"] not in names] + original
