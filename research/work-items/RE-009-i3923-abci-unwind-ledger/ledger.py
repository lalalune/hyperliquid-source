"""RE-009 #3923: reconcile first-party ABCI unwind results for Linux node #115."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import sys
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import unwind_registry as registry
from unwind_registry import uc, require

FIELDS = ("start", "end", "id", "result", "evidence", "fde_bytes", "lsda_bytes", "target_record")
RANK = {**registry.RANK, "different": 4, "open": 5}
# Only compiler-side records. Never take a packet's target frame or its verdict.
COMPILER_FIELDS = {"model_unwind", "source_frame", "object_frame", "source_unwind",
                   "object/frame", "object_unwind", "compiler_frame", "compiler/frame"}


def rows(path):
    with path.open() as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


def render(keys, records):
    lines = ["\t".join(keys)]
    lines.extend("\t".join(str(row[k]) for k in keys) for row in records)
    return "\n".join(lines) + "\n"


def classify(compiled, target):
    require(compiled.get("start", False) is None, "expected unlinked compiler frame")
    # The packets serialize bytes as hex and tuples as arrays. Compare the six
    # fields consumed by unwind_compare_115, retaining JSON number/type differences.
    def canonical(value):
        return json.dumps(value, default=bytes.hex, sort_keys=True, allow_nan=False)

    diff = [k for k in uc.FIELDS if canonical(compiled[k]) != canonical(target[k])]
    if not diff:
        return "equal"
    if diff == ["cfa"] and uc.trimmed(bytes.fromhex(compiled["cfa"])) == uc.trimmed(target["cfa"]):
        return "padding"
    return "different"


def check_binary_frame(target, row, field):
    """Compare raw compiler records after resolving only their link-time pointers."""
    va = row["start"]
    frame = target.frame(va)
    fa, ca, la = frame["fde"], frame["cie_va"], frame["lsda_va"]
    if field == "object_fde":
        cie = bytes.fromhex(row["cie"])
        fde = bytearray.fromhex(row["object_fde"])
        require(la is None, "unexpected LSDA")
    elif field == "unwind/placed_fde":
        cie = bytes.fromhex(row["unwind"]["cie"])
        fde = bytes.fromhex(row["unwind"]["placed_fde"])
        require(la is None, "unexpected LSDA")
    elif field == "unwind_and_location":
        source = row[field]
        cie = bytes.fromhex(source["placed_cie"])
        fde = bytes.fromhex(source["placed_fde"])
        check_table(target, la, frame["lsda"], source["lsda"])
    else:
        # Both Rust probes recorded PC32 relocations at CIE+19 and FDE+8,+17.
        if field == "unwind/source_fde":
            source = row["unwind"]
            cie = bytearray.fromhex(source["source_cie"])
            fde = bytearray.fromhex(source["source_fde"])
            slot = int(source["personality_slot"], 16)
            table = source["lsda_hex"]
        else:
            require(field == "frame/object_fde", "unrecognized frame")
            source = row["frame"]
            cie = bytearray.fromhex(source["object_cie"])
            fde = bytearray.fromhex(source["object_fde"])
            slot = source["personality_slot"]
            table = source["lsda"]
        require(frame["personality"] == "rust_eh_personality" and
                cie[19:23] == fde[17:21] == bytes(4), "personality or LSDA field")
        struct.pack_into("<i", cie, 19, slot - ca - 19)
        struct.pack_into("<i", fde, 17, la - fa - 17)
        check_table(target, la, frame["lsda"], table)
    if isinstance(fde, bytearray):
        require(fde[8:12] == bytes(4), "object function field")
        struct.pack_into("<Ii", fde, 4, fa + 4 - ca, va - fa - 8)
    require(cie == target._record_bytes(ca), "CIE differs")
    require(fde == target._record_bytes(fa), "FDE differs")
    return "equal"


def check_table(target, address, parsed, raw):
    table = bytes.fromhex(raw)
    size = len(parsed)
    require(len(table) in (size, (size + 3) // 4 * 4), "exception table extent")
    start = target._offset(".gcc_except_table", address)
    require(target.data[start:start + len(table)] == table, "exception table differs")


def model_result(packet, doc, row, frame):
    """Select compiler models by their original bytes, before inspecting unwind data."""
    bodies = (packet.parent / "bodies.bin").read_bytes()
    results = set()
    for model in doc["models"]:
        start, size = model["offset"], model["length"]
        require(0 <= start < start + size <= len(bodies), "model slice")
        code = bodies[start:start + size]
        if hashlib.sha256(code).hexdigest() == row["source_body_sha256"]:
            require(size == frame["range"], "model extent")
            results.add(classify(model["unwind"], frame))
    require(len(results) == 1, "missing or conflicting compiler models")
    return results.pop()


BINARY_FIELDS = {"object_fde", "unwind/placed_fde", "unwind_and_location",
                 "unwind/source_fde", "frame/object_fde"}


def supplement(target, source):
    va = int(source["start"], 16)
    packet = source["packet"]
    path = (ITEMS / packet).resolve()
    require(path.is_relative_to(ITEMS) and path.suffix == ".json", "packet path")
    doc = bp.loads_evidence(path.read_bytes())
    require(doc.get("target_sha256", doc.get("node115", doc.get("sha256"))) == uc.SHA256, "packet target")
    index, field = source["index"], source["field"]
    if index == "-":
        require(packet == "RE-009-i3923-abci-spot-user-writer/records.json" and field == "frame",
                "unexpected standalone frame")
        row = doc
    else:
        require(index.isdecimal() and field in COMPILER_FIELDS | BINARY_FIELDS | {"models/unwind"}, "compiler frame path")
        row = doc["records"][int(index)]
    require(row["start"] in (va, hex(va)), "packet address")
    frame = target.frame(va)
    body = target.body(va, frame["range"])
    require(hashlib.sha256(body).hexdigest() == row.get("target_body_sha256", row.get("target_sha256")),
            "packet body")
    if field in BINARY_FIELDS or field == "models/unwind":
        require(row["end"] == va + frame["range"], "packet extent")
    if field in BINARY_FIELDS:
        return check_binary_frame(target, row, field)
    if field == "models/unwind":
        return model_result(path, doc, row, frame)
    compiled = row
    for part in field.split("/"):
        compiled = compiled[part]
    if index == "-" and "start" not in compiled:
        # The spot-user writer serializes the object via unpack_frame without a load address.
        compiled = dict(compiled, start=None)
    return classify(compiled, frame)


def source_digest(name, va):
    source = bp.loads_evidence((ITEMS / name / "records.json").read_bytes())
    require(source["target_sha256"] == uc.SHA256, "source target")
    if name == "RE-009-node115-hash-quorum-json":
        model, = [r for r in source["models"] if int(r["address"], 16) == va]
        return model["body_sha256"]
    original, = [r for r in source["records"] if r["start"] == va]
    if name in ("RE-002-node115-elf-root-sets", "RE-009-node115-abci-root-thunk-visitors"):
        model = source["models"][original["model"]]
        return hashlib.sha256(bytes.fromhex(model["body"])).hexdigest()
    return original["source_body_sha256"]


def rebuilt(target):
    doc = bp.loads_evidence((HERE / "frames.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "rebuild target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va not in seen and row["end"] == target.fdes[va]["end"], "rebuild extent")
        seen.add(va)
        name = row["packet"]
        require(Path(name).name == name and (name.startswith("RE-009-") or
                name == "RE-002-node115-elf-root-sets"), "rebuild packet")
        require(row["source_body_sha256"] == source_digest(name, va), "compiler digest")
        body = target.body(va, row["end"] - va)
        require(row["target_body_sha256"] == hashlib.sha256(body).hexdigest(), "rebuild body")
        yield va, classify(row["compiled"], target.frame(va)), f"frames.json#{i}"


def writer_result(compiled, frame):
    """Keep a differing LSDA visible even when the code and frame instructions match."""
    result = classify(compiled, frame)
    if compiled["lsda"] is None:
        require(compiled["sites"] is None, "unexpected call sites")
        return result
    data = bytes.fromhex(compiled["lsda"])
    parsed = uc.parse_lsda(data, 0, len(data), lambda at, raw: None)
    require(parsed["raw"] == data and
            [list(site) for site in parsed["sites"]] == compiled["sites"], "compiler call sites")
    if result == "different" and frame["lsda"] is not None:
        decoded = dict(compiled, lsda=data, sites=parsed["sites"])
        for key in ("cie", "cfa"):
            decoded[key] = bytes.fromhex(decoded[key])
        if decoded["types"] is not None:
            decoded["types"] = tuple(decoded["types"])
        if uc.differences(decoded, frame) == ["lsda"] and uc.cause(decoded, frame) == "call-site-ranges":
            return "call-site-ranges"
    return result


def check_wave(target, row, original, blob):
    require(original["component"] == "abci" and original["source_packet"] == row["packet"],
            "wave source packet")
    return check_slice(target, row, original, blob, original["bytes"])


def check_slice(target, row, original, blob, size):
    va = row["start"]
    require(va == original["start"] and row["end"] == original["end"] == va + size
            and target.fdes[va]["end"] == row["end"], "wave extent")
    offset = original["source_offset"]
    require(0 <= offset < offset + size <= len(blob), "wave slice")
    body = blob[offset:offset + size]
    require(hashlib.sha256(body).hexdigest() == original["source_body_sha256"]
            == row["source_body_sha256"], "wave compiler body")
    native = target.body(va, size)
    require(hashlib.sha256(native).hexdigest() == original["target_body_sha256"]
            == row["target_body_sha256"], "wave target body")
    require(bp.compare(body, native, original["relocations"])["relocation_qualified"], "wave code")
    return writer_result(row["compiled"], target.frame(va))


def wave_frames(target):
    doc = bp.loads_evidence((HERE / "waves.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "wave target")
    inputs = {}
    for wave in (5, 9):
        folder = ITEMS / f"RE-001-node115-first-party-wave{wave}-consolidation"
        census = bp.loads_evidence((folder / "census.json").read_bytes())
        require(census["target"]["sha256"] == uc.SHA256, "consolidation target")
        blob = (folder / "bodies.bin").read_bytes()
        require(hashlib.sha256(blob).hexdigest() == census["bodies"]["sha256"], "wave bodies")
        for entry in census["records"]:
            key = (wave, entry["start"])
            require(key not in inputs, "duplicate consolidated start")
            inputs[key] = entry, blob
    seen = set()
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va not in seen, "duplicate wave record")
        seen.add(va)
        original, blob = inputs[row["wave"], va]
        yield va, check_wave(target, row, original, blob), f"waves.json#{i}"


READER_INPUTS = {
    "RE-006-i3911-transport-dec24-slow-engine-constructor": ("records.json", "rebuilt.hex"),
    "RE-009-node115-abci-hst-visit-seq-variant": ("records.json", "bodies.bin"),
    "RE-002-node115-elf-root-lists": ("records.json", "models"),
    "RE-002-node115-state-sequence-writers": ("census.json", "bodies.bin"),
    "RE-002-node115-state-sequence-writers-b": ("census.json", "bodies.bin"),
}


def reader_source(folder, va):
    filename, store = READER_INPUTS[folder.name]
    doc = bp.loads_evidence((folder / filename).read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "reader source")
    original, = [r for r in doc["records"] if r["start"] == va]
    if store == "models":
        model = doc["models"][original["model"]]
        code = bytes.fromhex(model["body"])
        return dict(original, source_body_sha256=hashlib.sha256(code).hexdigest(),
                    source_offset=0, target_body_sha256=original["sha256"],
                    relocations=[dict(r, width=4) for r in model["fields"]]), code
    if store == "rebuilt.hex":
        return original, bytes.fromhex((folder / store).read_text())
    if filename == "records.json":
        original = dict(original, relocations=[
            dict(offset=r["offset"], width=4, kind=r["type"], addend=r["addend"])
            for r in original["relocations"]])
    return original, (folder / store).read_bytes()


def reader_frames(target):
    doc = bp.loads_evidence((HERE / "readers.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "reader target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va, name = row["start"], row["packet"]
        require(name in READER_INPUTS and va not in seen, "reader provenance")
        seen.add(va)
        source, blob = reader_source(ITEMS / name, va)
        verdict = check_slice(target, row, source, blob, source["end"] - va)
        yield va, verdict, f"readers.json#{i}"


def boundary_frames(target):
    doc = bp.loads_evidence((HERE / "boundaries.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "boundary target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        name, va = row["packet"], row["start"]
        require(name in ("RE-009-node115-abci-execution-edges", "RE-009-node115-abci-hash-batch-identity",
                         "RE-009-node115-abci-end-block-history"), "boundary packet")
        require(va not in seen, "duplicate boundary")
        seen.add(va)
        source = bp.loads_evidence((ITEMS / name / "compiled.json").read_bytes())
        require(source["target_sha256"] == uc.SHA256, "boundary source")
        original, = [r for r in source["records"] if r["start"] == va]
        blob = (ITEMS / name / "bodies.bin").read_bytes()
        verdict = check_slice(target, row, original, blob, original["end"] - va)
        yield va, verdict, f"boundaries.json#{i}"


def writer_frames(target):
    doc = bp.loads_evidence((HERE / "writers.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "writer target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va, name = row["start"], row["packet"]
        require(va not in seen and row["end"] == target.fdes[va]["end"], "writer extent")
        seen.add(va)
        if name == "RE-009-i3910-storage-exchange-abci-hash-wave3":
            source = bp.loads_evidence((ITEMS / name / "records.json").read_bytes())
            require(source["target"]["sha256"] == uc.SHA256, "exchange input")
        else:
            require(Path(name).name == name and name.startswith("RE-001-node115-residual-"), "writer packet")
            source = bp.loads_evidence((ITEMS / name / "comparison.json").read_bytes())
            require(source["target_sha256"] == uc.SHA256, "writer input")
        original, = [r for r in source["records"] if r["start"] == va]
        require(original["source_body_sha256"] == row["source_body_sha256"], "writer compiler body")
        body = target.body(va, row["end"] - va)
        require(hashlib.sha256(body).hexdigest() == row["target_body_sha256"]
                == original["target_body_sha256"], "writer target body")
        frame = target.frame(va)
        if name == "RE-009-i3910-storage-exchange-abci-hash-wave3":
            require(writer_result(row["original"], frame) == "call-site-ranges", "exchange control")
        yield va, writer_result(row["compiled"], frame), f"writers.json#{i}"


HST = "RE-009-i3923-abci-json-hst/census.json"


def check_placed(target, row):
    """The HST packet preserves compiler CIE and FDE bytes after pointer placement."""
    va = row["start"]
    frame = target.frame(va)
    require(row["end"] == va + frame["range"], "placed extent")
    body = target.body(va, frame["range"])
    require(hashlib.sha256(body).hexdigest() == row["target_body_sha256"], "placed body")
    source = row["unwind"]
    for key, address in (("placed_cie", frame["cie_va"]), ("placed_fde", frame["fde"])):
        require(bytes.fromhex(source[key]) == target._record_bytes(address), key)
    # Check the entire section from the compiler, including alignment after
    # the parsed LSDA. Count only the parsed size, like the shared importer.
    offset = target._offset(".gcc_except_table", frame["lsda_va"])
    size = len(frame["lsda"])
    table = bytes.fromhex(source["lsda"])
    require(len(table) == (size + 3) // 4 * 4 and table == target.data[offset:offset + len(table)],
            "placed LSDA")


def scope():
    found = {}
    for w in bp.load_registry(ROOT)["windows"]:
        if w["target"] != "node115" or w["component"] != "abci" or w.get("dependency"):
            continue
        va = w["start"]
        require(va not in found, f"duplicate ABCI start {va:#x}")
        found[va] = w
    return found


COPIES = ITEMS / "RE-001-node115-exact-copy-registration"


def copy_index():
    result = {}
    for name in ("strict.json", "differing.json"):
        doc = bp.loads_evidence((COPIES / name).read_bytes())
        require(doc["target_sha256"] == uc.SHA256, "copy target")
        for entry in doc["records"]:
            key = (name, entry["start"])
            require(key not in result, "duplicate copy")
            result[key] = entry
    return result


def check_copy(target, row, entry, anchors):
    """Transfer an exact comparison through one documented copy, never through a chain."""
    va, origin = int(row["start"], 16), int(row["origin"], 16)
    require(va != origin and va == entry["start"] and origin == entry["twin_start"] == entry["origin_start"]
            and entry["origin_reused"] is False, "copy provenance")
    require((origin, row["evidence"]) in anchors, "no independent exact comparison")
    original = target.frame(origin)
    require(registry.frame_digest(original) == row["record"], "origin record")
    length = entry["end"] - va
    require(length == original["range"] == target.frame(va)["range"], "copy extent")
    source = entry["compiled_source"] if "filled_fields" in entry else entry["source"]
    path = (ROOT / source["path"]).resolve()
    require(path.is_relative_to(ITEMS) and source["encoding"] == "binary", "compiler source path")
    start = source["offset"]
    require(start >= 0 and source["length"] == length, "compiler extent")
    code = path.read_bytes()[start:start + length]
    require(len(code) == length and hashlib.sha256(code).hexdigest() == source["body_sha256"]
            == row["body_sha256"], "compiler body")
    for address in (origin, va):
        native = target.body(address, length)
        if address == va:
            require(hashlib.sha256(native).hexdigest() == entry["target_body_sha256"], "copy body")
        result = bp.compare(code, native, entry["relocations"])
        require(result["relocation_qualified"], "copy code mismatch")
    # A code match is necessary but says nothing about cleanup or padding.
    require(not uc.differences(original, target.frame(va)), "copy frame mismatch")


def verified_copies(target, imported, choices):
    anchors = {(va, record["evidence"].removeprefix("research/work-items/"))
               for va, record in imported.items() if record["result"] == "equal"}
    anchors.update((va, path) for va, candidates in choices.items()
                   for verdict, path in candidates if verdict == "equal")
    entries = copy_index()
    seen = set()
    for row in rows(HERE / "copies.tsv"):
        va = int(row["start"], 16)
        require(va not in seen, "duplicate copy row")
        seen.add(va)
        check_copy(target, row, entries[row["group"], va], anchors)
        yield va, "copies.tsv#" + row["start"]


PENDING = {
    0x37BB4F0: ("RE-009-i3923-abci-book-flags-b-37bb4f0", "flags"),
    0x2357040: ("RE-009-i3923-signer-remap-collectors-115", "first"),
    0x5B7A830: ("RE-009-i3923-signer-remap-collectors-115", "second"),
    0x57D3EB0: ("RE-009-i3923-pending-ring-copy-115", "ring"),
    0x2759EB0: ("RE-009-node115-spot-user-state-json-copy", "main"),
}


def pending_source(va):
    name, variant = PENDING[va]
    folder = ITEMS / name
    doc = bp.loads_evidence((folder / "records.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "pending target")
    if variant == "flags":
        row, = doc["records"]
        return row, (folder / "bodies.bin").read_bytes()
    if variant == "ring":
        fields = [dict(r, kind=r["type"], width=4) for r in doc["relocations"]]
        return dict(doc, source_offset=0, source_body_sha256=doc["body_sha256"],
                    relocations=fields), (folder / "body.bin").read_bytes()
    model, = [m for m in doc["models"] if int(m["address"], 16) == va]
    fields = [dict(r, width=4) for r in model["fields"]]
    return dict(model, start=va, end=int(model["end"], 16), source_body_sha256=model["body_sha256"],
                relocations=fields), (folder / "bodies.bin").read_bytes()


def pending_frames(target):
    doc = bp.loads_evidence((HERE / "pending.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "pending input")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va not in seen and PENDING.get(va) == (row["packet"], row["variant"]), "pending variant")
        seen.add(va)
        original, blob = pending_source(va)
        yield va, check_slice(target, row, original, blob, row["end"] - va), f"pending.json#{i}"
    require(seen == PENDING.keys(), "pending coverage")


HISTORY = "RE-009-node115-abci-history-insert-frame"


ORDER_GATE = "RE-009-i3923-hyperliquidity-ensure-orders-115"
ENTRY = "RE-009-node115-abci-history-record-entry"
REPEATED = {0x420B9C0: ENTRY, 0x2754C70: ENTRY + "-copy",
            0x2D1D600: ORDER_GATE, 0x5185200: ORDER_GATE, 0x5185480: ORDER_GATE}


def repeated_source(va):
    packet = REPEATED[va]
    folder = ITEMS / packet
    gate = packet == ORDER_GATE
    doc = bp.loads_evidence((folder / ("records.json" if gate else "compiled.json")).read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "repeated source target")
    row, = [r for r in doc["records"] if r["start"] == va]
    blob = (ITEMS / (ORDER_GATE if gate else ENTRY) / "bodies.bin").read_bytes()
    if gate:
        require(hashlib.sha256(blob).hexdigest() == doc["bodies_sha256"], "order gate body")
    return row, blob


def repeated_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "repeated target")
    seen, builds = set(), {}
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in REPEATED and va not in seen and row["packet"] == REPEATED[va], "repeated address")
        seen.add(va)
        source, blob = repeated_source(va)
        size = row["end"] - va
        if row["packet"] == ORDER_GATE:
            # The gate packet pins the full ELF and the unlinked body, without per-window target digests.
            require(size == 630, "order gate extent")
            source = dict(source, target_body_sha256=hashlib.sha256(target.body(va, size)).hexdigest())
        digest = source["source_body_sha256"]
        require(builds.setdefault(digest, row["compiled"]) == row["compiled"], "inconsistent repeated build")
        yield va, check_slice(target, row, source, blob, size), f"orders.json#{i}"
    require(seen == REPEATED.keys(), "repeated coverage")


THREADS = {
    0x2C7D950: ("line-count-watch", "watch"),
    0x4D99190: ("state-decode-thread", "load"),
    0x2706500: ("batch-fold", None),
    0x22ED710: ("batch-runner-parallel", "run"),
}


def thread_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "thread target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in THREADS and va not in seen, "thread address")
        seen.add(va)
        name, variant = THREADS[va]
        packet = "RE-009-node115-abci-" + name
        require(row["packet"] == packet, "thread packet")
        folder = ITEMS / packet
        original = bp.loads_evidence((folder / "compiled.json").read_bytes())
        require(original["target_sha256"] == uc.SHA256, "thread source target")
        source, = [r for r in original["records"] if r["start"] == va]
        require(source.get("variant", source.get("layout")) == variant, "thread build variant")
        blob = (folder / "bodies.bin").read_bytes()
        yield va, check_slice(target, row, source, blob, row["end"] - va), f"threads.json#{i}"
    require(seen == THREADS.keys(), "thread coverage")


SERIALIZERS = {
    0x5483230: "RE-001-node115-abci-buffered-response",
    0x54835F0: "RE-001-node115-abci-nested-response",
    0x51AE110: "RE-001-node115-abci-meta-rmp",
    0x3671C00: "RE-001-i3912-latest-rate-value-writer",
    0x3673480: "RE-001-node115-p06-f64-outline",
}
DELAY = 0x3D29510
REPLIES = {**SERIALIZERS, DELAY: "RE-009-node115-abci-order-delay"}


def reply_source(va):
    folder = ITEMS / REPLIES[va]
    census = va in (0x3671C00, 0x3673480)
    doc = bp.loads_evidence((folder / ("census.json" if census else "records.json")).read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "reply source target")
    if census:
        source, = [r for r in doc["windows"] if r["start"] == va]
        fields = [dict(r, kind=r["type"], width=4) for r in source["relocations"]]
        row = dict(source, source_offset=source["offset"], source_body_sha256=source["body_sha256"],
                   relocations=fields)
    elif va == DELAY:
        source, = [r for r in doc["models"] if int(r["address"], 16) == va]
        fields = [dict(r, width=4) for r in source["fields"]]
        row = dict(source, start=va, end=int(source["end"], 16), source_body_sha256=source["body_sha256"],
                   relocations=fields)
    else:
        row, = [r for r in doc["records"] if r["start"] == va]
        return row, (folder / "objects.bin").read_bytes()
    return row, (folder / "bodies.bin").read_bytes()


def reply_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "reply target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in REPLIES and va not in seen and REPLIES[va] == row["packet"], "reply address")
        seen.add(va)
        source, blob = reply_source(va)
        yield va, check_slice(target, row, source, blob, row["end"] - va), f"replies.json#{i}"
    require(seen == REPLIES.keys(), "reply coverage")


SPOT_PACKET = "RE-002-node115-state-rmp-records"
SPOT_BUILDS = {0x3BFED80: "named", 0x4D78C10: "named", 0x27596A0: "apart"}


def spot_source(va):
    folder = ITEMS / SPOT_PACKET
    doc = bp.loads_evidence((folder / "records.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "spot source target")
    source, = [r for r in doc["models"] if int(r["address"], 16) == va]
    fields = [dict(r, width=4) for r in source["fields"]]
    row = dict(source, start=va, end=int(source["end"], 16), source_body_sha256=source["body_sha256"],
               relocations=fields)
    return row, (folder / "bodies.bin").read_bytes()


def spot_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "spot target")
    seen, builds = set(), {}
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in SPOT_BUILDS and va not in seen and row["packet"] == SPOT_PACKET, "spot address")
        require(SPOT_BUILDS[va] == row["variant"], "spot variant")
        seen.add(va)
        source, blob = spot_source(va)
        require(builds.setdefault(row["variant"], row["compiled"]) == row["compiled"], "spot build")
        yield va, check_slice(target, row, source, blob, row["end"] - va), f"spot.json#{i}"
    require(seen == SPOT_BUILDS.keys(), "spot coverage")


SEQUENCE_PACKET = "RE-001-node115-agent-rmp-sequences"
SEQUENCE_INPUTS = {
    0x41B97D0: ("12", "RE-001-node115-borrowed-pair-rmp/objects.bin"),
    0x4147640: ("12 agent-elements", SEQUENCE_PACKET + "/bodies.bin"),
}


def sequence_frames(target, doc):
    census = bp.loads_evidence((ITEMS / SEQUENCE_PACKET / "census.json").read_bytes())
    require(doc["target_sha256"] == census["target_sha256"] == uc.SHA256, "sequence target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(row["packet"] == SEQUENCE_PACKET and va in SEQUENCE_INPUTS and va not in seen, "sequence address")
        seen.add(va)
        units, path = SEQUENCE_INPUTS[va]
        source, = [r for r in census["records"] if r["start"] == va]
        require(source["units"] == units and source["source_path"] == "research/work-items/" + path,
                "sequence input")
        blob = (ITEMS / path).read_bytes()
        yield va, check_slice(target, row, source, blob, row["end"] - va), f"sequences.json#{i}"
    require(seen == SEQUENCE_INPUTS.keys(), "sequence coverage")


WORKERS = {
    0x5484670: ("RE-012-node115-quorum-worker-5484670", "census"),
    0x36C5FA0: ("RE-008-node115-json-second-band", "census"),
    0x5B1B250: ("RE-009-abci-status-drop", "census"),
    0x36C5B50: ("RE-001-node115-abci-lthash-rmp", "census"),
    0x3D5DCA0: ("RE-009-node115-abci-maintenance-identity", "collector"),
    0x4D98C40: ("RE-009-node115-abci-maintenance-identity", "compiled"),
}


def worker_source(va):
    packet, name = WORKERS[va]
    folder = ITEMS / packet
    doc = bp.loads_evidence((folder / (name + ".json")).read_bytes())
    require(doc["sha256" if va == 0x36C5B50 else "target_sha256"] == uc.SHA256, "worker source target")
    records = doc["windows" if va == 0x36C5FA0 else "records"]
    source, = [r for r in records if r["start"] == va]
    blob = (folder / ("collector.bin" if name == "collector" else "bodies.bin")).read_bytes()
    if va == 0x5484670:
        # bodies.bin contains the placed worker. Use the unplaced bytes from the compiler record.
        require(hashlib.sha256(blob).hexdigest() == source["placed_sha256"] == source["target_sha256"],
                "placed worker")
        obj = source["source"]
        blob = bytes.fromhex(obj["body"])
        source = dict(source, source_offset=0, source_body_sha256=hashlib.sha256(blob).hexdigest(),
                      target_body_sha256=source["target_sha256"], relocations=obj["relocations"])
    elif va == 0x36C5FA0:
        fields = [dict(r, kind=r["type"], width=4) for r in source["relocations"]]
        source = dict(source, source_offset=source["offset"], source_body_sha256=source["body_sha256"],
                      relocations=fields)
    elif va == 0x36C5B50:
        fields = [dict(r, kind=r["type"], width=r["size"]) for r in source["relocations"]]
        source = dict(source, relocations=fields)
    return source, blob


def worker_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "worker target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in WORKERS and va not in seen and row["packet"] == WORKERS[va][0], "worker address")
        seen.add(va)
        source, blob = worker_source(va)
        yield va, check_slice(target, row, source, blob, row["end"] - va), f"workers.json#{i}"
    require(seen == WORKERS.keys(), "worker coverage")


STATE_BUILDS = {
    0x22ED1F0: "RE-009-i3923-state-save-and-link",
    0x3C12800: "RE-009-i3923-state-restore-height-verify",
    0x38D8100: "RE-015-node115-periodic-abci-state-path",
    0x38D8240: "RE-015-node115-periodic-abci-statuses-caller",
}


def unplaced_path(blob, fields):
    """The reference is a linked probe with emitted relocations, separate from the node."""
    body = bytearray(blob)
    end = 0
    for field in fields:
        at = field["offset"]
        require(field["kind"] in (2, 4, 9) and field["width"] == 4
                and end <= at <= len(body) - 4, "periodic relocation")
        end = at + 4
        body[at:end] = bytes(4)
    return bytes(body)


def state_source(va):
    folder = ITEMS / STATE_BUILDS[va]
    if va in (0x22ED1F0, 0x3C12800):
        doc = bp.loads_evidence((folder / "compiled.json").read_bytes())
        require(doc["target_sha256"] == uc.SHA256, "state source target")
        source, = [r for r in doc["records"] if isinstance(r, dict) and r["start"] == va]
        return source, (folder / "bodies.bin").read_bytes()
    doc = bp.loads_evidence((folder / "records.json").read_bytes())
    ref = bp.loads_evidence((folder / "ours.json").read_bytes())["fn"]
    linked = (folder / "ours.bin").read_bytes()
    fn = doc["function"]
    require(doc["target_sha256"] == uc.SHA256 and int(fn["start"], 16) == va
            and int(fn["end"], 16) == va + len(linked) and len(linked) == ref["size"] == fn["size"]
            and ref["symbol"] == fn["ours_symbol"] and len(ref["relocations"]) == fn["relocation_fields"]
            and hashlib.sha256(linked).hexdigest() == ref["sha256"] == fn["ours_sha256"], "periodic reference")
    body = unplaced_path(linked, ref["relocations"])
    return dict(start=va, end=va + len(body), source_offset=0, source_body_sha256=hashlib.sha256(body).hexdigest(),
                target_body_sha256=fn["node_sha256"], relocations=ref["relocations"]), body


def state_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "state target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in STATE_BUILDS and va not in seen and row["packet"] == STATE_BUILDS[va], "state address")
        seen.add(va)
        source, blob = state_source(va)
        if va in (0x38D8100, 0x38D8240):
            require(row["fields"] == [[r["offset"], r["kind"], -4] for r in source["relocations"]],
                    "periodic object relocations")
        yield va, check_slice(target, row, source, blob, row["end"] - va), f"state.json#{i}"
    require(seen == STATE_BUILDS.keys(), "state coverage")


QUORUM_LINES = "RE-001-i3906-line-serializer-targets"
LINKED_DIGEST = "RE-009-i3923-l1-linked-digest-115"


def line_frames(target, doc):
    folder = ITEMS / QUORUM_LINES
    original = bp.loads_evidence((folder / "records.json").read_bytes())
    require(original["sha256"] == doc["target_sha256"] == uc.SHA256, "line target")
    blob = (folder / "bodies.bin").read_bytes()
    seen, builds = set(), {}
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in (0x28B5950, 0x537D7B0) and va not in seen and row["packet"] == QUORUM_LINES, "line address")
        seen.add(va)
        source, = [r for r in original["records"] if r["start"] == va]
        digest = source["source_body_sha256"]
        require(builds.setdefault(digest, row["compiled"]) == row["compiled"], "line compiler frame")
        yield va, check_slice(target, row, source, blob, row["end"] - va), f"lines.json#{i}"
    require(len(seen) == 2, "line coverage")


def digest_source():
    folder = ITEMS / LINKED_DIGEST
    doc = bp.loads_evidence((folder / "records.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "linked digest target")
    source, = [r for r in doc["models"] if int(r["address"], 16) == 0x457CF60]
    fields = [dict(r, width=4) for r in source["fields"]]
    return dict(source, start=0x457CF60, end=int(source["end"], 16), source_body_sha256=source["body_sha256"],
                relocations=fields), (folder / "bodies.bin").read_bytes()


def digest_frame(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "digest target")
    row, = doc["records"]
    require(row["packet"] == LINKED_DIGEST and row["start"] == 0x457CF60, "digest address")
    source, blob = digest_source()
    return row["start"], check_slice(target, row, source, blob, row["end"] - row["start"]), "digest.json#0"


def history_frame(target, va, record, code):
    """Compare the unplaced object independently at the two insert addresses."""
    frame = target.frame(va)
    size = len(code)
    require(frame["range"] == size == record["source_length"] and
            hashlib.sha256(code).hexdigest() == record["source_body_sha256"], "insert body")
    result = bp.compare(code, target.body(va, size), record["relocations"])
    require(result["relocation_qualified"], "insert comparison")
    source = record["unwind"]
    cie = bytearray.fromhex(source["cie"]["source"])
    fde = bytearray.fromhex(source["fde"]["source"])
    require(frame["personality"] == "rust_eh_personality" and
            cie[19:23] == fde[8:12] == fde[17:21] == bytes(4), "insert relocation fields")
    ca, fa, la = frame["cie_va"], frame["fde"], frame["lsda_va"]
    struct.pack_into("<i", cie, 19, int(source["personality_slot"], 16) - ca - 19)
    struct.pack_into("<Ii", fde, 4, fa + 4 - ca, va - fa - 8)
    struct.pack_into("<i", fde, 17, la - fa - 17)
    require(cie == target._record_bytes(ca), "insert CIE")
    check_table(target, la, frame["lsda"], source["lsda_bytes"])
    native = target._record_bytes(fa)
    require(int.from_bytes(fde[:4], "little") + 4 == len(fde), "insert record length")
    if fde == native:
        return "equal"
    require(len(fde) == len(native) + 4 and fde[4:-4] == native[4:] and
            uc.trimmed(bytes(fde[16:])) == native[16:], "insert FDE")
    return "padding"


def other_frames(target):
    path = ITEMS / HISTORY
    record = bp.loads_evidence((path / "matched.json").read_bytes())
    require(record["target_sha256"] == uc.SHA256 and record["start"] == 0x2DBE650, "insert input")
    code = (path / "matched.bin").read_bytes()
    for va in (0x2DBE650, 0x3CDBA10):
        yield va, history_frame(target, va, record, code), HISTORY + "/matched.json#unwind"

    # The original set model's object is already reproduced by rebuild.py.
    va, origin = 0x450E950, 0x450EB50
    name = "RE-002-node115-elf-root-sets"
    source = bp.loads_evidence((ITEMS / name / "records.json").read_bytes())
    original, = [r for r in source["records"] if r["start"] == origin]
    model = source["models"][original["model"]]
    code = bytes.fromhex(model["body"])
    frames = bp.loads_evidence((HERE / "frames.json").read_bytes())
    i, = [j for j, r in enumerate(frames["records"]) if r["start"] == origin and r["packet"] == name]
    row = frames["records"][i]
    require(hashlib.sha256(code).hexdigest() == row["source_body_sha256"] and
            len(code) == target.frame(va)["range"], "set model body")
    fields = [dict(f, width=4) for f in model["fields"]]
    require(bp.compare(code, target.body(va, len(code)), fields)["relocation_qualified"], "set code")
    yield va, classify(row["compiled"], target.frame(va)), f"frames.json#{i}"


def check_blocking(target, record):
    """Validate the two cleanup paths. This diagnostic never supplies a ledger verdict."""
    va = 0x452AAB0
    require(record["target_sha256"] == uc.SHA256 and record["start"] == va, "checkpoint target")
    code = target.body(va, target.fdes[va]["end"] - va)
    require(len(code) == 1033 and hashlib.sha256(code).hexdigest() == record["target_body_sha256"],
            "checkpoint target body")
    body = bytes.fromhex(record["body"])
    frame = record["frame"]
    require(frame["start"] is None and frame["range"] == len(body) == 1053, "checkpoint extent")
    require(hashlib.sha256(body).hexdigest() == "1aebe4008b10e6c1704bf73478b0a338504bbbc6d58ec6fb2bed919b878f3fbb",
            "checkpoint compiler body")
    # A PC-relative relocation names its displacement, not the start of the call.
    roles = [
        ("panic_access_error", 9, 0x1A1, 0x1A0, 0x64E09A8),
        ("adapter9operation", 4, 0x1B2, 0x1B1, 0x457CF60),
        ("adapter9operation", 4, 0x2A3, 0x29F, 0x457CF60),
        ("panic_access_error", 9, 0x37E, 0x36F, 0x64E09A8),
        ("exit_runtime..Reset", 9, 0x3DE, 0x3CC, 0x64E61D8),
        ("block_in_place5Reset6unwind", 9, 0x409, 0x3F5, 0x64E61E0),
        ("_Unwind_Resume", 4, 0x412, 0x3FE, 0x63F0A50),
    ]
    require(len(record["calls"]) == len(roles), "checkpoint call count")
    for call, (name, kind, source, native, dest) in zip(record["calls"], roles):
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        field = native + len(opcode)
        require(call == [source + len(opcode), kind, name] and body.startswith(opcode + bytes(4), source),
                "checkpoint relocation")
        require(code.startswith(opcode, native) and va + field + 4 + struct.unpack_from("<i", code, field)[0] == dest,
                "checkpoint call destination")
    data = bytes.fromhex(frame["lsda"])
    parsed = uc.parse_lsda(data, 0, len(data), lambda at, raw: None)
    require(parsed["raw"] == data and [list(s) for s in parsed["sites"]] == frame["sites"], "checkpoint sites")
    for buf, sites, branch, panic, direct, suspended, landing, reset, cleanup, worker in (
        (body, parsed["sites"], 0x3CF, 0x1A1, 0x1B2, 0x2A3, 0x3D6, 0x3DE, 0x401, 0x409),
        (code, target.frame(va)["sites"], 0x3BD, 0x1A0, 0x1B1, 0x29F, 0x3C4, 0x3CC, 0x3EF, 0x3F5),
    ):
        def pad(pc):
            hits = [lp for start, size, lp, _ in sites if start <= pc < start + size]
            require(len(hits) == 1, "checkpoint call site")
            return hits[0]

        require(buf[branch] == 0xE9 and branch + 5 + struct.unpack_from("<i", buf, branch + 1)[0] == panic,
                "shared panic call")
        require(pad(direct) == 0 and pad(suspended) == landing and pad(panic) == cleanup, "checkpoint landing pads")
        require(buf[landing:landing + 3] == buf[cleanup:cleanup + 3] == b"\x48\x89\xc3", "saved exception")
        require(buf[reset + 6] == 0xEB and reset + 8 + struct.unpack_from("b", buf, reset + 7)[0] == cleanup + 3,
                "checkpoint cleanup join")
        require(buf[cleanup + 3:worker].startswith((b"\x48\x8d", b"\x48\x89"))
                and buf[worker + 6:worker + 9] == b"\x48\x89\xdf", "checkpoint worker cleanup")


CHECKPOINT = 0x452AAB0
STEP2 = ITEMS / "RE-009-node115-i3923-step2-b"


def checkpoint_bindings():
    """Transfer the reviewed step 2-b symbol roles, independent of node instruction bytes."""
    old = bp.loads_evidence((STEP2 / "records.json").read_bytes())
    require(old["target_sha256"] == uc.SHA256, "step 2-b target")
    # The old third panic and three references within the inlined reset disappear.
    roles = [dict(r) for r in old["relocations"] if r["offset"] not in (0x3C1, 0x40A, 0x413, 0x433)]
    require(len(roles) == 45 and roles[-2]["symbol"] == "_Unwind_Resume", "checkpoint prior roles")
    roles.insert(-2, dict(kind=9, width=4, addend=-4, destination=0x64E61E0,
                          symbol="_ZN5tokio7runtime9scheduler12multi_thread6worker14block_in_place5Reset6unwind"))
    offsets = (0x1F, 0x47, 0x50, 0x85, 0xA2, 0x146, 0x157, 0x19C, 0x1A2, 0x1B2, 0x1E3, 0x205,
               0x21E, 0x223, 0x251, 0x25A, 0x2A0, 0x2A7, 0x2D6, 0x2DF, 0x307, 0x313, 0x31F, 0x328,
               0x334, 0x33A, 0x343, 0x349, 0x350, 0x357, 0x362, 0x36B, 0x371, 0x378, 0x396, 0x3A2,
               0x3A9, 0x3B2, 0x3B9, 0x3CE, 0x3D6, 0x3E3, 0x3EB, 0x3F7, 0x3FF, 0x405)
    for offset, role in zip(offsets, roles, strict=True):
        role["offset"] = offset
        if offset == 0x396:
            role["symbol"] = ".text." + role["symbol"]
    return roles


def place_checkpoint(body, fields):
    require(len(body) == 1033 and fields == checkpoint_bindings(), "checkpoint role bindings")
    data = bytearray(body)
    for r in fields:
        at = r["offset"]
        require(data[at:at + 4] == bytes(4), "checkpoint unplaced field")
        value = r["destination"] + r["addend"] - CHECKPOINT - at
        if r["kind"] == 22:
            # GOTTPOFF initial-exec to local-exec relaxation. Preserve the destination register.
            rex, op, modrm = data[at - 3:at]
            require((rex, op, modrm & 0xc7) == (0x4c, 0x8b, 5), "checkpoint TLS load")
            data[at - 3:at] = bytes([0x49, 0xc7, 0xc0 | ((modrm >> 3) & 7)])
            value = r["destination"]
        struct.pack_into("<i", data, at, value)
    return bytes(data)


def checkpoint_frame(target, record, raw, placed):
    va = CHECKPOINT
    require(record["target_sha256"] == uc.SHA256 and record["start"] == va
            and record["end"] == target.fdes[va]["end"] == va + len(raw), "checkpoint interval")
    require(hashlib.sha256(raw).hexdigest() == record["source_body_sha256"], "checkpoint unlinked hash")
    require(place_checkpoint(raw, record["relocations"]) == placed, "checkpoint placement")
    require(placed == target.body(va, len(raw)) and hashlib.sha256(placed).hexdigest()
            == record["target_body_sha256"], "checkpoint node bytes")
    require(record["compiled"]["range"] == len(raw), "checkpoint frame range")
    return va, writer_result(record["compiled"], target.frame(va)), "checkpoint.json"


ALIGNED = {CHECKPOINT: "checkpoint.json", 0x457CF60: "digest.json",
           0x38D8100: "state.json", 0x38D8240: "state.json"}


def place_aligned(row, native):
    """Place a complete compiler FDE. Neither its length nor its program is edited."""
    data = bytearray.fromhex(row["fde"])
    start, cie = row["offset"], row["cie_offset"]
    require(0 <= cie < start and start + len(data) <= row["section_size"]
            and start % 4 == cie % 4 == 0 and row["section_size"] % 8 == 0, "object frame bounds")
    require(len(data) >= 21 and struct.unpack_from("<IIII", data) ==
            (len(data) - 4, start + 4 - cie, 0, row["compiled"]["range"]), "object frame header")
    require(data[16:21] == bytes([4, 0, 0, 0, 0]) and data[16:].hex() == row["compiled"]["cfa"],
            "object frame program")
    fde = native["fde"]
    struct.pack_into("<I", data, 4, fde + 4 - native["cie_va"])
    struct.pack_into("<i", data, 8, row["start"] - (fde + 8))
    struct.pack_into("<i", data, 17, native["lsda_va"] - (fde + 17))
    return bytes(data)


def aligned_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "alignment target")
    seen = set()
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in ALIGNED and va not in seen, "alignment address")
        seen.add(va)
        earlier = bp.loads_evidence((HERE / ALIGNED[va]).read_bytes())
        prior, = [r for r in earlier.get("records", [earlier]) if r["start"] == va]
        native = target.frame(va)
        frame = row["compiled"]
        # Both layouts are retained. A change to any other field invalidates this comparison.
        require(prior["compiled"] == dict(frame, cfa=frame["cfa"] + "00000000"), "layout control")
        require(writer_result(frame, native) == "equal", "alignment comparison")
        placed = place_aligned(row, native)
        require(placed == target._record_bytes(native["fde"]), "placed frame bytes")
        yield va, "equal", f"alignment.json#{i}"
    require(seen == ALIGNED.keys(), "alignment coverage")


DRAIN = "RE-009-node115-abci-ready-drain"
LIVE = "RE-009-node115-abci-live-record"
ENUMS = "RE-002-node115-elf-root-enums"
ADDRESS_MAP = "RE-008-node115-staking-address-map-writer"
FINAL_INPUTS = {
    0x275FE30: (DRAIN, "drain"), 0x2760030: (DRAIN, "drain"),
    0x27606D0: (LIVE, "l1"), 0x2760BC0: (LIVE, "abci"),
    0x3D37A50: (ENUMS, "root_word"), 0x4718810: (ENUMS, "root_word"),
    0x3D66060: (ENUMS, "root_plain4"), 0x45049C0: (ENUMS, "root_plain7"),
    0x415A7E0: (ADDRESS_MAP, "collect_seq"),
}


def final_source(va):
    packet, variant = FINAL_INPUTS[va]
    folder = ITEMS / packet
    if packet == ADDRESS_MAP:
        entry = copy_index()["strict.json", va]
        source = entry["compiled_source"]
        name = "research/work-items/RE-008-node115-staking-address-set-writers/bodies.bin"
        require(entry["origin_start"] == entry["twin_start"] == 0x41730D0 and source["path"] == name,
                "address set origin")
        return dict(entry, source_offset=source["offset"], source_body_sha256=source["body_sha256"]), (ROOT / name).read_bytes()
    name = {DRAIN: "compiled.json", LIVE: "census.json", ENUMS: "records.json"}[packet]
    doc = bp.loads_evidence((folder / name).read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "final source target")
    record, = [r for r in doc["records"] if r["start"] == va]
    if packet == ENUMS:
        model = doc["models"][record["model"]]
        body = bytes.fromhex(model["body"])
        fields = [dict(r, width=4) for r in model["fields"]]
        return dict(record, source_offset=0, source_body_sha256=hashlib.sha256(body).hexdigest(),
                    target_body_sha256=record["sha256"], relocations=fields), body
    if packet == DRAIN:
        body = (folder / "body.bin").read_bytes()
        require(bytes.fromhex(record["body"]) == body, "drain body")
        return dict(record, source_offset=0), body
    return record, (folder / "bodies.bin").read_bytes()


def final_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "final target")
    seen, builds = set(), {}
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in FINAL_INPUTS and va not in seen and FINAL_INPUTS[va] == (row["packet"], row["variant"]),
                "final address or variant")
        seen.add(va)
        source, blob = final_source(va)
        require(builds.setdefault(row["variant"], row["compiled"]) == row["compiled"], "final copy frame")
        yield va, check_slice(target, row, source, blob, row["end"] - va), f"remaining.json#{i}"
    require(seen == FINAL_INPUTS.keys(), "final coverage")


SETS_PACKET = "RE-002-node115-elf-root-sets"
THUNK_PACKET = "RE-009-node115-abci-root-thunk-visitors"
LIST_PACKET = "RE-002-node115-elf-root-lists"
REDUCTION_PACKET = "RE-009-node115-abci-hash-batch-identity"
OPTION_PACKET = "RE-009-abci-tracker-option-visitors"
REPLAY_PACKET = "RE-009-abci-replay-pending"
LAYOUTS = {
    "sets-large": (SETS_PACKET, (0x450EB50, 0x450E130, 0x450E540, 0x450E950)),
    "sets-small": (SETS_PACKET, (0x24856A0, 0x57B9970)),
    "thunks": (THUNK_PACKET, (0x22A00C0, 0x5ABA6E0)),
    "lists": (LIST_PACKET, (0x22A0940, 0x5ABA080)),
    "reduction": (REDUCTION_PACKET, (0x2C9F3B0, 0x26B34F0, 0x4E51AA0, 0x563A8E0)),
    "options": (OPTION_PACKET, (0x532E630, 0x283B060)),
    "replay": (REPLAY_PACKET, (0x5AFA030, 0x5AFA1F0)),
}


def layout_source(variant):
    packet, starts = LAYOUTS[variant]
    models = packet in (SETS_PACKET, THUNK_PACKET, LIST_PACKET)
    name = "records.json" if models else "compiled.json" if packet == REDUCTION_PACKET else "census.json"
    doc = bp.loads_evidence((ITEMS / packet / name).read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "layout packet")
    row, = [r for r in doc["records"] if r["start"] == starts[0]]
    if models:
        model = doc["models"][row["model"]]
        body = bytes.fromhex(model["body"])
        fields = [dict(r, width=4) for r in model["fields"]]
        return dict(row, source_offset=0, source_body_sha256=hashlib.sha256(body).hexdigest(),
                    target_body_sha256=row["sha256"], relocations=fields), body
    return row, (ITEMS / packet / "bodies.bin").read_bytes()


def layout_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "layout target")
    seen, builds = set(), {}
    for i, row in enumerate(doc["records"]):
        va, variant = row["start"], row["variant"]
        require(variant in LAYOUTS and va not in seen, "layout variant")
        packet, starts = LAYOUTS[variant]
        require(va in starts and row["packet"] == packet, "layout address")
        seen.add(va)
        anchor, blob = layout_source(variant)
        size = anchor["end"] - anchor["start"]
        require(builds.setdefault(variant, row["compiled"]) == row["compiled"], "layout inconsistent frame")
        # The same compiled function serves the group. Recheck each complete code extent and frame.
        source = dict(anchor, start=va, end=va + size)
        if va != starts[0]:
            source["target_body_sha256"] = hashlib.sha256(target.body(va, size)).hexdigest()
        yield va, check_slice(target, row, source, blob, size), f"layouts.json#{i}"
    require(seen == {va for _, starts in LAYOUTS.values() for va in starts}, "layout coverage")


TAIL_INPUTS = {
    0x141A250: ("RE-009-node115-abci-root-reducer", "census.json"),
    0x2357040: ("RE-009-i3923-signer-remap-collectors-115", None),
    0x2D275D0: ("RE-009-node115-abci-catchup-constructor", "census.json"),
    0x2DBE650: ("RE-009-node115-abci-history-insert-frame", "matched.json"),
    0x3CDBA10: ("RE-009-node115-abci-history-insert-frame", "matched.json"),
    0x36C6100: ("RE-009-i3923-abci-dec24-lthash-tables", "records.json"),
    0x37146B0: ("RE-009-node115-abci-field-loops", "census.json"),
    0x3B82F10: ("RE-009-node115-abci-locus-enum-map", "records.json"),
    0x3D5DCA0: ("RE-009-node115-abci-maintenance-identity", None),
    0x4D98C40: ("RE-009-node115-abci-maintenance-identity", None),
    0x3D68D40: ("RE-002-node115-elf-root-lists", None),
    0x41F9720: ("RE-009-i3923-abci-dec25-weighted-median", "records.json"),
    0x5942B40: ("RE-009-node115-abci-execution-edges", "compiled.json"),
}


def tail_source(target, va):
    packet, name = TAIL_INPUTS[va]
    folder = ITEMS / packet
    if va == 0x2357040:
        return pending_source(va)
    if va in (0x3D5DCA0, 0x4D98C40):
        return worker_source(va)
    if va == 0x3D68D40:
        return reader_source(folder, va)
    doc = bp.loads_evidence((folder / name).read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "tail source target")
    if name == "matched.json":
        blob = (folder / "matched.bin").read_bytes()
        require(doc["start"] == 0x2DBE650 and len(blob) == doc["source_length"] == 1279, "history body")
        return dict(doc, start=va, end=va + len(blob), source_offset=0,
                    target_body_sha256=hashlib.sha256(target.body(va, len(blob))).hexdigest()), blob
    row, = [r for r in doc["records"] if r["start"] == va]
    return row, (folder / "bodies.bin").read_bytes()


def tail_frames(target, doc):
    require(doc["target_sha256"] == uc.SHA256, "tail target")
    seen = set()
    builds = {}
    for i, row in enumerate(doc["records"]):
        va = row["start"]
        require(va in TAIL_INPUTS and va not in seen and TAIL_INPUTS[va][0] == row["packet"], "tail address")
        seen.add(va)
        source, blob = tail_source(target, va)
        digest = source["source_body_sha256"]
        require(builds.setdefault(digest, row["compiled"]) == row["compiled"], "tail copy conflict")
        verdict = check_slice(target, row, source, blob, row["end"] - va)
        require(verdict == "equal", "tail frame difference")
        yield va, verdict, f"tail.json#{i}"
    require(seen == TAIL_INPUTS.keys(), "tail coverage")


def reconcile(target, windows, sources):
    check_blocking(target, bp.loads_evidence((HERE / "blocking.json").read_bytes()))
    imported = registry.import_ledgers(target)
    choices = {}
    hst = bp.loads_evidence((ITEMS / HST).read_bytes())
    require(hst["node115"] == uc.SHA256, "HST target")
    for i, row in enumerate(hst["records"]):
        check_placed(target, row)
        choices[row["start"]] = [("equal", f"{HST}#{i}/unwind")]
    for va, verdict, pointer in (*rebuilt(target), *writer_frames(target), *wave_frames(target),
                                 *boundary_frames(target), *reader_frames(target),
                                 *pending_frames(target), *other_frames(target),
                                 *tail_frames(target, bp.loads_evidence((HERE / "tail.json").read_bytes())),
                                 *layout_frames(target, bp.loads_evidence((HERE / "layouts.json").read_bytes())),
                                 *final_frames(target, bp.loads_evidence((HERE / "remaining.json").read_bytes())),
                                 *aligned_frames(target, bp.loads_evidence((HERE / "alignment.json").read_bytes())),
                                 checkpoint_frame(target, bp.loads_evidence((HERE / "checkpoint.json").read_bytes()),
                                                  (HERE / "checkpoint.bin").read_bytes(), (HERE / "placed.bin").read_bytes()),
                                 *line_frames(target, bp.loads_evidence((HERE / "lines.json").read_bytes())),
                                 digest_frame(target, bp.loads_evidence((HERE / "digest.json").read_bytes())),
                                 *state_frames(target, bp.loads_evidence((HERE / "state.json").read_bytes())),
                                 *worker_frames(target, bp.loads_evidence((HERE / "workers.json").read_bytes())),
                                 *sequence_frames(target, bp.loads_evidence((HERE / "sequences.json").read_bytes())),
                                 *spot_frames(target, bp.loads_evidence((HERE / "spot.json").read_bytes())),
                                 *reply_frames(target, bp.loads_evidence((HERE / "replies.json").read_bytes())),
                                 *thread_frames(target, bp.loads_evidence((HERE / "threads.json").read_bytes())),
                                 *repeated_frames(target, bp.loads_evidence((HERE / "orders.json").read_bytes()))):
        choices.setdefault(va, []).append((verdict, pointer))
    seen = set()
    for row in sources:
        key = tuple(row[k] for k in ("packet", "index", "field"))
        require(key not in seen, "duplicate supplemental record")
        seen.add(key)
        va = int(row["start"], 16)
        verdict = supplement(target, row)
        require(verdict == row["result"], "supplement changed: " + row["start"])
        pointer = row["packet"] + "#" + row["index"] + "/" + row["field"]
        choices.setdefault(va, []).append((verdict, pointer))
    for va, pointer in verified_copies(target, imported, choices):
        choices.setdefault(va, []).append(("equal", pointer))
    out = []
    for va, w in sorted(windows.items()):
        require(target.fdes[va]["end"] == w["end"], f"extent {va:#x}")
        code = target.body(va, w["end"] - va)
        require(hashlib.sha256(code).hexdigest() == w["target_body_sha256"], f"body {va:#x}")
        results = [("open", "-")]
        if va in imported:
            entry = imported[va]
            results.append((entry["result"], entry["evidence"].removeprefix("research/work-items/")))
        results.extend(choices.get(va, ()))
        verdict, evidence = min(results, key=lambda pair: RANK[pair[0]])
        frame = target.frame(va)
        fde, lsda = registry.frame_sizes(frame)
        out.append(dict(start=hex(va), end=hex(w["end"]), id=w["id"], result=verdict,
                        evidence=evidence, fde_bytes=fde, lsda_bytes=lsda,
                        target_record=registry.frame_digest(frame)))
    return out


def summary(records):
    totals = {}
    for status in sorted({r["result"] for r in records}):
        group = [r for r in records if r["result"] == status]
        totals[status] = dict(functions=len(group), fde_bytes=sum(int(r["fde_bytes"]) for r in group),
                              lsda_bytes=sum(int(r["lsda_bytes"]) for r in group))
    return dict(target_sha256=uc.SHA256, functions=len(records), results=totals)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--remaining", action="store_true", help="print only rows without exact agreement")
    args = parser.parse_args()
    records = reconcile(uc.load_target(), scope(), rows(HERE / "supplement.tsv"))
    text = render(FIELDS, records)
    path = HERE / "ledger.tsv"
    if args.write:
        path.write_text(text)
    else:
        require(text == path.read_text(), "live ledger differs from snapshot")
    if args.remaining:
        print(render(FIELDS, [r for r in records if r["result"] != "equal"]), end="")
    else:
        print(json.dumps(summary(records), indent=2))


if __name__ == "__main__":
    main()
