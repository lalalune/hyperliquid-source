"""Build a compiler-only projection. No target ELF or resolved target fields are inputs."""
from hashlib import sha256
from pathlib import Path
import json

import unwind_compare_115 as u

HERE = Path(__file__).resolve().parent
M = Path("research/work-items")
PROPS = M / "RE-009-i3910-props-link"
OPTIONS = M / "RE-009-i3910-options-link"
ARCHIVE = M / "RE-009-i3910-decode-full"
ALT = M / "RE-001-node115-alt-l1map-ops"
SELECT = M / "RE-009-i3910-selector-pair"
CONVERT = M / "RE-009-i3910-storage-dec24-snapshot-convert/harness"
JEM = M / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
ROCKS = Path("src/node115-db/vendor/rocksdb-0.21.0/src")


def sha(b):
    return sha256(b).hexdigest()


def check(ok, msg):
    u.require(bool(ok), msg)


def encode(data):
    return (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()


def raw(fn):
    return bytes.fromhex(fn["raw"])


def frame(row):
    return {k: v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v
            for k, v in row.items() if k in u.FIELDS}


def inputs(root):
    sources = [PROPS/"objects.json", OPTIONS/"compiler.json", OPTIONS/"peers.json",
               ARCHIVE/"records.json", ARCHIVE/"children.json", ARCHIVE/"PINNED.sha256",
               ALT/"records.json", ALT/"bodies.bin", SELECT/"probe.rs",
               CONVERT/"conv.rs", CONVERT/"lib.rs", CONVERT/"jem_shim.rs", JEM,
               ROCKS/"db.rs", ROCKS/"column_family.rs", Path("src/node115-db/src/snapshot.rs"),
               Path("src/node115-db/rocksdb-checkpoint/lib.rs")]
    return {str(p): sha((root/p).read_bytes()) for p in sources}


def files(directory, pattern):
    result = []
    for path in sorted(directory.glob(pattern)):
        obj = u.Object(path.read_bytes())
        identity = {"file": path.name, "sha256": sha(obj.data)}
        for names, idx, at, size in obj.functions():
            result.append((obj, identity, names, idx, at, size))
    check(result, "emitted units "+pattern)
    return result


def select(units, name, size=None):
    [(o, identity, names, section, offset, length)] = [
        fn for fn in units if (size is None or fn[5] == size) and any(name in s for s in fn[2])]
    body = o.section(section)
    check(offset == 0 and len(body) == length, "complete STT_FUNC")
    fields = []
    for k, (kind, ref, addend) in sorted(o.relocations(section).items()):
        check(kind in (2, 4, 9) and addend == -4 and body[k:k+4] == bytes(4),
              "signed compiler field")
        fields.append([k, kind, addend, o.symbol(ref)])
    rec = o.frame(section, 0)
    check(rec and rec["range"] == length, "associated FDE")
    return dict(unit=identity, section=section, symbols=names, raw=body.hex(), fields=fields,
                unwind=frame(rec))


def field(fn, index):
    [name] = [s for k, kind, add, s in fn["fields"] if k == index]
    return name


def shape(fn):
    blob = raw(fn)
    return dict(size=len(blob), sha256=sha(blob), offsets=[x[0] for x in fn["fields"]])


def props_and_families(root, functions):
    # Retain only unlinked symbols, their edges and template hashes from prior compiler probes.
    old = json.loads((root/PROPS/"objects.json").read_text(encoding="utf-8"))["functions"]
    for role, key in (("properties", "rocks08:56"), ("property_next", "rocks08:45")):
        entry = old[key]
        fn = functions[role]
        check(raw(fn) == bytes.fromhex(entry["text"]) and
              [v[:3] for v in fn["fields"]] == [[v["offset"], v["kind"], v["addend"]]
                                                 for v in entry["fields"]], "property contract")
    sources = {}
    for key, entry in old.items():
        offsets = [v["offset"] for v in entry["fields"] if v.get("section") == "rocks08:56"]
        if offsets:
            body = bytes.fromhex(entry["text"])
            sources[key] = dict(size=len(body), sha256=sha(body),
                                offsets=[v["offset"] for v in entry["fields"]], drops=offsets,
                                navigator=[v["offset"] for v in entry["fields"]
                                           if v.get("section") == "rocks08:45"])
    check(len(sources) == 4, "property callers")
    old = json.loads((root/OPTIONS/"compiler.json").read_text(encoding="utf-8"))
    check(raw(old["clear"]) == raw(functions["families"]) and
          [v[:3] for v in old["clear"]["fields"]] ==
          [v[:3] for v in functions["families"]["fields"]], "RocksDB clear")
    check(field(old["drop"], 122) == field(old["clear"], 137) ==
          field(functions["families"], 137) == "rocksdb_column_family_handle_destroy",
          "column family release import")
    check(field(old["drop"], 139) == field(old["clear"], 154) == "_rjem_sdallocx",
          "sized release import")
    return dict(properties=sources, family_drop=shape(old["drop"]))


def native_sources(root):
    src = json.loads((root/OPTIONS/"peers.json").read_text(encoding="utf-8"))
    projection = {}
    for key in ("rocksdb_column_family_handle_destroy", "_rjem_sdallocx", "panic_in_cleanup"):
        ref = src[key]["source"]
        start, n = ref["offset"], ref["length"]
        blob = (root/ref["path"]).read_bytes()[start:start+n]
        check(ref["encoding"] == "binary" and sha(blob) == ref["body_sha256"]
              and src[key]["relocations"] is None, "linked dependency source")
        projection[key] = dict(size=n, offsets=[], sha256=sha(blob), source=ref)
    return projection


def archive_capture(root):
    # Existing export mixes compiler and comparison fields. No target value,
    # category or resolved operand is propagated to our placement inputs.
    records = json.loads((root/ARCHIVE/"records.json").read_text(encoding="utf-8"))
    meta = json.loads((root/ARCHIVE/"children.json").read_text(encoding="utf-8"))
    def row(role):
        [r] = [r for r in records if r["start"] == role]
        return r
    code = row("0x1896930")
    checked = row("0x18a49a0")
    check(all(k in code["symbol"] for k in ("UniqueMap", "Address", "ReadPrecompileInput",
                                             "ReadPrecompileResult")), "typed archive map")
    obj = meta["0x1896930"]
    # This historical stand-in is a source of emitted bytes only. Require the independent,
    # typed ET_REL capture to attest to every byte and relocation offset.
    legacy = json.loads((root/ALT/"records.json").read_text(encoding="utf-8"))["functions"][9]
    i, n = legacy["source_offset"], legacy["length"]
    body = (root/ALT/"bodies.bin").read_bytes()[i:i+n]
    check(code["bytes"] == n == 297 and sha(body) == code["sha256"], "typed archive body")
    table = bytes.fromhex(legacy["exception_table"])
    parsed = u.parse_lsda(table, 0, len(table), lambda off, value: None)
    check(parsed["raw"].hex() == obj["object_frame"]["lsda"] and
          table == parsed["raw"] + bytes(3) and not parsed["types"], "same LSDA, 3 section pad bytes")
    fields, children = [], {}
    for v, old in zip(code["fields"], legacy["relocations"], strict=True):
        off, kind, c = v["offset"], v["kind"], v["compiled"]
        check((off, kind, -4) == (old["offset"], old["kind"], old["addend"]) and
              v["delta"] == 0 and body[off:off+4] == bytes(4), "typed relocation geometry")
        symbol = c.get("function", c.get("undefined"))
        check(symbol, "typed reference")
        fields.append([off, kind, -4, symbol])
        if "function" in c:
            children[symbol] = dict(size=c["size"], sha256=c["sha256"], offsets=c["fields"])
    root_fn = dict(raw=body.hex(), fields=fields, symbols=[code["symbol"]],
                   unit=dict(file=obj["object"], sha256=obj["object_sha256"]),
                   section=obj["section"], unwind=obj["object_frame"])
    targets = {}
    for v in checked["fields"]:
        c = v["compiled"]
        if c.get("function") in children or c.get("function") == code["symbol"]:
            name = c["function"]
            expected = shape(root_fn) if name == code["symbol"] else children[name]
            check(expected == dict(size=c["size"], sha256=c["sha256"], offsets=c["fields"]),
                  "same concrete symbol, bytes and fields")
            targets[str(v["offset"])] = name
    parent = dict(size=checked["bytes"], offsets=[v["offset"] for v in checked["fields"]],
                  sha256=checked["sha256"], symbols=[checked["symbol"]], targets=targets,
                  unwind=meta["0x18a49a0"]["object_frame"])
    return root_fn, dict(callees=children, parent=parent)


def supplement(root, functions):
    archive, info = archive_capture(root)
    return dict(archive=archive, archive_users=info, cross=props_and_families(root, functions),
                native=native_sources(root), sources=inputs(root))


def extract(positive, negative, converter, root):
    obj = files(positive, "maps.maps.*.rcgu.o")
    sel = files(positive, "selector_pair.selector_pair.*.rcgu.o")
    neg = files(negative, "maps.maps.*.rcgu.o")
    alt = files(converter, "app.app.*.rcgu.o")
    f = {}
    f["properties"] = select(obj, "8BTreeMapRe", 206)
    f["families"] = select(obj, "12ColumnFamilyE5clear", 255)
    f["snapshot"] = select(sel, "IntoIterTAhj14_", 194)
    f["family_fold"] = select(obj, "14extend_trusted", 346)
    f["family_guard"] = select(obj, field(f["family_fold"], 328), 133)
    f["family_next"] = select(obj, field(f["families"], 120), 938)
    f["property_next"] = select(obj, field(f["properties"], 98), 958)
    f["prefix"] = select(sel, "11InPlaceDrop", 143)
    f["record"] = select(sel, field(f["prefix"], 63), 297)
    f["snapshot_fold"] = select(sel, "14extend_trusted", 403)
    f["panic"] = select(files(positive, "maps.core-*.rcgu.o"), "16panic_in_cleanup", 20)
    # These compiler facts predate all calls to the ELF predictor.
    check(len(f["family_next"]["symbols"]) == 2 and
          {field(f["family_fold"], 103), field(f["families"], 120)} == set(f["family_next"]["symbols"]),
          "aliases share one complete function")
    check(field(f["snapshot"], 65) == field(f["prefix"], 63), "same record drop")
    check(field(f["snapshot_fold"], 343) in f["snapshot"]["symbols"], "same input iterator")
    legacy = select(alt, "IntoIterTAhj14_", 194)
    check(raw(legacy) == raw(f["snapshot"]) and
          [r[:3] for r in legacy["fields"]] == [r[:3] for r in f["snapshot"]["fields"]],
          "3 CGU and 16 CGU snapshot contracts")
    controls = {"tuple_wrapper": select(obj, "IntoIterTAhj14_", 194),
                "local_properties": select(neg, "8BTreeMapRe", 207),
                "local_families": select(neg, "12ColumnFamilyE5clear", 252)}
    return dict(functions=f, alternate_snapshot=legacy, controls=controls,
                **supplement(root, f))
