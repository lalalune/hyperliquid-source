#!/usr/bin/env python3
"""Verify the #115 Action serializer-tag to method-dispatch crosswalk."""
from pathlib import Path
import csv
import hashlib
import json
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

BINARY = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DISPATCH_FDE = (0x36C3180, 0x36C5348)
TABLE_BASE = 0x79B120
TAG_BASE = 0x86
DEFAULT_INDEX = 20
ENTRY_COUNT = 92
VARIANTS = ROOT / "research/work-items/RE-010-action-serialize-tag-dispatch-115/variants.tsv"
OUT = ROOT / "research/work-items/action-wire-variant-dispatch-crosswalk-115"

ANCHORS = {
    0x36C3180: "4157415641554154534881ecf0080000",
    0x36C319C: "488b06482d86000000bf14000000480f43f8",
    0x36C31B6: "488d05637f0dfd48633cb84801c7ffe7",
}
SPECIAL_TAG_RULE = "<0x86"


class EvidenceError(ValueError):
    pass


class Image:
    def __init__(self, data):
        if type(data) not in (bytes, bytearray, memoryview):
            raise ValueError("data must be an exact byte buffer")
        self.data = data
        self.sections = sections(data)
        self.file_sections = [s for s in self.sections if s["type"] != 8 and s["address"] and s["size"]]
        self.named = {s["name"]: s for s in self.sections}
        _, records = eh_frame_records(data, self.sections)
        self.fdes = {}
        for row in records:
            self.fdes[row["start"]] = max(self.fdes.get(row["start"], 0), row["end"])

    def offset(self, va, size=1):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        for s in self.file_sections:
            if s["address"] <= va and va + size <= s["address"] + s["size"]:
                return s["offset"] + va - s["address"]
        raise EvidenceError(f"unmapped file-backed VA {va:#x}+{size:#x}")

    def read(self, va, size):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        if size is not None:
            _exact_int(size, "size", 1 << 512, -(1 << 512))
        off = self.offset(va, size)
        return self.data[off:off + size]


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_dict(ANCHORS, "anchors")
    _exact_pinned(ANCHORS, "anchors")
    _exact_path(BINARY, "binary")
    _exact_int(DEFAULT_INDEX, "default index", 1 << 512, -(1 << 512))
    _exact_tuple(DISPATCH_FDE, "dispatch fde")
    _exact_pinned(DISPATCH_FDE, "dispatch fde")
    _exact_int(ENTRY_COUNT, "entry count", 1 << 512, -(1 << 512))
    _exact_path(OUT, "out")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_str(SPECIAL_TAG_RULE, "special tag rule")
    _exact_int(TABLE_BASE, "table base", 1 << 512, -(1 << 512))
    _exact_int(TAG_BASE, "tag base", 1 << 512, -(1 << 512))
    _exact_path(VARIANTS, "variants")

def load_image(path=BINARY):
    _exact_path_or_text(path, "path")
    data = Path(path).read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if actual != SHA256:
        raise EvidenceError(f"target SHA-256 mismatch: {actual}")
    return Image(data)


def read_variants(path=VARIANTS):
    _exact_path_or_text(path, "path")
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


def target_for_index(image, table_base, index):
    _exact_obj(image, "image")
    _exact_int(table_base, "table_base", 1 << 512, -(1 << 512))
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    entry = table_base + index * 4
    displacement = struct.unpack("<i", image.read(entry, 4))[0]
    return entry, table_base + displacement


def check_image(image, variants=None):
    _exact_obj(image, "image")
    if variants is not None:
        if type(variants) not in (list, tuple):
            raise ValueError("variants must be an exact list or tuple")
    _exact_tables()
    if image.fdes.get(DISPATCH_FDE[0]) != DISPATCH_FDE[1]:
        raise EvidenceError("dispatcher FDE mismatch")
    for va, hex_bytes in ANCHORS.items():
        expected = bytes.fromhex(hex_bytes)
        if image.read(va, len(expected)) != expected:
            raise EvidenceError(f"dispatcher instruction bytes changed at {va:#x}")

    lea = image.read(0x36C31B6, 7)
    table_base = 0x36C31B6 + 7 + struct.unpack_from("<i", lea, 3)[0]
    if table_base != TABLE_BASE:
        raise EvidenceError(f"dispatcher table base mismatch: {table_base:#x}")

    rows = read_variants() if variants is None else variants
    if len(rows) != ENTRY_COUNT:
        raise EvidenceError(f"expected {ENTRY_COUNT} serializer variants, found {len(rows)}")
    output, indices, targets = [], [], []
    for row in rows:
        try:
            index = int(row["index"], 10)
            variant = row["rust_variant"]
            wire_name = row["wire_name"]
            tag_rule = row["tag_word"]
        except (KeyError, TypeError, ValueError) as exc:
            raise EvidenceError("malformed serializer variant row") from exc

        if tag_rule == SPECIAL_TAG_RULE:
            if index != DEFAULT_INDEX or variant != "VoteGlobal":
                raise EvidenceError("below-base tag rule is not the VoteGlobal default row")
            dispatch_rule = f"tag < {TAG_BASE:#x} -> default {DEFAULT_INDEX}"
        else:
            try:
                tag_value = int(tag_rule, 16)
            except ValueError as exc:
                raise EvidenceError(f"invalid serializer tag rule at index {index}") from exc
            if tag_value < TAG_BASE or tag_value >= TAG_BASE + ENTRY_COUNT:
                raise EvidenceError(f"tag outside the 92-entry niche range at index {index}")
            if tag_value - TAG_BASE != index:
                raise EvidenceError(f"tag/index mismatch at index {index}: {tag_rule}")
            dispatch_rule = f"tag {tag_rule} -> index {index}"

        if not variant or not wire_name:
            raise EvidenceError(f"missing variant name at index {index}")
        entry, target = target_for_index(image, table_base, index)
        if not DISPATCH_FDE[0] <= target < DISPATCH_FDE[1]:
            raise EvidenceError(f"table target outside dispatcher FDE at index {index}: {target:#x}")
        prefix = image.read(target, 12).hex()
        indices.append(index)
        targets.append(target)
        output.append({
            "index": index, "tag_rule": tag_rule, "dispatch_rule": dispatch_rule,
            "rust_variant": variant, "serde_wire_name": wire_name,
            "table_entry_va": entry, "target_va": target,
            "target_prefix_12_bytes_hex": prefix,
        })

    if sorted(indices) != list(range(ENTRY_COUNT)):
        raise EvidenceError("serializer indices are not a complete 0..91 set")
    if len(set(targets)) != ENTRY_COUNT:
        raise EvidenceError("dispatcher targets are not unique across the 92 entries")
    output.sort(key=lambda row: row["index"])
    return table_base, output


def write_packet(out=OUT):
    _exact_path_or_text(out, "out")
    _exact_tables()
    image = load_image()
    table_base, rows = check_image(image)
    out.mkdir(parents=True, exist_ok=True)
    with (out / "crosswalk.tsv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow([
            "index", "tag_rule", "dispatch_rule", "rust_variant", "serde_wire_name",
            "table_entry_va", "target_va", "target_prefix_12_bytes_hex",
        ])
        for row in rows:
            writer.writerow([
                row["index"], row["tag_rule"], row["dispatch_rule"], row["rust_variant"],
                row["serde_wire_name"], f"{row['table_entry_va']:#x}",
                f"{row['target_va']:#x}", row["target_prefix_12_bytes_hex"],
            ])
    summary = {
        "target_sha256": SHA256,
        "dispatcher_fde": [f"{DISPATCH_FDE[0]:#x}", f"{DISPATCH_FDE[1]:#x}"],
        "table_base": f"{table_base:#x}", "tag_base": f"{TAG_BASE:#x}",
        "default_index_for_below_base_tags": DEFAULT_INDEX,
        "serializer_variant_rows": len(rows),
        "matched_indices": len({row["index"] for row in rows}),
        "unique_dispatch_targets": len({row["target_va"] for row in rows}),
        "special_below_base_variant": "VoteGlobal",
        "runtime_object_identity_claimed": False,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    files = [out / "crosswalk.tsv", out / "summary.json"]
    manifest_rows = []
    for path in sorted(files, key=lambda path: path.name):
        try:
            name = path.relative_to(ROOT).as_posix()
        except ValueError:
            name = path.name
        manifest_rows.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n")
    manifest = "".join(manifest_rows)
    (out / "MANIFEST.sha256").write_text(manifest, encoding="ascii")
    return table_base, rows


def main():
    _exact_tables()
    table_base, rows = write_packet()
    print(
        f"target {SHA256}: joined {len(rows)} Action variant/tag rules to "
        f"{len({row['target_va'] for row in rows})} unique dispatcher arms at {table_base:#x}; "
        f"VoteGlobal below-base default maps to index {DEFAULT_INDEX}"
    )
    print("static crosswalk only; runtime object identity is not claimed")


if __name__ == "__main__":
    main()
