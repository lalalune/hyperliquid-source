#!/usr/bin/env python3
"""Offline verifier for RE-009-node115-checkpoint-replay-root-fixture.

Connects all four reviewed node #115 pilot contracts into one synthetic,
SHA-256-hashed offline fixture:
  - qcp-first-replay-key (RE-017-node115-replay-key-source)
  - qcp-expected-root-provenance (RE-009-node115-expected-root-provenance)
  - qcp-root-selector (RE-009-node115-root-digest-selector)
  - qcp-root-cell-writer (RE-009-node115-root-digest-cell-writer)

Does not execute any captured binary and does not advance full component gates.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
FIXTURE_PATH = PACKET_DIR / "fixture.json"

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VOTE_HEIGHT_LIMIT = 0x0CCCCCCCCCCCCCCC

PREREQUISITE_PACKETS = [
    ("qcp-first-replay-key", "research/work-items/RE-017-node115-replay-key-source"),
    ("qcp-expected-root-provenance", "research/work-items/RE-009-node115-expected-root-provenance"),
    ("qcp-root-selector", "research/work-items/RE-009-node115-root-digest-selector"),
    ("qcp-root-cell-writer", "research/work-items/RE-009-node115-root-digest-cell-writer"),
]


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
    _exact_path(FIXTURE_PATH, "fixture path")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_list(PREREQUISITE_PACKETS, "prerequisite packets")
    _exact_pinned(PREREQUISITE_PACKETS, "prerequisite packets")
    _exact_path(ROOT, "root")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(VOTE_HEIGHT_LIMIT, "vote height limit", 1 << 512, -(1 << 512))

def canonical_sha256(obj) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_target(target_path: Path) -> None:
    _exact_path(target_path, "target_path")
    digest = hashlib.sha256(target_path.read_bytes()).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {digest} != {TARGET_SHA256}")


def verify_prerequisites(root: Path) -> dict:
    _exact_path(root, "root")
    manifests = {}
    for qid, rel in PREREQUISITE_PACKETS:
        pdir = root / rel
        manifest_path = pdir / "MANIFEST.sha256"
        if not manifest_path.is_file():
            raise ValueError(f"missing prerequisite manifest for {qid}: {rel}")
        checked = 0
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            expected_hex, filename = line.split(None, 1)
            filename = filename.lstrip("*")
            actual_hex = hashlib.sha256((pdir / filename).read_bytes()).hexdigest()
            if actual_hex != expected_hex:
                raise ValueError(f"prerequisite {qid} manifest mismatch on {filename}")
            checked += 1
        manifests[qid] = {"packet": rel, "manifest_entries": checked}
    return manifests


def select_root_impl_model(cell_words: list[int], fallback_r13: int, fallback_rdi: int, fallback_rdx: int) -> tuple[int, list[int], int]:
    if type(cell_words) not in (list, tuple):
        raise ValueError("cell_words must be an exact list or tuple")
    _exact_int(fallback_r13, "fallback_r13", 1 << 512, -(1 << 512))
    _exact_int(fallback_rdi, "fallback_rdi", 1 << 512, -(1 << 512))
    _exact_int(fallback_rdx, "fallback_rdx", 1 << 512, -(1 << 512))
    words = list(cell_words)
    fallbacks = 0

    def next_word() -> int:
        nonlocal fallbacks
        if words[0] == 0:
            fallbacks += 1
            words[0] = fallback_r13 | fallback_rdi
            words[1] = fallback_rdx | fallback_r13
            words[2] = fallback_rdx | fallback_rdi
            return fallback_r13
        return words[0]

    w0 = next_word()
    if (w0 >> 19) & 1:
        w1 = next_word()
        if (w1 >> 25) & 1:
            return 4, words, fallbacks
    w2 = next_word()
    if (w2 >> 15) & 1:
        return 3, words, fallbacks
    w3 = next_word()
    return 1 + ((w3 >> 10) & 1), words, fallbacks


def simulate_fixture(inputs: dict) -> dict:
    _exact_dict(inputs, "inputs")
    # 1. Checkpoint restore (qcp-first-replay-key)
    ckpt = inputs["checkpoint"]
    if ckpt["persisted_height"] != ckpt["requested_height"]:
        raise ValueError("checkpoint height mismatch")
    height = ckpt["persisted_height"]
    round_num = ckpt["persisted_round"]
    loader_seq = min(ckpt["persisted_seq"] + 1, (1 << 64) - 1)
    copied_round = round_num

    # 2. First replay block H -> H+1 (0x54838d3..0x54838f1) + local root selector (0x160bee0 / 0x5cadd50)
    b1 = inputs["first_replay_block"]
    if not (b1["new_round"] > b1["prev_round"] and b1["prev_round"] == round_num):
        raise ValueError("block 1 round continuity violated")
    if b1["expected_loader_seq"] != loader_seq or b1["expected_copied_round"] != copied_round:
        raise ValueError("block 1 loader seq/round mismatch")
    height = min(height + 1, (1 << 64) - 1)
    round_num = b1["new_round"]

    sel_in = inputs["root_selector_input"]
    selector_byte, post_cell, fallback_calls = select_root_impl_model(
        sel_in["initial_cell_words"],
        sel_in["fallback_r13"],
        sel_in["fallback_rdi"],
        sel_in["fallback_rdx"],
    )
    local_history = {height: b1["synthetic_local_root_hex"]}

    # 3. Second block: external 0xdd votes -> two-gate support -> drain -> compare (qcp-expected-root-provenance)
    b2 = inputs["vote_replay_block"]
    if not (b2["new_round"] > b2["prev_round"] and b2["prev_round"] == round_num):
        raise ValueError("block 2 round continuity violated")
    height = min(height + 1, (1 << 64) - 1)
    round_num = b2["new_round"]

    sup = inputs["support_context"]
    weights_32 = sup["weights_32"]
    total_weight = sum(weights_32.values())
    eligible_20 = set(sup["eligible_20"])
    fraction_20 = float(sup["fraction_20"])
    stored_total_20 = int(sup["stored_total_20"])
    registry = inputs["registry"]

    selected_by_height = {}
    candidates = {}
    pending = set()

    for vote in b2["external_votes"]:
        if vote["provenance"] != "external_action_0xdd_synthetic":
            raise ValueError("expected-root vote missing explicit external provenance")
        vh = vote["height"]
        if vh >= VOTE_HEIGHT_LIMIT:
            continue
        vd = vote["digest_hex"]
        if vh in selected_by_height and selected_by_height[vh] != vd:
            continue
        cand = candidates.setdefault((vh, vd), {"k32": set(), "k20": set()})

        def supports_now(c) -> bool:
            sel_w = sum(weights_32[k] for k in c["k32"] if k in weights_32)
            if 3 * sel_w <= 2 * total_weight:
                return False
            if fraction_20 == 0.0:
                return True
            matched = sum(1 for k in c["k20"] if k in eligible_20)
            return float(matched) > fraction_20 * float(stored_total_20)

        before = (vh in selected_by_height) or supports_now(cand)
        if vote.get("voter_32_eligible"):
            cand["k32"].add(vote["voter_32"])
        if vote.get("voter_20_eligible"):
            cand["k20"].add(vote["voter_20"])
        if not before and supports_now(cand):
            selected_by_height[vh] = vd
            pending.add(vh)

    drained = []
    for th in b2["timer_eligible_heights"]:
        if th in pending and th in selected_by_height:
            sel_d = selected_by_height[th]
            k32s = candidates[(th, sel_d)]["k32"]
            members = sorted({registry[k] for k in k32s if k in registry})
            if members:
                drained.append({"height": th, "digest_hex": sel_d, "members": members})
            pending.remove(th)

    sink_pairs = [[r["height"], r["digest_hex"]] for r in drained]
    comparisons = []
    for r in drained:
        local = local_history.get(r["height"])
        if local is None:
            status = "missing_local"
        elif local == r["digest_hex"]:
            status = "equal"
        else:
            status = "mismatch"
        comparisons.append({
            "height": r["height"],
            "incoming": r["digest_hex"],
            "local": local,
            "status": status,
        })
        if status == "mismatch":
            break

    return {
        "restored_height": ckpt["persisted_height"],
        "first_replay_height": ckpt["persisted_height"] + 1,
        "post_block2_height": height,
        "selector_byte": selector_byte,
        "post_selector_cell": post_cell,
        "fallback_calls": fallback_calls,
        "sink_pairs": sink_pairs,
        "comparisons": comparisons,
    }


def build_fixture() -> dict:
    local_root_h1 = "5a" * 32
    inputs = {
        "checkpoint": {
            "provenance": "synthetic_offline_checkpoint_fixture",
            "requested_height": 1_000_000,
            "persisted_height": 1_000_000,
            "persisted_round": 1_000_050,
            "persisted_seq": 9,
            "completion_marker": "CHECKPOINT_COMPLETE",
        },
        "first_replay_block": {
            "provenance": "synthetic_offline_replay_block_h_plus_1",
            "prev_round": 1_000_050,
            "new_round": 1_000_051,
            "expected_loader_seq": 10,
            "expected_copied_round": 1_000_050,
            "synthetic_local_root_hex": local_root_h1,
            "local_root_provenance": "local_post_comparison_ctx_0x400",
        },
        "root_selector_input": {
            "provenance": "synthetic_offline_selector_cell_0x6500098",
            "initial_cell_words": [0, 0, 0],
            "fallback_r13": (1 << 19) | (1 << 25),
            "fallback_rdi": 0,
            "fallback_rdx": 0,
        },
        "support_context": {
            "provenance": "synthetic_offline_support_context",
            "weights_32": {"11" * 32: 40, "22" * 32: 35, "33" * 32: 25},
            "fraction_20": 0.5,
            "eligible_20": ["a1" * 20, "b2" * 20, "c3" * 20],
            "stored_total_20": 3,
        },
        "registry": {
            "11" * 32: "a1" * 20,
            "22" * 32: "b2" * 20,
            "33" * 32: "c3" * 20,
        },
        "vote_replay_block": {
            "provenance": "synthetic_offline_replay_block_with_external_0xdd_votes",
            "prev_round": 1_000_051,
            "new_round": 1_000_052,
            "timer_eligible_heights": [1_000_001],
            "external_votes": [
                {
                    "provenance": "external_action_0xdd_synthetic",
                    "action_tag": "0xdd",
                    "height": 1_000_001,
                    "digest_hex": local_root_h1,
                    "voter_32": "11" * 32,
                    "voter_32_eligible": True,
                    "voter_20": "a1" * 20,
                    "voter_20_eligible": True,
                },
                {
                    "provenance": "external_action_0xdd_synthetic",
                    "action_tag": "0xdd",
                    "height": 1_000_001,
                    "digest_hex": local_root_h1,
                    "voter_32": "22" * 32,
                    "voter_32_eligible": True,
                    "voter_20": "b2" * 20,
                    "voter_20_eligible": True,
                },
            ],
        },
    }
    input_hashes = {name: canonical_sha256(val) for name, val in inputs.items()}
    expected = simulate_fixture(inputs)
    return {
        "schema_version": 1,
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "prerequisites": [q for q, _ in PREREQUISITE_PACKETS],
        "inputs": inputs,
        "input_sha256": input_hashes,
        "expected_observation": expected,
        "unresolved_boundaries": [
            "ECDSA signature recovery internals behind slot 0x64e0ad8",
            "Timer delay duration population at tracker+0x88 and alternate flat timer route 0x57f1690",
            "CPUID feature bit semantics and concurrent access to .bss cell 0x6500098",
            "Live-chain canonical root authority, captured binary execution, and full storage/abci component gates",
        ],
    }


def verify_fixture_doc(doc: dict) -> dict:
    _exact_dict(doc, "doc")
    if doc["target"]["path"] != TARGET_REL or doc["target"]["sha256"] != TARGET_SHA256:
        raise ValueError("fixture target binding mismatch")
    for name, val in doc["inputs"].items():
        actual = canonical_sha256(val)
        if doc["input_sha256"].get(name) != actual:
            raise ValueError(f"input hash mismatch for {name}: {actual} != {doc['input_sha256'].get(name)}")
    actual_obs = simulate_fixture(doc["inputs"])
    if actual_obs != doc["expected_observation"]:
        raise ValueError(f"observed fixture result mismatch: {actual_obs} != {doc['expected_observation']}")
    return actual_obs


def run_negative_controls(doc: dict) -> int:
    _exact_dict(doc, "doc")
    def clone():
        return json.loads(json.dumps(doc))

    rejected = 0

    # 1. Corrupted input hash must fail authentication
    c1 = clone()
    c1["inputs"]["checkpoint"]["persisted_round"] += 1
    try:
        verify_fixture_doc(c1)
        raise AssertionError("corrupted input hash passed")
    except ValueError:
        rejected += 1

    # 2. Single-bit altered external digest produces mismatch (not equal)
    c2 = clone()
    bad_digest = "5a" * 31 + "5b"
    for v in c2["inputs"]["vote_replay_block"]["external_votes"]:
        v["digest_hex"] = bad_digest
    obs2 = simulate_fixture(c2["inputs"])
    if obs2["comparisons"][0]["status"] != "mismatch":
        raise AssertionError("single-bit flip did not produce mismatch")
    rejected += 1

    # 3. Pre-quorum vote only (40/100 weight, 1/3 count) must not drain any row
    c3 = clone()
    c3["inputs"]["vote_replay_block"]["external_votes"] = c3["inputs"]["vote_replay_block"]["external_votes"][:1]
    obs3 = simulate_fixture(c3["inputs"])
    if obs3["comparisons"] != []:
        raise AssertionError("pre-quorum vote unexpectedly drained")
    rejected += 1

    # 4. Missing external provenance label must be rejected
    c4 = clone()
    c4["inputs"]["vote_replay_block"]["external_votes"][0]["provenance"] = "local_post_comparison_ctx_0x400"
    try:
        simulate_fixture(c4["inputs"])
        raise AssertionError("local provenance conflation passed")
    except ValueError:
        rejected += 1

    # 5. Non-advancing round must be rejected
    c5 = clone()
    c5["inputs"]["first_replay_block"]["new_round"] = c5["inputs"]["first_replay_block"]["prev_round"]
    try:
        simulate_fixture(c5["inputs"])
        raise AssertionError("non-advancing round passed")
    except ValueError:
        rejected += 1

    return rejected


def main() -> int:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / TARGET_REL)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    verify_target(args.target)
    prereqs = verify_prerequisites(ROOT)
    doc = build_fixture() if args.write or not FIXTURE_PATH.is_file() else json.loads(FIXTURE_PATH.read_text())
    obs = verify_fixture_doc(doc)
    if args.write:
        FIXTURE_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    rejected = run_negative_controls(doc)
    print(
        f"RE-009-node115-checkpoint-replay-root-fixture verified: "
        f"{len(prereqs)}/4 prerequisite manifests valid, "
        f"{len(doc['input_sha256'])} hashed synthetic inputs, "
        f"selector={obs['selector_byte']}, comparison={obs['comparisons'][0]['status']}, "
        f"{rejected}/{rejected} negative controls verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
