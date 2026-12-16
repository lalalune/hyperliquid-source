#!/usr/bin/env python3
"""Pin the callers of the RE-006 gate family's remaining inner bodies.

Question (open edge 2 of RE-006-node115-gate-callee, PR #2608): the
gate callee's six-site pattern appears in six inner bodies -- two
clone triples -- but only the first triple's first two bodies
(0x2bbbba0, 0x2bbd0b0) have packeted callers (PR #2605/#2598: the
sub-lookup 0x2bb7270 and the helper 0x2c62820, three sites each).
Who calls the third body 0x2bbc750 and the whole 0x549xxxx mirror
triple (0x5493080 / 0x5493c30 / 0x5494720)?

Method: a raw byte scan of .text for every reference form to the
six body starts (e8/e9 rel32, rip-relative lea/load with and
without REX, ff15/ff25 through any GOT slot whose relocation
addend names a body) is a superset of every instruction-boundary
reference, so the negatives are exact.  Each candidate is then
validated against the decoded instruction rows of its containing
FDE, and every validated call site is pinned with the argument
bindings of its preceding 16 rows -- in particular rcx, the table
argument each inner body frame-saves and forwards to the gate.
The two already-packeted bodies are censused as controls and must
reproduce the #2598 result exactly.  Every string or file offset
resolves through the section table (.rodata identity-mapped,
.text delta 0x1000, .data.rel.ro delta 0x2000).
"""
import bisect
import hashlib
import json
import re
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from artifacts import ROOT  # noqa: E402
from elf_index import sections  # noqa: E402
from gate_callee_static import (  # noqa: E402
    _bindings, _body_export, _decode, _digest, _fde_index,
    _rela_entries, _section_bytes)

PACKET_DIR = ROOT / 'research' / 'work-items' / 'RE-006-node115-family-callers'
UPSTREAM_MAIN = '05bc2de303c05525b71e7e257426e741bc66a390'
NODE_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE_SIZE = 105896032
EXPORT_MAX = 4096

TARGETS = {
    'inner_c750': (0x2BBC750, 0x2BBD0A3),
    'inner_fam_b1': (0x5493080, 0x5493C2D),
    'inner_fam_b2': (0x5493C30, 0x549471A),
    'inner_fam_b3': (0x5494720, 0x5495073),
}
CONTROLS = {
    'inner_ca': (0x2BBBBA0, 0x2BBC74D),
    'inner_s3': (0x2BBD0B0, 0x2BBDB9A),
}
BODIES = dict(TARGETS)
BODIES.update(CONTROLS)
# The caller map #2598 pinned for the two control bodies; the census
# below must reproduce it exactly or the method does not validate.
KNOWN_CALLERS = {
    'inner_ca': {0x2BB7270: 3},
    'inner_s3': {0x2C62820: 3},
}


class PacketError(AssertionError):
    """The artifact does not authenticate against node 115."""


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
    _exact_dict(BODIES, "bodies")
    _exact_pinned(BODIES, "bodies")
    _exact_dict(CONTROLS, "controls")
    _exact_pinned(CONTROLS, "controls")
    _exact_int(EXPORT_MAX, "export max", 1 << 512, -(1 << 512))
    _exact_dict(FROZEN, "frozen")
    _exact_pinned(FROZEN, "frozen")
    _exact_dict(KNOWN_CALLERS, "known callers")
    _exact_pinned(KNOWN_CALLERS, "known callers")
    _exact_str(NODE_SHA256, "node sha256")
    _exact_int(NODE_SIZE, "node size", 1 << 512, -(1 << 512))
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(ROOT, "root")
    _exact_dict(TARGETS, "targets")
    _exact_pinned(TARGETS, "targets")
    _exact_str(UPSTREAM_MAIN, "upstream main")

def _hx(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return f'0x{value:x}'


# === FROZEN DATA (injected) ===
FROZEN = {'bodies': {'inner_c750': [45860688, 45863075, '1e485c8260263eee0fb80e2871c1aaabde9f381b30e9159662d64e5a991a04fa'], 'inner_fam_b1': [88682624, 88685613, '3f64074e76c5885610e7e95dd1b66853e70f74d1e0b406fb3b9e25ac2c9abae3'], 'inner_fam_b2': [88685616, 88688410, 'ce21c020d8136334be1bb89799253a295aeab1ab10c688d4d5ef4744294f0c9e'], 'inner_fam_b3': [88688416, 88690803, '22fd22d11c09bf61900af25dcb36f4d1cf63865c696382add27794a1004db4ee'], 'inner_ca': [45857696, 45860685, 'f3e69ec027f6e24352c49415a533d2cc5e75443ce6681b3c6b51331a3446fa35'], 'inner_s3': [45863088, 45865882, '889874f504716879ed3af8bfab1a9f7909972bfee409b4125910ce5a114c1a6e']}, 'caller_digests': {'2a8a000-2a8a353': ['04a0a2001c365010a367114592cbc7389e5722d02205397d1ac99cad5ce790b0'], '2a8a360-2a8a5f2': ['5708405efc97313985930b07270964ce566d7fdac06a671c5485fb86d9f5c45d'], '2bb7270-2bb9893': ['6dbf7f8390953d24bdd5b7a225e83f3e1614fb79ee6b3f40d423f8728d44234b'], '2bb98a0-2bba0f5': ['c2a3d152b392078059824faab212a9ffbcce4fe16491afd70a968fd6cf4554e8'], '2bba100-2bbad77': ['19e6440ce606792af59b7315575552b625049198043174ce1c6e84eaa93e7ed1'], '2bbbb40-2bbbb96': ['e813a8fefda38cde3ac3e2880a9f77ba095fb643240c41fed70334911d2e81fe'], '2bdf8f0-2beafa1': ['225649f70f438609a3bf19555e1a01ce18bee7dfa80fb5179ba16225e4fa437c'], '2c62820-2c64862': ['9176b5c3361b91321a3b0cd99c2e90bf4538c1d7b21a68d63f68d5082e33fe96'], '548ebd0-548f424': ['d7152e5e368f3cc257a2043f31de8bd8d8f87909b49ef60a857da1fa330a1a39'], '548f430-54900a7': ['46ac35608029b946108866412311b1b42c3b6c4d178f143e16adbd67139148b2'], '5493020-5493076': ['cd2511971d2c4312923d3dec15b2eddf9d7aad54a818f0e3480b219bb053c70e'], '54a9c70-54b66a2': ['c8b4563b262d24c124d4ee54a7e00146f41aeb8dc57799cdf5db6970562fceac'], '54b66b0-54c2ae8': ['824ba23a3fbf24fe416e3f682d908c73e0c3504d82c6f1c8f20c79a61ee44d03'], '55a1de0-55a2044': ['ad83b6d25c3ca802603ebe57cb044f94f705516ab8f1cf7cab8c26c32945af1d'], '55a2050-55a22b4': ['25b2daca6bba5b9b7683215326b80fc163ec77df0567c4d1c9204268a262bf73'], '55a22c0-55a254f': ['f25ad7238419beb1b70fe6470fdce8e9dfea17eb9f8926073d0421a7fb81772b'], '55a2550-55a27df': ['c10d8e2cccf4fb9b5480dfc6b20c2febb72dce40a9bb9b15db2cb4a788f15bb2'], '55defd0-55e16ca': ['33773d4f76f1b5f3cb9790d204e74484410ba56dedeb90451221ee829c785c64'], '55e16d0-55e3762': ['22651e5a99e6a1279013c659838c4b561df8dd2d2e6ad97b0f8ce31b6b783b30']}, 'site_pins': {'0x2a8a054': ['e8f7261300', 'call   0x2bbc750'], '0x2a8a483': ['e8c8221300', 'call   0x2bbc750'], '0x2bb9f7f': ['e8cc270000', 'call   0x2bbc750'], '0x2bba400': ['e84b230000', 'call   0x2bbc750'], '0x2bba847': ['e8041f0000', 'call   0x2bbc750'], '0x2bbbb53': ['e8f80b0000', 'call   0x2bbc750'], '0x2be7e17': ['e83449fdff', 'call   0x2bbc750'], '0x2be8b84': ['e8c73bfdff', 'call   0x2bbc750'], '0x2be9991': ['e8ba2dfdff', 'call   0x2bbc750'], '0x2bb7bb9': ['e8e23f0000', 'call   0x2bbbba0'], '0x2bb8f8c': ['e80f2c0000', 'call   0x2bbbba0'], '0x2bb9515': ['e886260000', 'call   0x2bbbba0'], '0x55dfb48': ['e83335ebff', 'call   0x5493080'], '0x55dff4d': ['e82e31ebff', 'call   0x5493080'], '0x55e10b9': ['e8c21febff', 'call   0x5493080'], '0x55e1eb8': ['e8731debff', 'call   0x5493c30'], '0x55e2446': ['e8e517ebff', 'call   0x5493c30'], '0x55e33d2': ['e85908ebff', 'call   0x5493c30'], '0x548f278': ['e8a3540000', 'call   0x5494720'], '0x548f730': ['e8eb4f0000', 'call   0x5494720'], '0x548fb77': ['e8a44b0000', 'call   0x5494720'], '0x5493033': ['e8e8160000', 'call   0x5494720'], '0x54b3288': ['e89314feff', 'call   0x5494720'], '0x54b4304': ['e81704feff', 'call   0x5494720'], '0x54b4f9d': ['e87ef7fdff', 'call   0x5494720'], '0x54bf8a9': ['e8724efdff', 'call   0x5494720'], '0x54c0884': ['e8973efdff', 'call   0x5494720'], '0x54c150d': ['e80e32fdff', 'call   0x5494720'], '0x55a1e32': ['e8e928efff', 'call   0x5494720'], '0x55a20a2': ['e87926efff', 'call   0x5494720'], '0x55a23e3': ['e83823efff', 'call   0x5494720'], '0x55a2673': ['e8a820efff', 'call   0x5494720'], '0x2c62ff8': ['e8b3a0f5ff', 'call   0x2bbd0b0'], '0x2c63586': ['e8259bf5ff', 'call   0x2bbd0b0'], '0x2c644d2': ['e8d98bf5ff', 'call   0x2bbd0b0']}}


def _raw_ref_scan(data, secs, targets, slots):
    """Raw references to any target start in .text (superset scan)."""
    _exact_image_data(data, "data")
    _exact_list(secs, "secs")
    if type(targets) not in (list, tuple, set, frozenset):
        raise ValueError("targets must be an exact container")
    _exact_dict(slots, "slots")
    text_sec = next(s for s in secs if s['name'] == '.text')
    va0, fo0, size = text_sec['address'], text_sec['offset'], text_sec['size']
    blob = data[fo0:fo0 + size]
    wanted = set(targets)
    out = {t: {'call': [], 'jmp': [], 'lea': [], 'load': [],
               'slot_call': [], 'slot_jmp': []} for t in targets}
    for match in re.finditer(rb'\xe8', blob):
        i = match.start()
        va = va0 + i
        tgt = va + 5 + struct.unpack_from('<i', blob, i + 1)[0]
        if tgt in wanted:
            out[tgt]['call'].append(va)
    for match in re.finditer(rb'\xe9', blob):
        i = match.start()
        va = va0 + i
        tgt = va + 5 + struct.unpack_from('<i', blob, i + 1)[0]
        if tgt in wanted:
            out[tgt]['jmp'].append(va)
    for match in re.finditer(rb'\xff', blob):
        i = match.start()
        if i + 6 > size:
            continue
        va = va0 + i
        b1 = blob[i + 1]
        if b1 in (0x15, 0x25):
            slot = va + 6 + struct.unpack_from('<i', blob, i + 2)[0]
            if slot in slots:
                kind = 'slot_call' if b1 == 0x15 else 'slot_jmp'
                out[slots[slot]][kind].append(va)
    for i in range(size - 7):
        va = va0 + i
        b0, b1 = blob[i], blob[i + 1]
        if 0x48 <= b0 <= 0x4F and b1 in (0x8B, 0x8D) \
                and (blob[i + 2] & 0xC7) == 0x05:
            tgt = va + 7 + struct.unpack_from('<i', blob, i + 3)[0]
            if tgt in wanted:
                out[tgt]['lea' if b1 == 0x8D else 'load'].append(va)
        elif b0 in (0x8B, 0x8D) and (b1 & 0xC7) == 0x05:
            tgt = va + 6 + struct.unpack_from('<i', blob, i + 2)[0]
            if tgt in wanted:
                out[tgt]['lea' if b0 == 0x8D else 'load'].append(va)
    return out


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    if len(data) != NODE_SIZE \
            or hashlib.sha256(data).hexdigest() != NODE_SHA256:
        raise PacketError('artifact does not authenticate as node 115')
    secs = sections(data)
    relas = _rela_entries(data, secs)
    fdes = _fde_index(data)
    starts = sorted(fdes)

    def owner(va):
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or not (starts[i] <= va < fdes[starts[i]][0]):
            raise PacketError(f'candidate {_hx(va)} is inside no FDE')
        return starts[i]

    bodies = {}
    for name, (start, end) in BODIES.items():
        dg = _digest(data, secs, start, end)
        if FROZEN['bodies'].get(name) not in (None, [start, end, dg]):
            raise PacketError(f'body {name} range or digest drift')
        if fdes.get(start, (None,))[0] != end:
            raise PacketError(f'body {name} is not an FDE extent')
        bodies[name] = {'start': _hx(start), 'end': _hx(end),
                        'size': end - start, 'sha256': dg,
                        'exported': True, 'role': 'target'
                        if name in TARGETS else 'control'}

    # No relocation addend names any of the six bodies, so no GOT
    # slot can reach them; the slot arm of the scan must stay empty.
    body_starts = {start for start, _e in BODIES.values()}
    slot_of = {}
    for r_offset, _rtype, _sym, addend in relas:
        if addend in body_starts:
            slot_of[r_offset] = addend
    if slot_of:
        raise PacketError(f'relocation addends name family bodies: '
                          f'{ { _hx(k): _hx(v) for k, v in slot_of.items()} }')

    raw = _raw_ref_scan(data, secs, body_starts, slot_of)
    raw_counts = {name: {kind: len(raw[start][kind])
                         for kind in raw[start]}
                  for name, (start, _e) in BODIES.items()}

    decoded = {}

    def rows_of(start):
        if start not in decoded:
            decoded[start] = _decode(data, secs, start, fdes[start][0])
        return decoded[start]

    censuses = {}
    caller_ranges = {}
    total_sites = 0
    for name, (start, end) in BODIES.items():
        sites = {}
        by_caller = {}
        for va in raw[start]['call']:
            cstart = owner(va)
            rows = rows_of(cstart)
            row = rows.get(va)
            if row is None or not row[0].startswith('e8'):
                continue  # raw-pattern hit inside another instruction
            disp = struct.unpack('<i', bytes.fromhex(row[0][2:10]))[0]
            if va + 5 + disp != start:
                continue
            if FROZEN['site_pins'].get(_hx(va)) not in (None, list(row)):
                raise PacketError(f'call site {_hx(va)} pin drift')
            sites[_hx(va)] = {
                'caller_fde': _hx(cstart),
                'pin': list(row),
                'bindings': _bindings(rows, va),
            }
            by_caller.setdefault(cstart, []).append(va)
            caller_ranges[cstart] = fdes[cstart][0]
        for kind in ('jmp', 'lea', 'load', 'slot_call', 'slot_jmp'):
            if raw[start][kind]:
                raise PacketError(
                    f'unexpected {kind} references to {name}: '
                    f'{[_hx(v) for v in raw[start][kind]]}')
        censuses[name] = {
            'sites': sites,
            'by_caller': {_hx(s): len(v)
                          for s, v in sorted(by_caller.items())},
            'raw_candidates': raw_counts[name],
        }
        total_sites += len(sites)

    for name, known in KNOWN_CALLERS.items():
        got = {int(s, 16): n for s, n in
               censuses[name]['by_caller'].items()}
        if got != known:
            raise PacketError(
                f'control census for {name} drifted from #2598: '
                f'{got} != {known}')

    callers = {}
    for cstart in sorted(caller_ranges):
        cend = caller_ranges[cstart]
        dg = _digest(data, secs, cstart, cend)
        key = f'{cstart:x}-{cend:x}'
        if FROZEN['caller_digests'].get(key) not in (None, [dg]):
            raise PacketError(f'caller FDE {key} digest drift')
        exported = cend - cstart <= EXPORT_MAX
        cname = f'caller_{cstart:x}'
        callers[cname] = {'start': _hx(cstart), 'end': _hx(cend),
                          'size': cend - cstart, 'sha256': dg,
                          'exported': exported, 'role': 'caller'}
        bodies[cname] = callers[cname]

    counters = {
        'bodies': len(bodies),
        'exported_bodies': sum(1 for b in bodies.values()
                               if b['exported']),
        'target_bodies': len(TARGETS),
        'control_bodies': len(CONTROLS),
        'caller_fdes': len(callers),
        'target_sites': sum(len(censuses[n]['sites']) for n in TARGETS),
        'control_sites': sum(len(censuses[n]['sites']) for n in CONTROLS),
        'total_sites': total_sites,
        'jmp_sites': 0, 'lea_refs': 0, 'load_refs': 0,
        'slot_refs': 0, 'rela_addends': 0,
    }
    return {
        'artifact': {'sha256': NODE_SHA256, 'size': NODE_SIZE},
        'upstream_main': UPSTREAM_MAIN,
        'bodies': bodies,
        'censuses': censuses,
        'counters': counters,
        'method_note': (
            'the raw scan covers e8/e9 rel32, rip-relative lea/load '
            'with and without a REX prefix, and ff15/ff25 through '
            'any slot whose relocation addend names a body (there '
            'are none); it is a superset of every instruction-'
            'boundary reference, so zero validated jmp/lea/load/'
            'slot references is an exact negative; raw e8 candidates '
            'that fall inside another instruction are dropped by '
            'the decoded-row validation and counted per body in '
            'raw_candidates'),
        'verdict': (
            'the gate family caller map is complete: '
            'inner_fam_b1 and inner_fam_b2 mirror the first triple '
            'exactly -- one caller each (0x55defd0, the mirror '
            'sub-lookup; 0x55e16d0, the mirror helper), three sites '
            'each, the table argument frame-saved and reloaded from '
            'one stack slot at all three sites -- while the two '
            'rbx-element bodies, inner_c750 and inner_fam_b3, are '
            'called from six and nine FDEs (9 and 14 sites): a '
            'same-size sub-lookup-shaped pair (0x2bba100 / '
            '0x548f430, two sites each), two 86-byte shims that '
            'shuffle the argument registers and forward their own '
            'rdx as the table argument (0x2bbbb40 / 0x5493020), '
            'context-embedded callers that pass lea [ctx+0x90] as '
            'the table argument, and repeat calls inside the large '
            'FDEs 0x2bdf8f0 / 0x54a9c70 / 0x54b66b0 whose later '
            'sites reload a frame-saved table pointer; no body of '
            'the six is reached by a jump, a lea, a load or a GOT '
            'slot anywhere in the binary'),
    }


def _all_ranges(records):
    _exact_dict(records, "records")
    out = []
    for body in records['bodies'].values():
        out.append((int(body['start'], 16), int(body['end'], 16)))
    return sorted(set(out))


def generate(data, out_dir):
    _exact_image_data(data, "data")
    _exact_path_or_text(out_dir, "out_dir")
    _exact_tables()
    records = analyze(data)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / 'records.json').write_text(
        json.dumps(records, indent=1, sort_keys=True) + '\n')
    fdes = _fde_index(data)
    retained = set(_all_ranges(records))
    lines = []
    for start in sorted(fdes):
        end, line = fdes[start]
        if (start, end) in retained:
            lines.append(line)
    if len(lines) != len(retained):
        raise AssertionError(
            f'frames cover {len(lines)} of {len(retained)} FDEs')
    (out_dir / 'frames.txt').write_text('\n'.join(lines) + '\n')
    for name, body in records['bodies'].items():
        if not body['exported']:
            continue
        start, end = int(body['start'], 16), int(body['end'], 16)
        fname = f'{name}_full_body_{start:x}_{end:x}_objdump.txt'
        (out_dir / fname).write_text(_body_export(data, start, end))
    return records


def _verify():
    with tempfile.TemporaryDirectory() as tmp:
        generate((ROOT / 'artifacts/node/115/hl-node').read_bytes(), tmp)
        generated = {p.name: p.read_bytes() for p in Path(tmp).iterdir()}
    committed = {p.name: p.read_bytes() for p in PACKET_DIR.iterdir()
                 if p.name != 'README.md' and p.name != 'MANIFEST.sha256'}
    ok = generated == committed
    print(json.dumps({'matches': ok,
                      'packet': 'RE-006-node115-family-callers'}))
    return 0 if ok else 1


def main(argv):
    _exact_argv(argv)
    _exact_tables()
    if len(argv) == 3 and argv[1] == 'generate':
        artifact = ROOT / 'artifacts/node/115/hl-node'
        generate(artifact.read_bytes(), argv[2])
        return 0
    if len(argv) == 2 and argv[1] == 'verify':
        return _verify()
    raise SystemExit(
        'usage: family_callers_static.py (generate <out-dir> | verify)')


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
