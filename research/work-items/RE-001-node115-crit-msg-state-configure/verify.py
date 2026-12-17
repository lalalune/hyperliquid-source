#!/usr/bin/env python3
"""Authenticate node115 crit_msg_state configuration (0x150ad00 -> 0x14c2b50 -> 0x154c4e0 -> 0x15444d0).

Static reads of the pinned ELF only; the capture is never executed or emulated.
"""
import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032

# role -> (start, end, .eh_frame FDE record VA, body SHA-256); complete FDEs
BODIES = {
    'payload': (0x15444d0, 0x154498b, 0x104facc, '5929d210e678aafc0dbbe6aaba64944cfe7ce37992913ee7797d0b09b815f97e'),
    'configure': (0x150ad00, 0x150b305, 0x104b92c, 'c01b4b7405fad32a62db8e4df88040ad03075d91fee1edcb44f8c4b61a581cc7'),
    'lazy_mutex_run': (0x14c2b50, 0x14c2c47, 0x1046ce0, '074affff6e4b9cdde4a45cde23119c255abf8f58d91fed46e8362100e5af0efc'),
    'chain_display': (0x1778c60, 0x1778cca, 0xcce7d8, '928ae9f6c3500053b7333a92774c89b03859595193aadeb5b84b2694826ff099'),
    'str_display': (0x15ebba0, 0x15ebbb3, 0xcbc9f8, 'd6974989f446c3a376ca22e23d3f5d3c3744b9d15284072762999e6ccc1198bc'),
    'string_display': (0x15433a0, 0x15433b4, 0xcb5808, '0ed7cf38c51c13383d0ab1a7874b3b7142cfd20692059e7024dcd03edff52da7'),
}
# role -> (retained begin, end, owning FDE start, end, FDE record VA)
SUPPORT = {
    'wrapper_calls': (0x154c669, 0x154c687, 0x154c4e0, 0x154c6f9, 0x1050248),
    'default_fields': (0x150c0fc, 0x150c16e, 0x150c020, 0x150c1de, 0x104ba54),
}
SLOTS = {  # RELATIVE slot -> addend
    0x64e0b38: 0x150ad00,  # configure_context, called by four RIP-relative sites
    0x64e0b40: 0x64f0210,  # configuration global (Once dword +0x1c0)
    0x64e0b48: 0x1562670,  # address lookup (hostname -I / public-IP services)
    0x64efeb8: 0x150c020,  # lazy-mutex object +0x00: value initializer
    0x64efec0: 0x465b31,   # lazy-mutex object +0x08: name pointer "crit_msg_state"
    0x64e0f30: 0x1778c60,  # Chain Display
    0x63fc1e8: 0x43fea4,   # Location file pointer: base/src/crit_msg.rs
    0x64df6e8: 0x141e3a0, 0x64df4a0: 0x635de30, 0x64df480: 0x6355830, 0x64df498: 0x141e264,
    0x64e01f8: 0x5bb59d0, 0x64e0f38: 0x5bb5650, 0x64df730: 0x1680e60, 0x64df720: 0x167fa70,
    0x64dffe0: 0x154cd10, 0x64df4b8: 0x5c9b900,
}
IMPORTS = {0x64df508: 'memcpy'}
LITERALS = {
    'template': (0x43566f, bytes.fromhex('c00720636861696e3dc006206970733d5bc00120c0015d00')),
    'assertion': (0x465b3f, b'assertion failed: !(self.is_production && self.crash_on_crit)'),
    'name': (0x465b31, b'crit_msg_state'),
    'name_length': (0x64efec8, struct.pack('<Q', 14)),
    'crit_msg_path': (0x43fea4, b'base/src/crit_msg.rs'),
    'assert_location_tail': (0x63fc1f0, struct.pack('<QII', 20, 648, 13)),
    'lazy_mutex_template': (0x448a8e, b'\x0clazy mutex: \xc0\x01\n\x00'),
    'not_applied': (0x465b90, b'crit msg initialization not applied'),
    'local': (0x482133, b'Local'), 'sandbox': (0x482138, b'Sandbox'),
    'testnet': (0x48213f, b'Testnet'), 'mainnet': (0x482146, b'Mainnet'),
    'spaces16': (0x456a60, b' ' * 16), 'underscores16': (0x454290, b'_' * 16),
    'spaces8': (0x456360, b' ' * 8 + bytes(8)), 'underscores8': (0x453360, b'_' * 8 + bytes(8)),
    'hostname': (0x46777a, b"hostname -I | awk '{print $1}'"), 'ifconfig': (0x467798, b'ifconfig.me'),
    'ipify': (0x4677a3, b'api.ipify.org'), 'icanhazip': (0x4677b0, b'icanhazip.com'),
}
TABLES = {  # base -> entries (relative to base)
    'chain_cases': (0x465704, (0x150b209, 0x150ad51, 0x150ad7c, 0x150adb7, 0x150c679, 0x150c679, 0x150c697, 0x150c697)),
    'chain_names': (0x4820f4, (0x1778c76, 0x1778cb5, 0x1778c8b, 0x1778ca0)),
}
INCOMING = {  # target -> expected qualified sites (E8/E9 direct, FF15/FF25 through RELATIVE slots)
    0x15444d0: [0x154c66e, 0x154c682],
    0x14c2b50: [0x150b110],
    0x154c4e0: [0x14c2c18],
    0x150ad00: [0x2ae4580, 0x2aeb2f7, 0x2cb6907, 0x2cde645],
}
OBJECT_USERS = {0x64efeb8: [0x150ad00, 0x150b310]}  # RIP-relative references to the lazy-mutex object, by FDE
SLOT_USERS = {0x64e0f30: [0x15444d0, 0x17480e0, 0x2d01520, 0x4526e40, 0x5a35f50]}  # Chain Display slot loads
IP_NAMES = ('hostname', 'ifconfig', 'ipify', 'icanhazip')
IP_STRING_USERS = [0x1562670]

# layout claim -> (obligation, memory displacement the operand must carry)
LAYOUT = {
    'object.lock_byte': ('payload_15444f0', 0x48), 'object.value': ('payload_15444fc', 0x50),
    'object.init_fn': ('payload_154450d', 0x00), 'record.object': ('payload_15444e4', 0x50),
    'record.role_ref': ('payload_1544536', 0x30), 'record.chain_ref': ('payload_154453a', 0x38),
    'record.address_a_ref': ('payload_154453e', 0x40), 'record.address_b_ref': ('payload_1544542', 0x48),
    'value.label_ptr(+0x08)': ('payload_15445a2', 0x58), 'value.field_a(+0xf0)': ('payload_15445c0', 0x140),
    'value.field_b(+0x108)': ('payload_15445fb', 0x158), 'value.is_production(+0x190)': ('payload_154452e', 0x1e0),
    'value.crash_on_crit(+0x191)': ('payload_15448ae', 0x1e1), 'value.role_tag_cap(+0x18)': ('payload_1544860', 0x68),
    'value.role_tag_ptr(+0x20)': ('payload_1544864', 0x70), 'value.role_tag_len(+0x28)': ('payload_1544868', 0x78),
    'config.sandbox_first': ('configure_150ad67', 0xd0), 'config.testnet_first': ('configure_150ad92', 0xb8),
    'config.mainnet_first': ('configure_150adcd', 0xa0), 'config.second': ('configure_150af2f', 0xa0),
    'config.once': ('configure_150ad58', 0x1c0), 'default.flags': ('default_fields_150c0fc', 0x190),
    'default.field_a': ('default_fields_150c122', 0xf0), 'default.field_b': ('default_fields_150c129', 0x108),
    'default.role_tag': ('default_fields_150c156', 0x18),
}
VALUE_SIZE_OBLIGATION, VALUE_SIZE = 'payload_1544516', 0x198
CHAINS = ('Local', 'Sandbox', 'Testnet', 'Mainnet')
# Clean-room ELF/export-reader structure follows packet RE-001-node115-critical-message-repeat-throttle (MIT);
# every span, constant and claim here is newly measured.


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
    _exact_tuple(CHAINS, "chains")
    _exact_pinned(CHAINS, "chains")
    _exact_str(DIGEST, "digest")
    _exact_dict(IMPORTS, "imports")
    _exact_pinned(IMPORTS, "imports")
    _exact_dict(INCOMING, "incoming")
    _exact_pinned(INCOMING, "incoming")
    _exact_tuple(IP_NAMES, "ip names")
    _exact_pinned(IP_NAMES, "ip names")
    _exact_list(IP_STRING_USERS, "ip string users")
    _exact_pinned(IP_STRING_USERS, "ip string users")
    _exact_dict(LAYOUT, "layout")
    _exact_pinned(LAYOUT, "layout")
    _exact_dict(LITERALS, "literals")
    _exact_pinned(LITERALS, "literals")
    _exact_list(MUTATIONS, "mutations")
    _exact_pinned(MUTATIONS, "mutations")
    _exact_dict(OBJECT_USERS, "object users")
    _exact_pinned(OBJECT_USERS, "object users")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_int(SIZE, "size", 1 << 512, -(1 << 512))
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_dict(SLOT_USERS, "slot users")
    _exact_pinned(SLOT_USERS, "slot users")
    _exact_dict(SUPPORT, "support")
    _exact_pinned(SUPPORT, "support")
    _exact_dict(TABLES, "tables")
    _exact_pinned(TABLES, "tables")
    _exact_path(TARGET, "target")
    _exact_int(VALUE_SIZE, "value size", 1 << 512, -(1 << 512))
    _exact_str(VALUE_SIZE_OBLIGATION, "value size obligation")
    _exact_dict(_FRAME_CACHE, " frame cache")

def require(value, message):
    if type(value) not in (bool, list, tuple, dict, set, frozenset, str, bytes, int):
        raise ValueError("value must be an exact condition")
    _exact_str(message, "message")
    if not value:
        raise ValueError(message)


def sha(data):
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, data):
        _exact_image_data(data, "data")
        self.data = data
        self.sections = sections(data)
        names = [s['name'] for s in self.sections]
        require(len(names) == len(set(names)), 'duplicate section names')

    def off(self, va, size=1):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        hits = [s for s in self.sections if s['type'] != 8 and s['address'] and
                s['address'] <= va and va + size <= s['address'] + s['size']]
        require(len(hits) == 1, f'ambiguous or unbacked VA {va:#x}')
        return hits[0]['offset'] + va - hits[0]['address']

    def get(self, va, size):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        off = self.off(va, size)
        return self.data[off:off + size]

    def relocs(self):
        sec, = [s for s in self.sections if s['name'] == '.rela.dyn']
        require(sec['size'] % 24 == 0, 'partial RELA record')
        out = {}
        for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', self.data, off)
            require(slot not in out, 'duplicate relocation slot')
            out[slot] = (info, addend, off)
        return out


def windows():
    out = {k: v[:2] for k, v in BODIES.items()}
    out.update({k: v[:2] for k, v in SUPPORT.items()})
    return out


def all_windows():
    out = {k: (s, e, s, e) for k, (s, e, _, _) in BODIES.items()}
    out.update({k: v[:4] for k, v in SUPPORT.items()})
    return out


def fde_records(image):
    _exact_obj(image, "image")
    out = {k: v[2] for k, v in BODIES.items()}
    out.update({k: v[4] for k, v in SUPPORT.items()})
    return out


def decoder():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return md


def export_rows(image, name, begin, end):
    """Both exports must cover [begin, end) byte for byte with the same instruction starts."""
    _exact_obj(image, "image")
    _exact_str(name, "name")
    _exact_int(begin, "begin", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    providers = []
    for provider in ('gnu', 'llvm'):
        cursor, rows = begin, []
        for line in (PACKET / f'{name}.{provider}.txt').read_text().splitlines():
            m = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$', line)
            if not m:
                continue
            va, raw, asm = int(m[1], 16), bytes.fromhex(m[2]), m[3].strip()
            require(va == cursor and va + len(raw) <= end, 'export range: ' + name)
            require(image.get(va, len(raw)) == raw, 'export bytes: ' + name)
            if asm:
                if rows and rows[-1][1] == b'\xf0' and rows[-1][2] == 'lock':  # LLVM prints LOCK on its own row
                    pva, prefix, _ = rows.pop()
                    rows.append((pva, prefix + raw, 'lock ' + asm))
                else:
                    rows.append((va, raw, asm))
            else:
                require(bool(rows), 'orphan export continuation: ' + name)
                a, prev, text = rows[-1]
                rows[-1] = (a, prev + raw, text)
            cursor += len(raw)
        require(cursor == end, 'incomplete export: ' + name)
        providers.append(rows)
    require([r[:2] for r in providers[0]] == [r[:2] for r in providers[1]], 'decoder boundaries differ: ' + name)
    return providers[0]


def obligations():
    return json.loads((PACKET / 'obligations.json').read_text())


def check_obligations(image, starts=None):
    _exact_obj(image, "image")
    if starts is not None:
        if type(starts) not in (list, tuple, set, frozenset):
            raise ValueError("starts must be an exact container")
    for name, r in obligations().items():
        va, end, raw = int(r['va'], 16), int(r['end'], 16), bytes.fromhex(r['bytes'])
        require(len(raw) == end - va and image.get(va, len(raw)) == raw, 'instruction obligation: ' + name)
        if 'target' in r:
            fmt = '<b' if r['rel_size'] == 1 else '<i'
            got = end + struct.unpack_from(fmt, raw, r['rel_offset'])[0]
            require(got == int(r['target'], 16), 'operand target: ' + name)
        if starts is not None:
            require(va in starts and end in starts | {e for _, e in windows().values()}, 'obligation boundary: ' + name)


def displacement(raw, va):
    _exact_image_data(raw, "raw")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    insn, = list(decoder().disasm(raw, va))
    mems = [op.mem.disp for op in insn.operands if op.type == capstone.x86.X86_OP_MEM]
    require(len(mems) == 1, f'one memory operand at {va:#x}')
    return mems[0]


def layout():
    obl = obligations()
    out = {}
    for claim, (name, want) in LAYOUT.items():
        r = obl[name]
        got = displacement(bytes.fromhex(r['bytes']), int(r['va'], 16))
        require(got == want, f'layout {claim}: {got:#x} != {want:#x}')
        out[claim] = {'obligation': name, 'displacement': hex(got)}
    r = obl[VALUE_SIZE_OBLIGATION]
    require(bytes.fromhex(r['bytes']) == b'\xba' + struct.pack('<I', VALUE_SIZE), 'value size')
    out['value.size'] = {'obligation': VALUE_SIZE_OBLIGATION, 'immediate': hex(VALUE_SIZE)}
    return out


def check_data(image):
    _exact_obj(image, "image")
    relocs = image.relocs()
    bound = []
    for slot, target in SLOTS.items():
        require(relocs.get(slot, (None, None))[:2] == (8, target), f'RELATIVE binding {slot:#x}')
        bound.append({'slot': hex(slot), 'addend': hex(target), 'rela_file_offset': hex(relocs[slot][2])})
    dynsym, = [s for s in image.sections if s['name'] == '.dynsym']
    dynstr, = [s for s in image.sections if s['name'] == '.dynstr']
    imports = []
    for slot, name in IMPORTS.items():
        info, addend, _ = relocs.get(slot, (0, 1, 0))
        require(info & 0xffffffff == 6 and addend == 0, f'GLOB_DAT binding {slot:#x}')
        n = dynstr['offset'] + struct.unpack_from('<I', image.data, dynsym['offset'] + 24 * (info >> 32))[0]
        require(image.data[n:image.data.index(b'\0', n)] == name.encode(), 'import name ' + name)
        imports.append({'slot': hex(slot), 'symbol': name})
    lits = []
    for name, (va, want) in LITERALS.items():
        require(image.get(va, len(want)) == want, 'literal ' + name)
        lits.append({'role': name, 'va': hex(va), 'bytes': want.hex()})
    tables = {}
    for name, (base, want) in TABLES.items():
        got = tuple(base + struct.unpack('<i', image.get(base + 4 * i, 4))[0] for i in range(len(want)))
        require(got == want, 'table ' + name)
        tables[name] = {'base': hex(base), 'entries': [hex(x) for x in got]}
    return bound, imports, lits, tables


def incoming(image, fdes):
    _exact_obj(image, "image")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    text, = [s for s in image.sections if s['name'] == '.text']
    raw = image.data[text['offset']:text['offset'] + text['size']]
    base = text['address']
    md, cache = decoder(), {}
    starts = sorted(f['start'] for f in fdes)
    by_start = {f['start']: f for f in fdes}

    def owner(va):
        hits = [f for f in fdes if f['start'] <= va < f['end']]
        return hits[0] if len(hits) == 1 else None

    def insn_at(f, va):
        if f['start'] not in cache:
            body = image.get(f['start'], f['end'] - f['start'])
            cache[f['start']] = list(md.disasm(body, f['start']))
        hit = [i for i in cache[f['start']] if i.address <= va < i.address + i.size]
        return hit[0] if hit else None

    def resolved(insn):
        out = set()
        if insn.mnemonic in ('call', 'jmp') and insn.operands[0].type == capstone.x86.X86_OP_IMM:
            out.add(('direct', insn.operands[0].imm))
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                out.add(('rip', insn.address + insn.size + op.mem.disp))
        return out

    direct = set(INCOMING)
    slot_of = {s: t for s, t in SLOTS.items() if t in direct}
    rip = set(slot_of) | set(OBJECT_USERS) | set(SLOT_USERS) | {LITERALS[n][0] for n in IP_NAMES}
    hits = {}
    for m in re.finditer(rb'[\xe8\xe9]', raw):
        p = m.start()
        if p + 5 <= len(raw) and base + p + 5 + struct.unpack_from('<i', raw, p + 1)[0] in direct:
            hits.setdefault(('direct', base + p + 5 + struct.unpack_from('<i', raw, p + 1)[0]), set()).add(base + p)
    for m in re.finditer(rb'[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', raw):
        p = m.start() + 1
        if p >= 2 and p + 4 <= len(raw):
            x = base + p + 4 + struct.unpack_from('<i', raw, p)[0]
            if x in rip:
                hits.setdefault(('rip', x), set()).add(base + p)
    qualified = {}
    for key, sites in hits.items():
        for va in sites:
            f = owner(va)
            insn = insn_at(f, va) if f else None
            if insn is not None and key in resolved(insn) and (key[0] == 'rip' or insn.address == va):
                qualified.setdefault(key, set()).add((insn.address, f['start'], insn.mnemonic))
    calls = {}
    for target, want in INCOMING.items():
        rows = set(qualified.get(('direct', target), set()))
        for slot, t in slot_of.items():
            if t == target:
                rows |= {r for r in qualified.get(('rip', slot), set()) if r[2] in ('call', 'jmp')}
        got = sorted(rows)
        require([r[0] for r in got] == want, f'incoming census {target:#x}: {[hex(r[0]) for r in got]}')
        calls[hex(target)] = [{'site': hex(a), 'owner_fde': hex(o), 'mnemonic': m} for a, o, m in got]

    def users(va):
        return sorted({r[1] for r in qualified.get(('rip', va), set())})

    objects = {}
    for va, want in list(OBJECT_USERS.items()) + list(SLOT_USERS.items()):
        require(users(va) == want, f'RIP-relative users {va:#x}: {[hex(x) for x in users(va)]}')
        objects[hex(va)] = [hex(x) for x in users(va)]
    ips = sorted({o for n in IP_NAMES for o in users(LITERALS[n][0])})
    require(ips == IP_STRING_USERS, f'address-service string users: {[hex(x) for x in ips]}')
    del starts, by_start
    return {'calls': calls, 'rip_relative_users': objects, 'address_string_users': [hex(x) for x in ips],
            'limits': 'E8/E9 rel32 and RIP-relative call/jmp through RELATIVE slots, plus RIP-relative operand '
                      'users; each site must be a capstone instruction inside exactly one FDE that resolves to the '
                      'target. Register-indirect or vtable dispatch is not counted.'}


def relations(lay):
    """Operand-derived projections; not an emulation of the target."""
    _exact_dict(lay, "lay")
    field = {k: int(v['displacement'], 16) for k, v in lay.items() if 'displacement' in v}
    select = {'Sandbox': (field['config.sandbox_first'], 'copy of first'),
              'Testnet': (field['config.testnet_first'], field['config.second']),
              'Mainnet': (field['config.mainnet_first'], field['config.second'])}

    def configure(state, chain, role, config, addresses):
        if chain == 0:
            return state
        first_off, second_off = select[CHAINS[chain]]
        first = config.get(first_off)
        second = first if second_off == 'copy of first' else config.get(second_off)
        value = dict(state or default())
        value['is_production'] = True
        value['label'] = f'{role} chain={CHAINS[chain]} ips=[{addresses[0]} {addresses[1]}]'
        value['field_a'], value['field_b'] = first, second
        if value['crash_on_crit']:
            raise AssertionError(LITERALS['assertion'][1].decode())
        value['role_tag'] = role.encode().replace(b' ', b'_').decode()
        return value

    def default():
        return dict(label='N/A (non-production)', role_tag='', field_a=None, field_b=None,
                    is_production=False, crash_on_crit=False)

    config = {0xd0: 'd0', 0xb8: 'b8', 0xa0: 'a0'}
    cases = []
    for chain in range(4):
        got = configure(None, chain, 'hl node', config, ('203.0.113.7', '10.0.0.2'))
        cases.append({'chain': CHAINS[chain], 'result': got})
    try:
        configure(dict(default(), crash_on_crit=True), 3, 'r', config, ('a', 'b'))
        assertion = 'no panic'
    except AssertionError as error:
        assertion = str(error)
    local = configure(dict(default(), crash_on_crit=True), 0, 'r', config, ('a', 'b'))
    tags = {r: r.encode().replace(b' ', b'_').decode() for r in ('', ' ', 'a b', 'x' * 31 + ' ' * 9 + 'y', 'a\tb')}
    return {'selection': {k: [hex(v[0]), v[1] if isinstance(v[1], str) else hex(v[1])] for k, v in select.items()},
            'cases': cases, 'crash_on_crit_production': assertion, 'crash_on_crit_local': local,
            'role_tags': tags,
            'basis': 'Field offsets are the decoded displacements of the LAYOUT obligations; a changed operand '
                     'changes these projections.'}


# The 291 counterfactual controls leave unwind bytes unchanged. Cache only their
# parsed FDE input, with a bounded, content-sensitive in-process key. Target
# authentication, instruction obligations, relocations and exports stay fresh.
_FRAME_CACHE = {}


def frame_records(image):
    _exact_obj(image, "image")
    frame, = [section for section in image.sections if section['name'] == '.eh_frame']
    require(frame['type'] != 8, 'No .eh_frame contents')
    start, size = frame['offset'], frame['size']
    key = (frame['type'], frame['flags'], frame['address'], start, size,
           sha(image.data[start:start + size]))
    if key not in _FRAME_CACHE:
        _, rows = eh_frame_records(image.data, image.sections)
        if len(_FRAME_CACHE) >= 4:
            del _FRAME_CACHE[next(iter(_FRAME_CACHE))]
        _FRAME_CACHE[key] = tuple(rows)
    return _FRAME_CACHE[key]


def observe(data, *, body_hashes=True, exports=True):
    _exact_image_data(data, "data")
    _exact_bool(body_hashes, "body_hashes")
    _exact_bool(exports, "exports")
    image = Image(data)
    fdes = frame_records(image)
    bodies, starts = [], set()
    for name, (start, end, fde_va, digest) in BODIES.items():
        hit = [f for f in fdes if f['start'] == start]
        require(len(hit) == 1 and hit[0]['end'] == end and hit[0]['fde'] == fde_va, 'FDE binding: ' + name)
        raw = image.get(start, end - start)
        if body_hashes:
            require(sha(raw) == digest, 'body digest: ' + name)
        row = {'role': name, 'start': hex(start), 'end': hex(end), 'bytes': len(raw), 'sha256': sha(raw),
               'fde_record': hex(fde_va), 'cie_record': hex(hit[0]['cie']), 'file_offset': hex(image.off(start))}
        if exports:
            rows = export_rows(image, name, start, end)
            starts.update(a for a, _, _ in rows)
            row['instructions'] = len(rows)
            row['returns'] = [hex(a) for a, _, asm in rows if asm == 'ret']
        bodies.append(row)
    support = []
    for name, (begin, end, fs, fe, fde_va) in SUPPORT.items():
        hit = [f for f in fdes if f['start'] == fs]
        require(len(hit) == 1 and hit[0]['end'] == fe and hit[0]['fde'] == fde_va, 'FDE binding: ' + name)
        row = {'role': name, 'retained': [hex(begin), hex(end)], 'owning_fde': [hex(fs), hex(fe)]}
        if exports:
            rows = export_rows(image, name, begin, end)
            starts.update(a for a, _, _ in rows)
            row['instructions'] = len(rows)
        support.append(row)
    check_obligations(image, starts if exports else None)
    lay = layout()
    bound, imports, lits, tables = check_data(image)
    if exports:
        frame, = [s for s in image.sections if s['name'] == '.eh_frame']
        heads = re.findall(r'^([0-9a-f]+) .*FDE cie=([0-9a-f]+) pc=([0-9a-f]+)\.\.([0-9a-f]+)$',
                           (PACKET / 'fdes.readelf.txt').read_text(), re.MULTILINE)
        got = sorted(tuple(int(x, 16) for x in h) for h in heads)
        want = sorted([(v[2] - frame['address'], [f for f in fdes if f['start'] == v[0]][0]['cie'] - frame['address'],
                        v[0], v[1]) for v in BODIES.values()] +
                      [(v[4] - frame['address'], [f for f in fdes if f['start'] == v[2]][0]['cie'] - frame['address'],
                        v[2], v[3]) for v in SUPPORT.values()])
        require(got == want, 'readelf FDE headers')
    return {
        'schema': 1, 'target': 'artifacts/node/115/hl-node', 'target_sha256': sha(data),
        'coordinates': 'linked ELF VA; half-open ranges',
        'bodies': bodies, 'support_windows': support,
        'measured_bytes': sum(r['bytes'] for r in bodies),
        'measured_instructions': sum(r.get('instructions', 0) for r in bodies) if exports else None,
        'obligations': len(obligations()), 'layout': lay, 'relative_bindings': bound, 'imports': imports,
        'literals': lits, 'tables': tables,
        'incoming': incoming(image, fdes) if exports else None,
        'relations': relations(lay),
        'captured_code_executed_or_emulated': False,
    }


def build(data):
    _exact_image_data(data, "data")
    require(len(data) == SIZE and sha(data) == DIGEST, 'wrong node115 SHA-256 or size')
    return observe(data)


MUTATIONS = [  # (va, replacement bytes, what a wrong reading would be)
    (0x15444f0, bytes.fromhex('f0410fb04d40'), 'lock byte at object+0x40'),
    (0x1544516, bytes.fromhex('ba18010000'), 'value size 0x118 (the node94 size)'),
    (0x154452e, bytes.fromhex('41c685e001000000'), 'is_production stored as 0'),
    (0x15445c0, bytes.fromhex('4d8dbd58010000'), 'first field into value+0x108'),
    (0x15445f7, bytes.fromhex('4983c610'), 'second field read from record+0x10'),
    (0x15448ae, bytes.fromhex('410fb685e0010000'), 'assertion reads is_production twice'),
    (0x15448cc, bytes.fromhex('be3c000000'), 'assertion message length 0x3c'),
    (0x15447c2, bytes.fromhex('be2d000000'), 'spaces mapped to "-"'),
    (0x15447d5, bytes.fromhex('4080ff09'), 'tabs instead of spaces'),
    (0x1544860, bytes.fromhex('49896d68'), 'role tag capacity from rbp'),
    (0x1544536, bytes.fromhex('4d8b6638'), 'role read from record+0x38'),
    (0x150ad67, bytes.fromhex('49399fb8000000'), 'Sandbox reads +0xb8'),
    (0x150ad92, bytes.fromhex('49399fa0000000'), 'Testnet reads +0xa0 first'),
    (0x150af2f, bytes.fromhex('49399c24b8000000'), 'second field from +0xb8'),
    (0x150b070, bytes.fromhex('4c89e6'), 'Sandbox second copied from the configuration, not the clone'),
    (0x150b0c0, bytes.fromhex('4889442468'), '&role at record+0x38'),
    (0x150b104, bytes.fromhex('488d3db54dfe04'), 'a different lazy-mutex object'),
    (0x14c2c01, bytes.fromhex('4c897c2450'), 'record+0x50 = object+0x18'),
    (0x14c2b81, bytes.fromhex('7553'), 'closure runs when the state check is nonzero'),
    (0x1778c7d, bytes.fromhex('ba04000000'), 'Local printed with length 4'),
    (0x154c66e, bytes.fromhex('e85d7dffff'), 'wrapper calls a neighbour of the payload'),
    (0x150c122, bytes.fromhex('48898308010000'), 'default None only at +0x108'),
]


def controls(data):
    _exact_image_data(data, "data")
    image = Image(data)
    relocs = image.relocs()
    cases = [(image.off(va), new, label) for va, new, label in MUTATIONS]
    for name, r in obligations().items():
        end = int(r['end'], 16)
        cases.append((image.off(end - 1), bytes([image.get(end - 1, 1)[0] ^ 1]), 'flip last byte of ' + name))
    for slot in SLOTS:
        off = relocs[slot][2] + 16
        cases.append((off, bytes([data[off] ^ 1]), f'RELATIVE addend {slot:#x}'))
    for name, (va, want) in LITERALS.items():
        cases.append((image.off(va), bytes([want[0] ^ 1]), 'literal ' + name))
    for name, (base, want) in TABLES.items():
        cases.append((image.off(base + 4 * (len(want) - 1)), bytes([image.get(base + 4 * (len(want) - 1), 1)[0] ^ 4]),
                      'table ' + name))
    rejected = []
    for off, new, label in cases:
        changed = bytearray(data)
        changed[off:off + len(new)] = new
        require(bytes(changed) != data, 'no-op control: ' + label)
        try:
            observe(bytes(changed), body_hashes=False, exports=False)
        except ValueError as error:
            rejected.append({'control': label, 'file_offset': hex(off), 'bytes': new.hex(), 'rejection': str(error)})
        else:
            raise ValueError('corruption survived: ' + label)
    return {'whole_image_body_and_export_guards_bypassed': True, 'semantic_mutations': len(MUTATIONS),
            'rejected': rejected, 'survived': []}


def encoded(value):
    _exact_result(value, "value")
    return json.dumps(value, indent=2, sort_keys=True) + '\n'


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('--write', action='store_true')
    p.add_argument('--controls', action='store_true')
    a = p.parse_args(argv)
    data = TARGET.read_bytes()
    outputs = {'records.json': build(data)}
    if a.controls:
        outputs['controls.json'] = controls(data)
    for name, value in outputs.items():
        if a.write:
            (PACKET / name).write_text(encoded(value))
        else:
            require((PACKET / name).read_text() == encoded(value), 'regeneration mismatch: ' + name)
    r = outputs['records.json']
    print(f"PASS: {len(r['bodies'])} complete FDEs / {r['measured_bytes']} bytes / "
          f"{r['measured_instructions']} instructions; {r['obligations']} obligations")
    if a.controls:
        print(f"PASS: {len(outputs['controls.json']['rejected'])} corruption controls rejected")
    return 0


if __name__ == '__main__':
    sys.exit(main())
