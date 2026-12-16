'''Re-derive the node #115 FDE-band census from the pinned target.

The checker runs readelf and objdump against artifacts/node/115/hl-node and
re-derives every recorded FDE entry and end, body SHA-256 and native
instruction count from the target bytes. It rejects saved records, frame
lines, window excerpts or manifest entries that do not match, and never
executes or copies the target binary.
'''
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
PACKET = ROOT / 'research' / 'work-items' / 'RE-001-node115-fde-band3a-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
PACKET_NAME = 'RE-001-node115-fde-band3a-census'
BAND_START = 0x3a00000
BAND_END = 0x3a40000
REQUIRED = (
    'README.md',
    'evidence.json',
    'frames.txt',
    'window.txt',
    'MANIFEST.sha256',
)
HEX = '0123456789abcdefABCDEF'
DIGITS = '0123456789abcdef'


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
    _exact_int(BAND_END, "band end", 1 << 512, -(1 << 512))
    _exact_int(BAND_START, "band start", 1 << 512, -(1 << 512))
    _exact_str(DIGITS, "digits")
    _exact_str(HEX, "hex")
    _exact_path(PACKET, "packet")
    _exact_str(PACKET_NAME, "packet name")
    _exact_tuple(REQUIRED, "required")
    _exact_pinned(REQUIRED, "required")
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def run(command):
    if type(command) not in (list, tuple):
        raise ValueError("command must be an exact list or tuple")
    process = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if process.returncode != 0:
        raise AssertionError('command failed: %s: %s' % (' '.join(command), process.stderr.strip()))
    return process.stdout


def digest(path):
    _exact_path_or_text(path, "path")
    result = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            result.update(chunk)
    return result.hexdigest()


def text_section(target):
    _exact_path_or_text(target, "target")
    output = run(['readelf', '--wide', '--section-headers', str(target)])
    for line in output.splitlines():
        parts = line.split()
        if '.text' in parts:
            index = parts.index('.text')
            return int(parts[index + 2], 16), int(parts[index + 3], 16), int(parts[index + 4], 16)
    raise AssertionError('missing .text section')


def band_frames(target):
    _exact_path_or_text(target, "target")
    output = run(['readelf', '--wide', '--debug-dump=frames', str(target)])
    rows = []
    for line in output.splitlines():
        if 'FDE cie=' not in line:
            continue
        marker = line.find('pc=')
        if marker < 0:
            raise AssertionError('FDE line without pc')
        token = line[marker + 3:].split()[0]
        start_text, separator, end_text = token.partition('..')
        if not separator:
            raise AssertionError('malformed FDE range')
        start = int(start_text, 16)
        end = int(end_text, 16)
        if BAND_START <= start < BAND_END:
            if end <= start:
                raise AssertionError('empty FDE range')
            rows.append((start, end, line.rstrip()))
    if not rows:
        raise AssertionError('no FDEs start in the band')
    rows.sort()
    starts = [row[0] for row in rows]
    if len(set(starts)) != len(starts):
        raise AssertionError('duplicate FDE start in the band')
    return rows


def check_band(rows, address, size):
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    if not rows:
        raise AssertionError('no FDEs start in the band')
    previous_start = None
    previous_end = None
    for start, end, unused in rows:
        if start < address or end > address + size:
            raise AssertionError('FDE outside .text: %x..%x' % (start, end))
        if not BAND_START <= start < BAND_END:
            raise AssertionError('FDE start outside the band: %x' % start)
        if end <= start:
            raise AssertionError('empty FDE range: %x..%x' % (start, end))
        if previous_start is not None:
            if start == previous_start:
                raise AssertionError('duplicate FDE start: %x' % start)
            if start < previous_start:
                raise AssertionError('FDE starts are not increasing: %x after %x' % (start, previous_start))
            if start < previous_end:
                raise AssertionError('overlapping FDE range: %x < %x' % (start, previous_end))
        previous_start = start
        previous_end = end
    return True


def instruction_count(target, start, end):
    _exact_path_or_text(target, "target")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    output = run(['objdump', '-d', '--start-address=0x%x' % start, '--stop-address=0x%x' % end, str(target)])
    total = 0
    for line in output.splitlines():
        left, separator, rest = line.strip().partition(':')
        columns = rest.split('\t')
        # Long instruction encodings wrap their remaining bytes onto an
        # address-prefixed continuation line with no assembly column.
        if (separator and left and all(char in HEX for char in left)
                and len(columns) >= 3 and columns[2].strip()):
            total += 1
    if total == 0:
        raise AssertionError('no instructions for %x..%x' % (start, end))
    return total


def build_records(target, address, offset, size, rows):
    _exact_path_or_text(target, "target")
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    result = []
    with target.open('rb') as handle:
        for start, end, unused in rows:
            if start < address or end > address + size:
                raise AssertionError('FDE outside .text: %x..%x' % (start, end))
            handle.seek(offset + start - address)
            body = handle.read(end - start)
            if len(body) != end - start:
                raise AssertionError('short body for %x..%x' % (start, end))
            result.append([hex(start), hex(end), len(body), hashlib.sha256(body).hexdigest(), instruction_count(target, start, end)])
    return result


def validate(actual, evidence):
    if type(actual) not in (list, tuple):
        raise ValueError("actual must be an exact list or tuple")
    _exact_dict(evidence, "evidence")
    assert evidence['target_sha256'] == TARGET_SHA256, 'evidence target digest mismatch'
    assert evidence['target_size'] == TARGET_SIZE, 'evidence target size mismatch'
    assert evidence['packet'] == PACKET_NAME, 'evidence packet name mismatch'
    assert int(evidence['band']['start'], 16) == BAND_START, 'evidence band start mismatch'
    assert int(evidence['band']['end'], 16) == BAND_END, 'evidence band end mismatch'
    assert evidence['fde_count'] == len(actual), 'fde count mismatch'
    claimed = sorted(evidence['fdes'], key=lambda item: int(item[0], 16))
    assert len(claimed) == len(actual), 'fde record count mismatch'
    for saved in claimed:
        assert len(saved) == 5, 'fde record width mismatch: %r' % (saved,)
        assert int(saved[1], 16) - int(saved[0], 16) == saved[2], 'fde byte length mismatch: %r' % (saved,)
        assert isinstance(saved[4], int) and saved[4] > 0, 'fde instruction count mismatch: %r' % (saved,)
        assert len(saved[3]) == 64 and all(char in DIGITS for char in saved[3]), 'fde digest shape mismatch: %r' % (saved,)
    for derived, saved in zip(actual, claimed):
        assert derived == saved, 'fde record mismatch: %r != %r' % (derived, saved)
    return True


def validate_frames(saved, rows):
    _exact_str(saved, "saved")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    lines = [line.rstrip() for line in saved.splitlines() if line.strip()]
    expected = [line for start, end, line in rows]
    assert lines == expected, 'frames excerpt does not match the target FDE lines'
    return True


def prologue_bytes(target, offset, address, start, count):
    _exact_path_or_text(target, "target")
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    if start < address:
        raise AssertionError('start before .text: %x' % start)
    with target.open('rb') as handle:
        handle.seek(offset + start - address)
        body = handle.read(count)
    if len(body) != count:
        raise AssertionError('short prologue for %x' % start)
    return ['%02x' % byte for byte in body]


def validate_window(saved, smallest):
    _exact_str(saved, "saved")
    if type(smallest) not in (list, tuple):
        raise ValueError("smallest must be an exact list or tuple")
    start = int(smallest[0], 16)
    text = saved.lower()
    assert ('%x' % start) in text, 'window does not name %s' % smallest[0]
    address, offset, size = text_section(TARGET)
    expected = prologue_bytes(TARGET, offset, address, start, 6)
    token = '%x:' % start
    for line in saved.splitlines():
        stripped = line.strip()
        if not stripped.startswith(token):
            continue
        parts = stripped.split('\t')
        if len(parts) < 2:
            continue
        bytes_tokens = [item.lower() for item in parts[1].split() if len(item) == 2 and all(char in DIGITS for char in item.lower())]
        if not bytes_tokens:
            continue
        width = min(len(bytes_tokens), len(expected))
        if bytes_tokens[:width] == expected[:width]:
            return True
    raise AssertionError('window prologue bytes do not match the target for %s' % smallest[0])


def check_manifest(packet):
    _exact_path_or_text(packet, "packet")
    manifest = (packet / 'MANIFEST.sha256').read_text(encoding='utf-8')
    listed = {}
    for line in manifest.splitlines():
        if not line.strip():
            continue
        value, separator, name = line.partition('  ')
        if not separator or len(value) != 64 or not name:
            raise AssertionError('malformed manifest line: %r' % line)
        listed[name] = value
    present = sorted(
        path.relative_to(packet).as_posix()
        for path in packet.rglob('*')
        if path.is_file() and path.name != 'MANIFEST.sha256'
    )
    if present != sorted(listed):
        raise AssertionError('manifest names %r != present files %r' % (sorted(listed), present))
    for name, value in listed.items():
        actual = digest(packet / name)
        if actual != value:
            raise AssertionError('manifest digest mismatch for %s: %s != %s' % (name, actual, value))


def verify(packet=None, target=None):
    if packet is not None:
        _exact_path_or_text(packet, "packet")
    if target is not None:
        _exact_path_or_text(target, "target")
    _exact_tables()
    packet = Path(packet) if packet else PACKET
    target = Path(target) if target else TARGET
    assert target.is_file(), 'missing pinned target'
    assert target.stat().st_size == TARGET_SIZE, 'target size mismatch'
    assert digest(target) == TARGET_SHA256, 'target digest mismatch'
    assert packet.is_dir(), 'missing packet'
    for name in REQUIRED:
        assert (packet / name).is_file(), 'missing packet file: %s' % name
    address, offset, size = text_section(target)
    rows = band_frames(target)
    check_band(rows, address, size)
    actual = build_records(target, address, offset, size, rows)
    evidence = json.loads((packet / 'evidence.json').read_text(encoding='utf-8'))
    validate(actual, evidence)
    validate_frames((packet / 'frames.txt').read_text(encoding='utf-8'), rows)
    smallest = min(actual, key=lambda item: item[2])
    validate_window((packet / 'window.txt').read_text(encoding='utf-8'), smallest)
    check_manifest(packet)
    return actual


def main():
    _exact_tables()
    parser = argparse.ArgumentParser()
    parser.add_argument('--packet')
    parser.add_argument('--target')
    arguments = parser.parse_args()
    actual = verify(arguments.packet, arguments.target)
    print('ok fdes=%d first=%s..%s' % (len(actual), actual[0][0], actual[0][1]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
