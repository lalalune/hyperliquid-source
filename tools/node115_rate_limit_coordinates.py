"""Static, digest-bound RE-001 source-Location coordinates; never runs the target.

New independently authored tooling. Captured bytes retain their upstream rights.
An unwind range is not a recovered function identity or a semantic proof.
"""
from pathlib import Path
import argparse
import hashlib
import json
import re
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032
SOURCE = b'net_utils/src/rate_limiter.rs'
LOCATION = 0x64b6f68
STARTS = (0x59db700, 0x59db990)
LENGTH = 653
REFS = (0x59db91d, 0x59dbbad)
LEAS = ('488d3544b6ad00', '488d35b4b3ad00')
CALLEE = 0x57d32a0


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
        if not -(1 << 63) <= value <= (1 << 64):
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



def _exact_tables():
    _exact_int(CALLEE, "callee", 1 << 64, -(1 << 63))
    _exact_str(DIGEST, "digest")
    _exact_tuple(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(LENGTH, "length", 1 << 64, -(1 << 63))
    _exact_int(LOCATION, "location", 1 << 64, -(1 << 63))
    _exact_tuple(REFS, "refs")
    _exact_pinned(REFS, "refs")
    _exact_path(ROOT, "root")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_bytes(SOURCE, "source")
    _exact_tuple(STARTS, "starts")
    _exact_pinned(STARTS, "starts")
    _exact_path(TARGET, "target")

def require(condition, message):
    if type(condition) not in (bool, int):
        raise ValueError("condition must be an exact bool or int")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def authenticate(data):
    _exact_image_data(data)
    _exact_tables()
    require(len(data) == SIZE, 'target size')
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'target digest')


class Elf:
    def __init__(self, data):
        self.data = data
        require(data[:6] == b'\x7fELF\x02\x01', 'ELF64 little-endian')
        e = self.unpack('<16sHHIQQQIHHHHHH', 0)
        require(e[2] == 62 and e[9] == 56 and e[11] == 64, 'ELF layout')
        self.loads = [self.unpack('<IIQQQQQQ', e[5] + i * 56)
                      for i in range(e[10])]
        self.loads = [s for s in self.loads if s[0] == 1]
        sections = [self.unpack('<IIQQQQIIQQ', e[6] + i * 64)
                    for i in range(e[12])]
        require(e[13] < len(sections), 'section name table')
        s = sections[e[13]]
        names = self.bytes(s[4], s[5])
        self.sections = {}
        for s in sections:
            require(s[0] < len(names), 'section name index')
            name = names[s[0]:].split(b'\0', 1)[0].decode('ascii')
            require(name not in self.sections, 'duplicate section')
            self.sections[name] = s

    def bytes(self, offset, size):
        require(0 <= offset <= len(self.data) and 0 <= size <= len(self.data) - offset,
                'file range')
        return self.data[offset:offset + size]

    def unpack(self, fmt, offset):
        return struct.unpack(fmt, self.bytes(offset, struct.calcsize(fmt)))

    def offset(self, va, size=1):
        matches = [s for s in self.loads
                   if s[3] <= va and size <= s[5] - (va - s[3])]
        require(len(matches) == 1, 'unique file-backed VA')
        s = matches[0]
        return va - s[3] + s[2]

    def relocations(self):
        s = self.sections['.rela.dyn']
        require(s[9] == 24 and s[5] % 24 == 0, 'RELA layout')
        return [(at, *self.unpack('<QQq', at))
                for at in range(s[4], s[4] + s[5], 24)]


def check_location(elf, relocations):
    _exact_image(elf)
    _exact_list(relocations, "relocations")
    for _rel in relocations:
        _exact_value(_rel, "relocation")
    records = [r for r in relocations if r[1] == LOCATION]
    require(len(records) == 1, 'unique Location relocation')
    at, dest, info, addend = records[0]
    require(info == 8, 'R_X86_64_RELATIVE and symbol zero')
    path_offset = elf.offset(addend, len(SOURCE))
    require(elf.bytes(path_offset, len(SOURCE)) == SOURCE, 'source path')
    loc_offset = elf.offset(dest, 24)
    raw = elf.bytes(loc_offset, 24)
    pointer, length, line, column = struct.unpack('<QQII', raw)
    require((length, line, column) == (len(SOURCE), 131, 20), 'Location fields')
    return {'va': hex(dest), 'file_offset': hex(loc_offset), 'raw': raw.hex(),
            'stored_pointer': hex(pointer), 'relocation_file_offset': hex(at),
            'relocation_raw': elf.bytes(at, 24).hex(), 'info': info,
            'path_va': hex(addend), 'path_file_offset': hex(path_offset),
            'path': SOURCE.decode(), 'length': length, 'line': line, 'column': column}


def check_frames(frames):
    _exact_str(frames, "frames")
    rows = [(m[0], int(m[1], 16), int(m[2], 16))
            for m in re.finditer(r'^.* FDE .*?pc=([0-9a-f]+)\.\.([0-9a-f]+).*$',
                                 frames, re.M)]
    selected = []
    for lo, ref in zip(STARTS, REFS):
        matches = [r for r in rows if r[1] <= ref < r[2]]
        require(len(matches) == 1, 'unique containing FDE')
        require(matches[0][1:] == (lo, lo + LENGTH), 'exact FDE extent')
        selected.append(matches[0][0])
    return selected


def check_native(elf, index, disassembly):
    _exact_image(elf)
    _exact_int(index, "index", 1 << 128, -(1 << 128))
    _exact_str(disassembly, "disassembly")
    lo, ref = STARTS[index], REFS[index]
    offset = elf.offset(ref, 12)
    raw = elf.bytes(offset, 12)
    require(raw[:7].hex() == LEAS[index], 'LEA bytes')
    require(ref + 7 + struct.unpack('<i', raw[3:7])[0] == LOCATION, 'LEA destination')
    require(raw[7] == 0xe8, 'direct call opcode')
    require(ref + 12 + struct.unpack('<i', raw[8:12])[0] == CALLEE, 'direct call target')
    for va, instruction, mnemonic in ((ref, raw[:7], 'lea'), (ref + 7, raw[7:], 'call')):
        lines = re.findall(r'^\s*' + format(va, 'x') + r':\s+((?:[0-9a-f]{2} )+)\s*(.*)$',
                           disassembly, re.M)
        require(len(lines) == 1, 'unique native instruction boundary')
        rendered, text = lines[0]
        require(bytes.fromhex(rendered) == instruction and text.startswith(mnemonic),
                'native decode bytes and mnemonic')
    return {'start_va': hex(lo), 'end_va': hex(lo + LENGTH), 'extent_bytes': LENGTH,
            'body_sha256': hashlib.sha256(elf.bytes(elf.offset(lo, LENGTH), LENGTH)).hexdigest(),
            'reference_va': hex(ref), 'reference_file_offset': hex(offset),
            'lea_and_call_bytes': raw.hex(), 'direct_call_target': hex(CALLEE)}


def run(target=TARGET):
    _exact_path_or_text(target, "target")
    _exact_tables()
    data = Path(target).read_bytes()
    authenticate(data)
    elf = Elf(data)
    location = check_location(elf, elf.relocations())
    frames = subprocess.check_output(['readelf', '--debug-dump=frames', str(target)],
                                     text=True, timeout=90)
    frame_rows = check_frames(frames)
    native, regions = {}, []
    for i, lo in enumerate(STARTS):
        text = subprocess.check_output(['objdump', '-d', '-Mintel', f'--start-address={lo}',
                                        f'--stop-address={lo + LENGTH}', str(target)],
                                       text=True, timeout=30)
        # Remove only the input-path banner, retaining original native lines.
        text = '\n'.join(line for line in text.splitlines()
                         if not line.endswith('file format elf64-x86-64')) + '\n'
        native[f'native-{lo:x}.txt'] = text
        regions.append(check_native(elf, i, text))
    result = {'target_sha256': DIGEST, 'target_size': SIZE, 'location': location,
              'fde_rows': frame_rows, 'regions': regions,
              'counts': {'source_locations': 1, 'native_references': 2, 'unwind_extents': 2},
              'limits': 'Selected references only, not all xrefs; FDEs are unwind extents, not semantic function identities. Shared callee contract, algorithm, source ownership, caller closure and runtime behavior unresolved. No target execution or progress gate.'}
    return result, native


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=TARGET)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    result, native = run(args.target)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'proof.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    for name, text in native.items():
        (args.out / name).write_text(text)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
