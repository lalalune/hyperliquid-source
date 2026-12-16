#!/usr/bin/env python3
"""Validate an independent Rust projection of the established node115 scalar cut.

Only newly authored Rust is executed. Target expectations use the accepted
split-limb equations and authenticated instruction operands, not target calls.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import wire_qty_normal_form as native

ROOT = Path(__file__).resolve().parents[1]
COMPONENT = ROOT / 'src/node115-quantity-preparation'
PACKET = ROOT / 'research/work-items/RE-004-node115-quantity-preparation-rust'
FIXTURE = COMPONENT / 'target-vectors.tsv'
SOURCE = COMPONENT / 'lib.rs'
CRATE = 'node115_quantity_preparation'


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
    _exact_path(COMPONENT, "component")
    _exact_str(CRATE, "crate")
    _exact_str(DRIVER, "driver")
    _exact_path(FIXTURE, "fixture")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_path(SOURCE, "source")

def need(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def digest(raw):
    _exact_image_data(raw, "raw")
    return hashlib.sha256(raw).hexdigest()


def cases():
    values = set(range(1001)) | {(1 << 63)-1, (1 << 63)-2}
    for edge in [1 << bit for bit in range(64)] + [10**n for n in range(19)]:
        values.update(n for n in range(edge-2, edge+3) if 0 <= n < 1 << 63)
    # Every exit scale, limb carry, maximal admitted multiple and eight-step cap.
    for zeros in range(10):
        unit = 10**zeros
        for coefficient in (1, 7, 9, 11, (1 << 32)-1, 1 << 32,
                            (1 << 32)+1, ((1 << 63)-1)//unit):
            n = coefficient*unit
            values.update(x for x in (n-1, n, n+1) if 0 <= x < 1 << 63)
    state = 0xb576a092e0341df7
    for _ in range(1024):
        state = (state*6364136223846793005+1442695040888963407) & native.U64
        values.add(state >> 1)
    return sorted(values)


def row(n, coefficient, scale):
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    _exact_int(coefficient, "coefficient", 1 << 512, -(1 << 512))
    _exact_int(scale, "scale", 1 << 512, -(1 << 512))
    words = (scale << 16, 0, coefficient & native.U32, coefficient >> 32)
    return '\t'.join(map(str, (n, coefficient, scale, *words)))+'\n'


def oracle(binary=native.TARGET):
    _exact_path_or_text(binary, "binary")
    _exact_tables()
    data = Path(binary).read_bytes()
    need(len(data) == 105896032 and digest(data) == native.SHA,
         'pinned node115 identity mismatch')
    record = native.analyze(data)
    need(record == json.loads((native.PACKET/'records.json').read_text()),
         'accepted static records differ')
    parameters = native.parameters(data)
    lines = []
    for n in cases():
        coefficient, scale = native.limb_relation(n, parameters)
        # Independent decimal-string specification, not a second divide loop.
        text = str(n)
        removed = 0 if n == 0 else min(8, len(text)-len(text.rstrip('0')))
        reference = (0, 0) if n == 0 else (int(text[:len(text)-removed]), 8-removed)
        need((coefficient, scale) == reference, 'native equations disagree with decimal specification')
        lines.append(row(n, coefficient, scale))
    fixture = ''.join(lines).encode('ascii')
    inputs = ''.join(f'{n}\n' for n in cases()).encode('ascii')
    # Inputs outside the proven native normal-return cut are own-API refusals.
    policy = ''.join(f'{n}\n' for n in ((1 << 63), (1 << 63)+1, native.U64)).encode('ascii')
    return {'fixture': fixture, 'inputs': inputs, 'policy_inputs': policy,
            'parameters': parameters, 'record': record,
            'count': len(lines), 'fixture_sha256': digest(fixture)}


def target_controls(binary=native.TARGET):
    _exact_path_or_text(binary, "binary")
    _exact_tables()
    data = Path(binary).read_bytes()
    need(len(data) == 105896032 and digest(data) == native.SHA,
         'pinned node115 identity mismatch')
    params = native.parameters(data)
    results = []
    for name, address, replacement, witness in (
        ('inverse-five', 0x41c5861, 0xce, 5),
        ('low-reciprocal', 0x41c5858, 0, 10)):
        changed = bytearray(data)
        offset, _ = native.read(data, address, 1)
        changed[offset] = replacement
        observed = native.limb_relation(witness, native.parameters(changed))
        expected = native.limb_relation(witness, params)
        need(observed != expected, 'actual operand mutation lacks a semantic witness')
        try:
            native.analyze(changed)
        except ValueError as error:
            reason = str(error)
        else:
            raise ValueError('actual operand mutation was accepted')
        results.append({'name': name, 'address': hex(address), 'input': witness,
                        'expected': expected, 'mutated_relation': observed,
                        'rejected': reason, 'captured_program_executed': False})
    return results


DRIVER = '''extern crate node115_quantity_preparation;
use node115_quantity_preparation::prepare_quantity;
use std::io::{self, Write};
fn main() {
    let input = std::fs::read_to_string(std::env::args().nth(1).expect("input file"))
        .expect("read input-only corpus");
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in input.lines() {
        let n: u64 = line.parse().expect("u64 input");
        match prepare_quantity(n) {
            Ok(p) => {
                let w = p.prepared_words();
                writeln!(output, "{}\\t{}\\t{}\\t{}\\t{}\\t{}\\t{}",
                    n, p.coefficient, p.scale, w[0], w[1], w[2], w[3]).unwrap();
            }
            Err(_) => writeln!(output, "{}\\tunsupported", n).unwrap(),
        }
    }
}
'''


def build(binary, rustc, output, controls=False):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(rustc, "rustc")
    _exact_path_or_text(output, "output")
    _exact_bool(controls, "controls")
    _exact_tables()
    output = Path(output).absolute()
    need(not output.exists(), 'output directory must be new')
    expected = oracle(binary)
    need(FIXTURE.read_bytes() == expected['fixture'], 'frozen fixture differs')
    rustc = Path(rustc).absolute()
    version = subprocess.check_output([str(rustc), '-vV'], text=True)
    need(version.startswith('rustc 1.94.1 '), 'repository research compiler must be Rust 1.94.1')
    linker = os.environ.get('RECONSTRUCTION_LINKER') or shutil.which('cc')
    need(linker is not None, 'host linker driver required')
    paths = (SOURCE, FIXTURE, Path(__file__), rustc, Path(linker))
    before = [digest(path.read_bytes()) for path in paths]
    output.mkdir(parents=True)
    (output/'inputs.txt').write_bytes(expected['inputs'])
    (output/'policy-inputs.txt').write_bytes(expected['policy_inputs'])
    (output/'driver.rs').write_text(DRIVER)
    (output/'expected.tsv').write_bytes(expected['fixture'])
    calls = []

    def execute(label, args, fail=False):
        process = subprocess.run(list(map(str, args)), cwd=ROOT, capture_output=True,
                                 stdin=subprocess.DEVNULL)
        for kind, raw in [('stdout', process.stdout), ('stderr', process.stderr)]:
            (output/(label+'.'+kind)).write_bytes(raw)
        calls.append({'label': label, 'exit': process.returncode,
                      'argv': [str(a).replace(str(output), '$OUTPUT').replace(str(ROOT), '$REPO')
                               .replace(str(rustc), '$RUSTC').replace(linker, '$LINKER') for a in args],
                      'stdout_sha256': digest(process.stdout),
                      'stderr_sha256': digest(process.stderr)})
        need(process.returncode != 0 if fail else process.returncode == 0,
             label+' unexpected exit; raw logs retained')
        return process.stdout

    def compile_and_compare(name, source, opt):
        folder = output/name
        folder.mkdir()
        library = folder/('lib'+CRATE+'.rlib')
        flags = ['--edition=2021', '-D', 'warnings', '-C', f'opt-level={opt}',
                 '-C', 'overflow-checks=on', '-C', 'codegen-units=1',
                 '-C', 'linker='+linker, '--remap-path-prefix', str(ROOT)+'=/reconstruction']
        execute(name+'-library', [rustc, '--crate-name', CRATE, '--crate-type=rlib',
                                source, '-o', library, *flags])
        driver = folder/'driver'
        execute(name+'-link', [rustc, output/'driver.rs', '--extern', CRATE+'='+str(library),
                             '-o', driver, *flags])
        actual = execute(name+'-run', [driver, output/'inputs.txt'])
        policy = execute(name+'-policy', [driver, output/'policy-inputs.txt'])
        need(policy == b''.join(line+b'\tunsupported\n' for line in expected['policy_inputs'].splitlines()),
             'own API refusal differs')
        return {'name': name, 'opt_level': opt, 'library_sha256': digest(library.read_bytes()),
                'actual_sha256': digest(actual), 'matches': actual == expected['fixture'],
                'mismatches': sum(a != b for a, b in zip(actual.splitlines(), expected['fixture'].splitlines())),
                'output_lines': len(actual.splitlines())}, flags, folder

    profiles = []
    for name, opt in [('debug', 0), ('optimized', 3)]:
        result, flags, folder = compile_and_compare(name, SOURCE, opt)
        need(result['matches'], name+' disagrees with authenticated split-limb equations')
        unit = folder/'tests'
        execute(name+'-test-build', [rustc, '--crate-name', CRATE, '--test', SOURCE, '-o', unit, *flags])
        actual = execute(name+'-tests', [unit])
        need(b'2 passed; 0 failed' in actual, 'both ordinary Rust tests must run')
        profiles.append(result)
    # Same source, same optimized recipe, distinct output directories.
    repeat, _, _ = compile_and_compare('optimized-repeat', SOURCE, 3)
    need(repeat['library_sha256'] == profiles[1]['library_sha256'], 'own library is not reproducible')
    mutants = []
    if controls:
        source = SOURCE.read_text()
        for name, old, new in [
            ('zero-scale', 'scale: 0,', 'scale: 8,'),
            ('seven-place-cap', 'let mut scale = 8;', 'let mut scale = 7;'),
            ('low-word-truncation', 'self.coefficient as u32', '(self.coefficient as u16) as u32')]:
            need(source.count(old) == 1, 'ambiguous Rust mutation site')
            folder = output/('source-'+name)
            folder.mkdir()
            path = folder/'lib.rs'
            path.write_text(source.replace(old, new))
            (folder/'target-vectors.tsv').write_bytes(expected['fixture'])
            result, flags, built = compile_and_compare('mutant-'+name, path, 0)
            need(not result['matches'] and result['mismatches'] > 0 and result['output_lines'] == expected['count'],
                 'compiled Rust mutant escaped value comparator')
            unit = built/'tests'
            execute(name+'-test-build', [rustc, '--crate-name', CRATE, '--test', path, '-o', unit, *flags])
            execute(name+'-tests', [unit], fail=True)
            mutants.append(result)
    need(before == [digest(path.read_bytes()) for path in paths], 'source/compiler/linker changed')
    data = Path(binary).read_bytes()
    need(digest(data) == native.SHA, 'target changed during comparison')
    result = {'status': 'PASS', 'target_sha256': native.SHA, 'compiler': version,
              'host_linker_version': subprocess.check_output([linker, '--version'], text=True),
              'sdkroot': os.environ.get('SDKROOT'),
              'source_compiler_linker_sha256': before, 'case_count': expected['count'],
              'expected_sha256': expected['fixture_sha256'], 'profiles': profiles,
              'own_optimized_library_raw_reproducible': True, 'rust_mutants': mutants,
              'target_controls': target_controls(binary) if controls else [], 'commands': calls,
              'captured_program_executed_or_emulated': False,
              'limits': 'Pure scalar/observed-word projection only; no original type, ABI, formatter, runtime or byte equivalence.'}
    (output/'RESULT.json').write_text(json.dumps(result, indent=2)+'\n')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=native.TARGET)
    parser.add_argument('--rustc', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    try:
        result = build(args.binary, args.rustc, args.output, args.controls)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, str(error)+'\n')
    print(json.dumps({'status': result['status'], 'cases_per_profile': result['case_count']}))
