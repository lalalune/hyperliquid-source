#!/usr/bin/env python3
'''Compare the independently compiled u32 probe with static Node #115 evidence.'''
from pathlib import Path
import argparse
import hashlib
import itertools
import json
import subprocess
import tempfile

import evm_amount_scale as engine
from numeric_selector115_rust import NoExternalMemory
import u32_varint_reader_static as native
from fde_extents import eh_frame_records
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parents[1]


class ReaderMachine(engine.Machine):
    def i_jle(self, operands):
        if type(operands) not in (list, tuple):
            raise ValueError("operands must be an exact list or tuple")
        if self.flag('zf') or self.flag('sf') != self.flag('of'):
            self.i_jmp(operands)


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
    _exact_int(CS_ARCH_X86, "cs arch x86", 1 << 512, -(1 << 512))
    _exact_int(CS_MODE_64, "cs mode 64", 1 << 512, -(1 << 512))
    _exact_int(MAX, "max", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_str(TARGET, "target")

def own_machine(path):
    _exact_path_or_text(path, "path")
    data = Path(path).read_bytes()
    if len(data) < 64:
        raise ValueError('Truncated own Rust object')
    if data[:6] != b'\x7fELF\x02\x01' or int.from_bytes(data[16:18], 'little') != 1 or int.from_bytes(data[18:20], 'little') != 62:
        raise ValueError('Expected our Linux x86-64 relocatable Rust object')
    image = engine.Image(data)
    if any((name.startswith(('.rela.text', '.rel.text')) for name in image.sec)):
        raise ValueError('External code relocations are not supported')
    text = [(name, section) for name, section in image.sec.items() if name == '.text.node115_u32_reader_probe' and section[2]]
    if len(text) != 1 or text[0][0] != '.text.node115_u32_reader_probe':
        raise ValueError('Exactly one known Rust scalar section required')
    _, (_, offset, size) = text[0]
    body = data[offset:offset + size]
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_IMM, CS_OP_MEM
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    instructions = list(cs.disasm(body, 1048576))
    rows = []
    if sum((i.size for i in instructions)) != len(body):
        raise ValueError('Incomplete own-object decoding')
    for ins in instructions:
        operands = []
        for op in ins.operands:
            if op.type == CS_OP_REG:
                register, width = engine.REGS[ins.reg_name(op.reg)]
                operands.append(('r', register, width))
            elif op.type == CS_OP_IMM:
                operands.append(('i', op.imm))
            elif op.type == CS_OP_MEM:
                if ins.reg_name(op.mem.base) == 'rip':
                    raise ValueError('External data reference')
                base = engine.REGS[ins.reg_name(op.mem.base)][0] if op.mem.base else None
                index = engine.REGS[ins.reg_name(op.mem.index)][0] if op.mem.index else None
                operands.append(('m', op.size, base, index, op.mem.scale, op.mem.disp))
            else:
                raise ValueError('Unsupported operand')
        if ins.mnemonic == 'call':
            raise ValueError('Opaque compiled helper call')
        rows.append((ins.address, ins.mnemonic, tuple(operands), ins.address + ins.size))
    return (ReaderMachine(rows, NoExternalMemory(), {}), body, instructions)

def evaluate(machine, data, mode, limit, count, alignment):
    _exact_obj(machine, "machine")
    _exact_image_data(data, "data")
    _exact_int(mode, "mode", 1 << 512, -(1 << 512))
    _exact_int(limit, "limit", 1 << 512, -(1 << 512))
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    _exact_int(alignment, "alignment", 1 << 512, -(1 << 512))
    machine.reset()
    machine.setreg(engine.RSP, engine.STACK_TOP)
    machine.store(engine.STACK_TOP, 8, engine.RET_MAGIC)
    input_address = engine.BUFFER + 1024 + alignment
    for index, value in enumerate(data):
        machine.store(input_address + index, 1, value)
    saved = {
        register: 0xabcddcba00000000 + register
        for register in (engine.RBX, engine.RBP, engine.R12, engine.R13, engine.R14, engine.R15)
    }
    for register, value in saved.items():
        machine.setreg(register, value)
    arguments = [engine.BUFFER, input_address, len(data), mode, limit, count]
    registers = [engine.RDI, engine.RSI, engine.RDX, engine.RCX, engine.R8, engine.R9]
    for register, value in zip(registers, arguments):
        machine.setreg(register, value)
    if machine.run(0x100000, limit=1000) != engine.RET_MAGIC:
        raise ValueError('Own probe did not return')
    for register, value in saved.items():
        if machine.regs[register] != value or machine.known[register] != engine.MASK:
            raise ValueError('Callee-saved register changed')
    return [machine.load(engine.BUFFER + 8 * index, 8) for index in range(7)]


MAX = (1 << 64) - 1
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def expected(blob, mode, limit, count, charge=4, threshold=4):
    _exact_image_data(blob, "blob")
    _exact_int(mode, "mode", 1 << 512, -(1 << 512))
    _exact_int(limit, "limit", 1 << 512, -(1 << 512))
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    _exact_int(charge, "charge", 1 << 512, -(1 << 512))
    _exact_int(threshold, "threshold", 1 << 512, -(1 << 512))
    if mode == 1:
        if count > MAX - charge:
            return [2, 0, 0, 0, 0, len(blob), count]
        count += charge
        if count > limit:
            return [2, 0, 0, 0, 0, len(blob), count]
    length = len(blob)
    marker = blob[0] if blob else 0
    projection = (native.fast_marker_outcome(marker) if length > threshold
                  else native.slow_outcome(marker, length))
    consumed = projection['consumed']
    remaining = length - consumed
    if projection['outcome'] == 'need':
        return [0, projection['additional'], 0, 0, consumed, remaining, count]
    if projection['outcome'] == 'error':
        return [3, 0, projection['field1'], projection['field2'], consumed, remaining, count]
    value = marker if marker <= 250 else int.from_bytes(blob[1:consumed], 'little')
    return [18, value, 0, 0, consumed, remaining, count]


def native_record(data):
    _exact_image_data(data, "data")
    if len(data) != 105896032 or hashlib.sha256(data).hexdigest() != TARGET:
        raise ValueError('Wrong capture')
    _, frames = eh_frame_records(data)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    owners = {}
    for role, (start, end, digest) in native.OWNERS.items():
        found = [f for f in frames if f['start'] == start]
        assert len(found) == 1 and found[0]['end'] == end
        body = native.read(data, start, end - start)[1]
        assert hashlib.sha256(body).hexdigest() == digest
        instructions = list(decoder.disasm(body, start))
        assert sum(i.size for i in instructions) == len(body)
        owners[role] = dict(start=hex(start), end=hex(end), sha256=digest,
                            capstone=[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
                                      for i in instructions])
    relocs = native.relocations(data)
    assert relocs[native.SLOW_SLOT] == [(8, native.SLOW)]
    assert relocs[native.CTOR_SLOT] == [(8, native.CTOR)]
    assert native.read(data, native.CTOR, len(native.CTOR_BODY))[1] == native.CTOR_BODY
    copies = {
        role: native.copy_semantics(data, role, native.OWNERS[role][0], table)
        for role, table in native.COPY_TABLES.items()
    }
    return dict(owners=owners, copies=copies, slow=native.slow_semantics(data),
                selected_relocations={hex(slot): relocs[slot] for slot in (native.SLOW_SLOT, native.CTOR_SLOT)},
                constructor_boundary=native.CTOR_BODY.hex())


def cases():
    _exact_tables()
    blobs = {b''}
    for marker, length in itertools.product(range(256), range(1, 10)):
        blobs.add(bytes([marker] + [(marker * 73 + i * 137) & 255 for i in range(length - 1)]))
    for marker, width in ((251, 2), (252, 4)):
        for value in (0, 1, 250, 251, (1 << (8 * width)) - 1):
            encoded = bytes([marker]) + value.to_bytes(width, 'little')
            blobs.update([encoded, encoded + b'\xff\0\x01'])
    states = [(0, 0, 19), (1, MAX, 0), (1, 4, 0), (1, 3, 0),
              (1, MAX, MAX - 4), (1, MAX, MAX - 3), (2, 0, MAX), (0xffffffff, 0, 17)]

    for blob, (mode, limit, count) in itertools.product(sorted(blobs), states):
        yield dict(input_hex=blob.hex(), mode=mode, limit=limit, count=count,
                   expected=expected(blob, mode, limit, count))


def compile_probe(rustc, source, obj):
    _exact_path_or_text(rustc, "rustc")
    _exact_path_or_text(source, "source")
    _exact_path_or_text(obj, "obj")
    subprocess.run([
        str(rustc), '--edition=2024', '--crate-type=lib',
        '--target=x86_64-unknown-linux-gnu', '--emit=obj', '-O', '-C', 'panic=abort',
        '-C', 'jump-tables=no', str(source), '-o', str(obj),
    ], check=True)


def verify(capture, rustc):
    _exact_path(capture, "capture")
    _exact_path_or_text(rustc, "rustc")
    _exact_tables()
    native_record(capture.read_bytes())
    source = ROOT / 'src/node115-u32-varint/src/lib.rs'
    corpus = hashlib.sha256()
    transcript = hashlib.sha256()
    evaluations = 0
    scratch = ROOT / 'work'
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        obj = Path(tmp) / 'probe.o'
        compile_probe(rustc, source, obj)
        machine, body, instructions = own_machine(obj)
        for index, case in enumerate(cases()):
            corpus.update((json.dumps(case, sort_keys=True) + '\n').encode())
            data = bytes.fromhex(case['input_hex'])
            for alignment in range(8):
                actual = evaluate(machine, data, case['mode'], case['limit'], case['count'], alignment)
                if actual != case['expected']:
                    raise ValueError((case, alignment, actual))
                row = dict(case=index, alignment=alignment, actual=actual)
                transcript.update((json.dumps(row, sort_keys=True) + '\n').encode())
                evaluations += 1
    if corpus.hexdigest() != 'd034505c11350651f2781d6c9218ad3a8f39b5a5aeb8c0fcc36f7f7518147805':
        raise ValueError('Corpus differs from the pre-source freeze')
    return dict(cases=evaluations // 8, evaluations=evaluations, mismatches=0,
                corpus_sha256=corpus.hexdigest(), transcript_sha256=transcript.hexdigest(),
                own_code_sha256=hashlib.sha256(body).hexdigest(),
                own_code_bytes=len(body), own_instructions=len(instructions))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rustc', default='rustc')
    parser.add_argument('--capture', type=Path, default=ROOT / 'artifacts/node/115/hl-node')
    options = parser.parse_args()
    print(json.dumps(verify(options.capture, options.rustc), indent=2))
