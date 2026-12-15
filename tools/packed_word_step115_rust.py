"""Qualified packed-word preparation and CAS retry. Captured code stays inert."""
from pathlib import Path
import hashlib
import itertools
import json
import random
import subprocess
from fde_extents import eh_frame_records

import evm_amount_scale as engine
import ip_permit_state_static as native
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_IMM, CS_OP_MEM


ROOT = Path(__file__).resolve().parents[1]
BINARY = 'artifacts/node/115/hl-node'
CRATE = ROOT / 'src/node115-packed-word-step'
NATIVE_RECORD = ROOT / 'research/work-items/RE-001-node115-ip-permit-state/records.json'
PACKET = ROOT / 'research/work-items/RE-014-packed-word-step-rust-115'


class SyntheticMemory:
    def in_rodata(self, *args):
        return False


class PermitMachine(engine.Machine):
    def i_cmpxchg(self, operands):
        destination, source = operands
        if destination[0:2] != ('m', 8) or source[0] != 'r' or source[2] != 8:
            raise engine.Unmodelled('Only locked 64-bit memory CAS is supported here')
        address = self.ea(destination)
        if address != self.word_address:
            raise engine.Unmodelled('CAS outside the synthetic word')
        index = len(self.attempts)
        if index < len(self.schedule) and self.schedule[index] is not None:
            self.store(address, 8, self.schedule[index])
        accumulator = ('r', engine.RAX, 8)
        observed = self.rd(accumulator)
        current = self.rd(destination)
        desired = self.rd(source)
        self.i_cmp((accumulator, destination))
        success = self.flag('zf')
        self.wr(destination, desired if success else current)
        if not success:
            self.wr(accumulator, current)
        self.attempts.append([observed, current, desired, success])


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
    _exact_str(BINARY, "binary")
    _exact_path(CRATE, "crate")
    _exact_int(CS_ARCH_X86, "cs arch x86", 1 << 64, -(1 << 63))
    _exact_int(CS_MODE_64, "cs mode 64", 1 << 64, -(1 << 63))
    _exact_int(CS_OP_IMM, "cs op imm", 1 << 64, -(1 << 63))
    _exact_int(CS_OP_MEM, "cs op mem", 1 << 64, -(1 << 63))
    _exact_int(CS_OP_REG, "cs op reg", 1 << 64, -(1 << 63))
    _exact_path(NATIVE_RECORD, "native record")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")

def own_machine(path, probe):
    _exact_path(path, "path")
    _exact_str(probe, "probe")
    _exact_tables()
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b'\x7fELF\x02\x01' or data[16:20] != b'\x01\x00\x3e\x00':
        raise ValueError('Expected freshly compiled x86-64 ELF REL')
    image = engine.Image(data)
    if any(name.startswith(('.rela.text', '.rel.text')) for name in image.sec):
        raise ValueError('External text relocation')
    if probe not in ('step', 'init'):
        raise ValueError('Unknown own probe')
    _, offset, length = image.sec['.text.node115_permit_' + probe + '_probe']
    body = data[offset:offset + length]
    if not body or len(body) != length:
        raise ValueError('Missing or truncated own section')
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    instructions = list(decoder.disasm(body, 0x100000))
    if sum(i.size for i in instructions) != len(body):
        raise ValueError('Incomplete own decode')
    rows = []
    for instruction in instructions:
        operands = []
        for operand in instruction.operands:
            if operand.type == CS_OP_REG:
                register, width = engine.REGS[instruction.reg_name(operand.reg)]
                operands.append(('r', register, width))
            elif operand.type == CS_OP_IMM:
                operands.append(('i', operand.imm))
            elif operand.type == CS_OP_MEM:
                if instruction.reg_name(operand.mem.base) == 'rip':
                    raise ValueError('External data reference')
                base = engine.REGS[instruction.reg_name(operand.mem.base)][0] if operand.mem.base else None
                index = engine.REGS[instruction.reg_name(operand.mem.index)][0] if operand.mem.index else None
                operands.append(('m', operand.size, base, index, operand.mem.scale, operand.mem.disp))
            else:
                raise ValueError('Unsupported operand')
        mnemonic = instruction.mnemonic
        if mnemonic == 'lock cmpxchg' and instruction.bytes[0] == 0xf0:
            mnemonic = 'cmpxchg'
        elif mnemonic in ('call', 'cmpxchg'):
            raise ValueError('Unsupported call or unlocked CAS')
        rows.append((instruction.address, mnemonic, tuple(operands), instruction.address + instruction.size))
    return PermitMachine(rows, SyntheticMemory(), {}), body


def evaluate(machine, argument, schedule=None):
    _exact_obj(machine, "machine")
    _exact_int(argument, "argument", 1 << 128, -(1 << 128))
    _exact_schedule(schedule)
    _exact_tables()
    machine.reset()
    machine.setreg(engine.RSP, engine.STACK_TOP)
    machine.store(engine.STACK_TOP, 8, engine.RET_MAGIC)
    machine.setreg(engine.RDI, engine.BUFFER)
    machine.word_address = engine.BUFFER + 64
    machine.attempts = []
    machine.schedule = schedule or ()
    if schedule is None:
        machine.setreg(engine.RSI, argument)
    else:
        machine.setreg(engine.RSI, machine.word_address)
        machine.store(machine.word_address, 8, argument)
    if machine.run(0x100000, limit=1000) != engine.RET_MAGIC:
        raise ValueError('Own probe did not return')
    route = machine.load(engine.BUFFER, 8)
    if schedule is None:
        return [route, machine.load(engine.BUFFER + 8, 8)] if route else [0]
    return [route, machine.load(engine.BUFFER + 8, 8), machine.attempts]


def expected_step(parameters, word, schedule):
    _exact_params(parameters)
    _exact_int(word, "word", 1 << 128, -(1 << 128))
    _exact_schedule(schedule)
    if schedule is None:
        raise ValueError("schedule must be exact")
    _exact_tables()
    attempts = []
    current = word
    while True:
        route, desired = native.attempt_projection(parameters, word)
        if route != 'eligible':
            return [int(route == 'empty-gate'), current, attempts]
        index = len(attempts)
        if index < len(schedule) and schedule[index] is not None:
            current = schedule[index]
        success = current == word
        attempts.append([word, current, desired, success])
        if success:
            return [2, desired, attempts]
        word = current


def native_record(data):
    _exact_data(data)
    _exact_tables()
    if len(data) != 105896032 or hashlib.sha256(data).hexdigest() != native.SHA:
        raise ValueError('Wrong node115 capture')
    record = native.analyze(data)
    if record != json.loads(NATIVE_RECORD.read_bytes()):
        raise ValueError('Existing native certificate differs')
    _, frames = eh_frame_records(data)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    for owner in record['owners']:
        start = int(owner['start'], 16)
        end = int(owner['end'], 16)
        matches = [f for f in frames if f['start'] == start]
        if len(matches) != 1 or matches[0]['end'] != end:
            raise ValueError('Missing or ambiguous full native extent')
        for kind, frame in owner['frames'].items():
            raw = bytes.fromhex(frame['bytes_hex'])
            address = int(frame['va'], 16)
            if matches[0][kind] != address or native.read(data, address, len(raw))[1] != raw:
                raise ValueError('Actual native frame differs')
        body = native.read(data, start, end - start)[1]
        instructions = list(decoder.disasm(body, start))
        if len(instructions) != owner['instructions'] or sum(i.size for i in instructions) != len(body):
            raise ValueError('Incomplete native partition')
        owner['capstone'] = [
            f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
            for i in instructions
        ]
    return record


def corpus():
    _exact_tables()
    generator = random.Random(0x4770f40)
    boundaries = {
        ((1 << bit) + delta) & engine.MASK
        for bit in range(64)
        for delta in (-2, -1, 0, 1, 2)
    }
    words = sorted(set(range(256)) | boundaries | {generator.getrandbits(64) for _ in range(512)})
    schedules = [
        (), (0,), (1,), (2,), (4, 6, 8), (6, 1), (8, 0), (None, 0),
        (engine.MASK,), (engine.MASK - 1,),
    ]
    return words, schedules


def expected_init(parameters, capacity):
    _exact_params(parameters)
    _exact_int(capacity, "capacity", 1 << 128, -(1 << 128))
    _exact_tables()
    return [1, capacity * 2] if native.guard_passes(parameters, capacity) else [0]


def verify(rustc, output):
    _exact_path_or_text(rustc, "rustc")
    _exact_path_or_text(output, "output")
    _exact_tables()
    rustc = Path(rustc).resolve()
    forbidden = {
        native.SHA,
        '3b7179cd967d1b13b683e05debfc685ad4c750e918226402d5d575eff1c0459f',
        '89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31',
    }
    compiler_hash = hashlib.sha256(rustc.read_bytes()).hexdigest()
    if rustc.is_relative_to(ROOT / 'artifacts') or compiler_hash in forbidden:
        raise ValueError('Captured artifact cannot be a compiler')
    version = subprocess.run([str(rustc), '-Vv'], check=True, capture_output=True, text=True).stdout
    if not version.startswith('rustc 1.94.1 '):
        raise ValueError('Pinned Rust 1.94.1 required')
    data = (ROOT / BINARY).read_bytes()
    record = native_record(data)
    parameters = record['parameters']
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    source = (CRATE / 'src/lib.rs').read_text(encoding='utf8')
    flags = [
        '--crate-name', 'node115_packed_word_step', '--edition=2024', '--crate-type=lib',
        '--emit=obj', '--target=x86_64-unknown-linux-gnu', '-C', 'opt-level=3',
        '-C', 'panic=abort', '-C', 'codegen-units=1', '-C', 'no-vectorize-loops',
        '-C', 'no-vectorize-slp',
    ]

    def build(label, text):
        folder = output / label
        folder.mkdir()
        rust = folder / 'lib.rs'
        rust.write_text(text, encoding='utf8', newline='\n')
        obj = folder / 'own.o'
        subprocess.run([str(rustc), *flags, str(rust), '-o', str(obj)],
                       check=True, capture_output=True)
        return obj

    first = build('first', source)
    if first.read_bytes() != build('repeat', source).read_bytes():
        raise ValueError('Repeated own objects differ')
    init, init_body = own_machine(first, 'init')
    step, step_body = own_machine(first, 'step')
    words, schedules = corpus()
    failures = 0
    transcript = hashlib.sha256()
    with (output / 'comparisons.jsonl').open('wb') as raw:
        def compare(probe, word, schedule, actual, expected):
            if actual != expected:
                raise ValueError(f'Own {probe} mismatch for {word}, schedule {schedule}')
            row = dict(probe=probe, word=word, schedule=schedule, actual=actual, expected=expected)
            line = (json.dumps(row, sort_keys=True) + '\n').encode()
            transcript.update(line)
            raw.write(line)

        for word in words:
            compare('init', word, None, evaluate(init, word), expected_init(parameters, word))
        for word, schedule in itertools.product(words, schedules):
            actual = evaluate(step, word, schedule)
            compare('step', word, schedule, actual, expected_step(parameters, word, schedule))
            failures += sum(not attempt[3] for attempt in actual[2])
    mutations = [
        ('capacity_limit', 'capacity >> 61', 'capacity >> 62', 'init', 1 << 61, None),
        ('capacity_word', 'Some(capacity * 2)', 'Some(capacity * 4)', 'init', 1, None),
        ('flag_gate', 'observed & 1 != 0', 'observed & 2 != 0', 'step', 1, ()),
        ('empty_gate', 'observed < 2', 'observed < 4', 'step', 2, ()),
        ('decrement', 'observed - 2', 'observed - 1', 'step', 4, ()),
        ('retry', 'Err(actual) => observed = actual',
         'Err(_) => return WordStep::Decremented', 'step', 4, (6,)),
    ]
    compiled = []
    for label, before, after, probe, word, schedule in mutations:
        if source.count(before) != 1:
            raise ValueError('Mutation anchor changed')
        machine, _ = own_machine(build(label, source.replace(before, after)), probe)
        actual = evaluate(machine, word, schedule)
        expected = (expected_init(parameters, word) if schedule is None
                    else expected_step(parameters, word, schedule))
        if actual == expected:
            raise ValueError(f'Surviving compiled mutation {label}')
        compiled.append(dict(name=label, expected=expected, changed=actual, input=word,
                             schedule=list(schedule) if schedule is not None else None))
    controls = []
    for name, address, replacement, word in [
        ('capacity_limit', 0x4771101, 62, 1 << 61),
        ('flag_gate', 0x4770f71, 2, 1),
        ('empty_gate', 0x4770f7b, 4, 2),
        ('decrement', 0x4770f85, 255, 4),
    ]:
        changed = bytearray(data)
        offset, _ = native.read(data, address, 1)
        changed[offset] = replacement
        operands = native.parameters(changed)
        if name == 'capacity_limit':
            expected = expected_init(parameters, word)
            actual = expected_init(operands, word)
        else:
            expected = expected_step(parameters, word, ())
            actual = expected_step(operands, word, ())
        if expected == actual:
            raise ValueError(f'Inoperative native operand control {name}')
        try:
            native.analyze(changed)
        except ValueError as error:
            rejection = str(error)
        else:
            raise ValueError('Changed operand passed below whole-image identity')
        controls.append(dict(name=name, va=hex(address), expected=expected, changed=actual,
                             rejection=rejection))
    result = dict(
        native=record,
        source_sha256={n: hashlib.sha256((CRATE / n).read_bytes()).hexdigest()
                       for n in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs')},
        checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        native_model_sha256=hashlib.sha256(Path(native.__file__).read_bytes()).hexdigest(),
        shared_engine_sha256=hashlib.sha256(Path(engine.__file__).read_bytes()).hexdigest(),
        compiler_version=version, compiler_sha256=compiler_hash, flags=flags,
        initialization_cases=len(words), step_cases=len(words) * len(schedules),
        observed_failed_cas=failures, mismatches=0,
        init_code_sha256=hashlib.sha256(init_body).hexdigest(),
        step_code_sha256=hashlib.sha256(step_body).hexdigest(),
        raw_comparisons_sha256=transcript.hexdigest(), compiled_controls=compiled,
        native_operand_controls=controls, repeated_objects_equal=True, captured_executed=False,
        scope='Finite scheduled same-word writes before own CAS attempts. No concurrency or native provider closure.',
    )
    (output / 'rust-validation.json').write_text(
        json.dumps(result, indent=2) + '\n', encoding='utf8', newline='\n',
    )
    return result


if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rustc', required=True)
    parser.add_argument('--out', required=True)
    args = parser.parse_args()
    result = verify(args.rustc, args.out)
    print(json.dumps({k: result[k] for k in ('initialization_cases', 'step_cases', 'observed_failed_cas', 'mismatches')}))
