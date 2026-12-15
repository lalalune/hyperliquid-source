"""Static evidence tool for the RE-005 node-115 signal sv[1] writer packet.

Question (open edge 1 of the signal-fd producer packet, PR #2952):
the 32-byte global signal state at 0x64fee20 holds a socketpair as
+0x00 sv[1] / +0x04 sv[0]. #2952 pinned that no .text body loads the
+0x00 word through an absolute reference. This tool re-derives who
writes to sv[1] at run time: the registered per-signal action of the
vendored tokio signal machinery (signal-hook-registry style), whose
two call shims load the fd through a pointer carried in the action's
closure environment {&state, signal} and `send` one byte on it.

Everything is re-derived from the artifact bytes alone: ELF program
and section headers, the .eh_frame_hdr FDE table, .rela.dyn/.dynsym
GOT resolutions, whole-.text RIP-relative and E8 censuses (numpy),
and exact instruction byte pins.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

import numpy as np

GLOBAL = 0x64fee20
GLOBAL_END = 0x64fee38          # base + 0x18 (Once word included)
NEIGHBOR = 0x64fee18            # distinct atomic word 8 bytes below
WAKE_VTABLE = 0x64c54b8
WAKE_BYTE = 0x94c786

BODY_ANCHORS = {
    'wake_call': 0x5cdcda0,
    'wake_call_once': 0x5cdd040,
    'entry_init': 0x5cdbf20,
    'registry_insert': 0x5cdd480,
    'os_handler': 0x5c67560,
    'entry_lookup': 0x5cde710,
    'signal_attach': 0x5ce71f0,
    'table_drain': 0x5ce7380,
    'init_closure': 0x5cfcec0,
    'entry_arc_clone': 0x5cfcf90,
    'oncelock_shim': 0x5cdf535,
    'entry_once_shim_a': 0x5cdf460,
    'entry_once_shim_b': 0x5cdf630,
    'generic_send_helper': 0x5cdfc90,
    'lazy_accessor': 0x5cdf582,
    'vtable_call_shim': 0x5cdf4f0,
    'io_error_ctor': 0x5cdd280,
}

BYTE_PINS = {
    'wake_call_fd_load': (0x5cdcdc9, 2),        # mov (%rcx),%edi
    'wake_call_send': (0x5cdcddc, 6),           # call *send(%rip)
    'wake_call_once_fd_load': (0x5cdd069, 2),   # mov (%rcx),%edi
    'wake_call_once_send': (0x5cdd07c, 6),      # call *send(%rip)
    'handler_action_call': (0x5c67834, 3),      # call *0x28(%rax)
    'entry_init_env_stores': (0x5cdbf92, 8),    # &state @+0x10, sig @+0x18
    'entry_init_handler_lea': (0x5cdc655, 7),   # lea handler,%rax
    'entry_init_handler_store': (0x5cdc65c, 8),  # mov %rax,act+0
    'entry_init_sigaction_query': (0x5cdc418, 6),
    'entry_init_sigaction_install': (0x5cdc6e2, 6),
    'entry_init_insert_call': (0x5cdc14b, 5),   # call registry_insert
}

GOT_SLOTS = {
    'send': 0x64eb088,
    'recv': 0x64eb080,
    'socketpair': 0x64eb078,
    'fcntl': 0x64e8a18,
    'epoll_ctl': 0x64e12c0,
    'close': 0x64dfe78,
    'sigaction': 0x64ec510,
    'errno_location': 0x64dffc8,
    'memcpy': 0x64df508,
    'call_once_force': 0x64df9f0,
    'drain_dispatch': 0x64ecba8,
    'drain_step': 0x64e01e8,
}


class Elf:
    def __init__(self, data):
        _exact_image_data(data, "data")
        self.data = data
        phoff = struct.unpack_from('<Q', data, 0x20)[0]
        phes, phnum = struct.unpack_from('<HH', data, 0x36)
        self.segs = []
        for i in range(phnum):
            t, fl, off, va, pa, fsz, msz, al = struct.unpack_from(
                '<IIQQQQQQ', data, phoff + i * phes)
            if t == 1:
                self.segs.append((va, off, fsz))
        shoff = struct.unpack_from('<Q', data, 0x28)[0]
        shes, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
        raw = []
        for i in range(shnum):
            raw.append(struct.unpack_from('<IIQQQQIIQQ', data,
                                          shoff + i * shes))
        stroff = raw[shstrndx][4]
        self.sections = {}
        for nm, ty, fl, addr, off, sz, *_ in raw:
            end = data.index(b'\0', stroff + nm)
            self.sections[data[stroff + nm:end].decode()] = (addr, off, sz)
        self._fdes = None

    def va2off(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        for sva, soff, sfz in self.segs:
            if sva <= va < sva + sfz:
                return soff + (va - sva)
        return None

    def read(self, va, n):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        o = self.va2off(va)
        return self.data[o:o + n]

    def fdes(self):
        if self._fdes is not None:
            return self._fdes
        hva, hoff, hsz = self.sections['.eh_frame_hdr']
        hdr = self.data[hoff:hoff + hsz]
        count = struct.unpack_from('<I', hdr, 8)[0]
        out = []
        i = 12
        for _ in range(count):
            init = hva + struct.unpack_from('<i', hdr, i)[0]
            frel = struct.unpack_from('<i', hdr, i + 4)[0]
            i += 8
            fo = self.va2off(hva + frel)
            rng = struct.unpack_from('<I', self.data, fo + 12)[0]
            out.append((init, init + rng))
        out.sort()
        self._fdes = out
        return out

    def body_of(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        import bisect
        fdes = self.fdes()
        starts = [s for s, _ in fdes]
        idx = bisect.bisect_right(starts, va) - 1
        if idx < 0:
            return None
        s, e = fdes[idx]
        return (s, e) if s <= va < e else None

    def syms(self):
        dva, doff, dsz = self.sections['.dynsym']
        sta, soff, ssz = self.sections['.dynstr']
        out = []
        for i in range(dsz // 24):
            nm, *_rest, _val, _sz = struct.unpack_from(
                '<IBBHQQ', self.data, doff + i * 24)
            end = self.data.index(b'\0', soff + nm)
            out.append(self.data[soff + nm:end].decode())
        return out

    def relas(self):
        out = {}
        syms = self.syms()
        for sec in ('.rela.dyn', '.rela.plt'):
            if sec not in self.sections:
                continue
            rva, roff, rsz = self.sections[sec]
            for i in range(rsz // 24):
                off, info, add = struct.unpack_from(
                    '<QQq', self.data, roff + i * 24)
                out[off] = (info & 0xffffffff, info >> 32, add)
        self._syms = syms
        return out

    def resolve(self, slot):
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        rela = self.relas()
        if slot not in rela:
            return {'kind': 'file_value',
                    'value': hex(struct.unpack(
                        '<Q', self.read(slot, 8))[0])}
        typ, sym, add = rela[slot]
        if typ == 8:
            b = self.body_of(add)
            return {'kind': 'RELATIVE', 'target': hex(add),
                    'body': [hex(b[0]), hex(b[1])] if b else None}
        name = self._syms[sym] if sym < len(self._syms) else str(sym)
        return {'kind': {6: 'GLOB_DAT', 7: 'JUMP_SLOT'}.get(typ, str(typ)),
                'symbol': name}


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
    _exact_dict(BODY_ANCHORS, "body anchors")
    _exact_pinned(BODY_ANCHORS, "body anchors")
    _exact_dict(BYTE_PINS, "byte pins")
    _exact_pinned(BYTE_PINS, "byte pins")
    _exact_int(GLOBAL, "global", 1 << 512, -(1 << 512))
    _exact_int(GLOBAL_END, "global end", 1 << 512, -(1 << 512))
    _exact_dict(GOT_SLOTS, "got slots")
    _exact_pinned(GOT_SLOTS, "got slots")
    _exact_int(NEIGHBOR, "neighbor", 1 << 512, -(1 << 512))
    _exact_int(WAKE_BYTE, "wake byte", 1 << 512, -(1 << 512))
    _exact_int(WAKE_VTABLE, "wake vtable", 1 << 512, -(1 << 512))

def analyze(data):
    _exact_image_data(data, "data")
    elf = Elf(data)
    rec = {}
    rec['artifact'] = {
        'sha256': hashlib.sha256(data).hexdigest(),
        'size': len(data),
    }
    # ---- bodies ----
    bodies = {}
    for name, anchor in BODY_ANCHORS.items():
        s, e = elf.body_of(anchor)
        bodies[name] = {
            'start': hex(s), 'end': hex(e), 'bytes': e - s,
            'sha256': hashlib.sha256(elf.read(s, e - s)).hexdigest(),
        }
    rec['bodies'] = bodies

    # ---- global born state ----
    born = elf.read(GLOBAL, 0x20)
    rec['global_state'] = {
        'address': hex(GLOBAL),
        'born_bytes': born.hex(),
        'once_word': hex(struct.unpack_from('<Q', born, 0x18)[0]),
        'value_words_zero': born[:0x18] == b'\0' * 0x18,
    }

    # ---- whole-.text censuses ----
    tva, toff, tsz = elf.sections['.text']
    text = data[toff:toff + tsz]
    b = np.frombuffer(text, dtype=np.uint8).astype(np.int32)
    disp = (b[:-3] | (b[1:-2] << 8) | (b[2:-1] << 16) | (b[3:] << 24))
    pos = tva + np.arange(len(disp), dtype=np.int64)
    final = pos + 4 + disp

    def verified_sites(target):
        """Disp positions whose disp-final target == target AND whose
        preceding bytes form a RIP-relative ModRM instruction:
        [REX] op (modrm&0xc7)==0x05, or 0f c1 (modrm&0xc7)==0x05."""
        out = []
        for i in np.nonzero(final == target)[0]:
            i = int(i)
            start = None
            # 3-byte prefix: REX, opcode, ModRM at i-1
            if i >= 3 and 0x40 <= text[i - 3] <= 0x4f \
                    and (text[i - 1] & 0xc7) == 0x05:
                start = i - 3
            # 0f c1 /r (xadd): 0f, c1, ModRM at i-1
            elif i >= 3 and text[i - 3] == 0x0f and text[i - 2] == 0xc1 \
                    and (text[i - 1] & 0xc7) == 0x05:
                start = i - 3
            # 2-byte prefix: opcode, ModRM at i-1
            elif i >= 2 and (text[i - 1] & 0xc7) == 0x05 \
                    and text[i - 2] != 0x0f:
                start = i - 2
            if start is not None:
                site = tva + start
                body = elf.body_of(site)
                out.append({'site': hex(site),
                            'body': hex(body[0]) if body else None})
        return out

    census = {}
    for off in (0x00, 0x04, 0x08, 0x10, 0x18):
        census[hex(off)] = verified_sites(GLOBAL + off)
    rec['absolute_census'] = census
    rec['neighbor_xadd_sites'] = verified_sites(NEIGHBOR)

    # imm64 occurrences of any global address inside .text
    imm = {}
    for addr in range(GLOBAL, GLOBAL_END):
        pat = struct.pack('<Q', addr)
        n = 0
        start = 0
        while True:
            j = text.find(pat, start)
            if j < 0:
                break
            n += 1
            start = j + 1
        imm[hex(addr)] = n
    rec['imm64_census'] = imm

    # ---- E8 direct-call census (vectorised) ----
    def e8_callers(target):
        idx = np.nonzero(b[:-4] == 0xe8)[0].astype(np.int64)
        tg = tva + idx + 5 + disp[idx + 1].astype(np.int64)
        return sorted(hex(tva + int(i)) for i in idx[tg == target])

    rec['e8_callers'] = {
        'entry_init': e8_callers(BODY_ANCHORS['entry_init']),
        'signal_attach': e8_callers(BODY_ANCHORS['signal_attach']),
        'wake_call': e8_callers(BODY_ANCHORS['wake_call']),
        'wake_call_once': e8_callers(BODY_ANCHORS['wake_call_once']),
    }

    # ---- GOT resolutions ----
    rec['got'] = {name: elf.resolve(slot)
                  for name, slot in GOT_SLOTS.items()}

    # FF 15 call sites targeting the send GOT slot
    ff15 = []
    idx = np.nonzero((b[:-5] == 0xff) & (b[1:-4] == 0x15))[0].astype(np.int64)
    tg = tva + idx + 6 + disp[idx + 2].astype(np.int64)
    for i in idx[tg == GOT_SLOTS['send']]:
        site = tva + int(i)
        body = elf.body_of(site)
        ff15.append({'site': hex(site),
                     'body': hex(body[0]) if body else None})
    rec['send_call_sites'] = sorted(ff15, key=lambda d: d['site'])

    # ---- wake vtable ----
    vt = {}
    for i in range(6):
        slot = WAKE_VTABLE + 8 * i
        vt[hex(8 * i)] = elf.resolve(slot)
    rec['wake_vtable'] = {'base': hex(WAKE_VTABLE), 'slots': vt}
    rec['wake_vtable_refs'] = verified_sites(WAKE_VTABLE)
    rec['wake_byte'] = {'address': hex(WAKE_BYTE),
                        'value': elf.read(WAKE_BYTE, 1).hex()}

    # ---- byte pins ----
    rec['byte_pins'] = {name: elf.read(va, n).hex()
                        for name, (va, n) in BYTE_PINS.items()}
    return rec


def main():
    _exact_tables()
    root = Path(__file__).resolve().parents[1]
    target = root / 'artifacts' / 'node' / '115' / 'hl-node'
    records_path = (root / 'research' / 'work-items' /
                    'RE-005-node115-signal-sv1-writer' / 'records.json')
    got = analyze(target.read_bytes())
    want = json.loads(records_path.read_text())
    print(json.dumps({'matches': got == want}))
    if got != want:
        for key in want:
            if got.get(key) != want[key]:
                print('MISMATCH', key, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
