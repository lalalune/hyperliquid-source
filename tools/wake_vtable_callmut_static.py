"""Static evidence tool for the RE-005 node-115 signal wake-vtable
call_mut packet.

Question (the undecided edge left by RE-005-node115-signal-sv1-writer,
PR #2974): the signal-delivery handler os_handler 0x5c67560 dispatches
the registered per-signal action through slot +0x28 of the wake
vtable 0x64c54b8 only. Both the +0x20 slot (the FnMut::call_mut
position) and the +0x28 slot (the Fn::call position) hold the same
body, wake_call 0x5cdcda0. Is there any reachable path in the
artifact that dispatches the action through the +0x20 slot?

Answer (re-derived here from the artifact bytes alone): no.

  * The vtable address is materialised by exactly five instructions
    in the whole .text, all `lea` inside registry_insert 0x5cdd480;
    the address occurs nowhere as a qword in the file image and in
    no relocation addend. The value is only ever stored into the
    trait-object fat pointers registry_insert builds.
  * The registry global (struct at 0x64fff58..0x64fffb0) is
    referenced, by genuine decoded RIP-relative references, from
    exactly three bodies: os_handler, the registry constructor
    0x5c67aa0 and entry_init 0x5cdbf20. Two further bodies reference
    only the neighbouring word 0x64fff50 below the struct and
    contain no indirect call at all. Every other raw disp-window
    candidate in the binary is a byte-pattern phantom (no genuine
    reference on decode); they are enumerated in records.json.
  * The complete indirect-call inventory of the eighteen cluster
    bodies contains exactly one vtable-slot dispatch: os_handler's
    `call *0x28(%rax)` at 0x5c67834. There is no disp-0x18 and no
    disp-0x20 call/jmp in any cluster body; the seven
    register-indirect sites are classified non-vtable calls
    (previous-handler raw pointers x4, sched_yield, memmove, and a
    boxed-error drop slot).
  * Inside os_handler's action loop the register holding the
    element's vtable word is dereferenced exactly twice: +0x10
    (the align field, a data read for the environment-pointer
    arithmetic) and +0x28 (the call). No +0x20 read exists.

Boundary (unchanged from #2974): the vtable +0x00 drop slot has
file value 0 and no relocation; its run-time value is not
statically claimable and this packet does not touch it.
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

import numpy as np

WAKE_VTABLE = 0x64c54b8
WAKE_CALL = 0x5cdcda0
WAKE_CALL_ONCE = 0x5cdd040

REGISTRY_BASE = 0x64fff58          # registry global struct base
REGISTRY_END = 0x64fffb0           # one past the +0x50 field word
NEIGHBOUR_WORD = 0x64fff50         # distinct pointer cell below it
SCAN_LO = NEIGHBOUR_WORD           # candidate scan covers both
SCAN_HI = 0x64fffb8

BODY_ANCHORS = {
    'os_handler': 0x5c67560,
    'registry_ctor': 0x5c67aa0,
    'ctor_caller_shim': 0x5c67ceb,
    'ctor_helper_a': 0x5c67d00,
    'ctor_helper_b': 0x5c67df0,
    'entry_init': 0x5cdbf20,
    'registry_insert': 0x5cdd480,
    'entry_lookup': 0x5cde710,
    'raw_table_insert': 0x5cde8b0,
    'io_error_ctor': 0x5cdd280,
    'entry_once_shim_a': 0x5cdf460,
    'entry_once_shim_b': 0x5cdf630,
    'oncelock_shim': 0x5cdf535,
    'generic_send_helper': 0x5cdfc90,
    'wake_call': WAKE_CALL,
    'wake_call_once': WAKE_CALL_ONCE,
    'neighbour_getter': 0x5c4e240,
    'neighbour_user': 0x14353b0,
}

BYTE_PINS = {
    # os_handler action loop: element vtable load, align read, dispatch
    'handler_vtable_load': (0x5c67813, 8),    # mov 0xb8(%rdx,%rax),%rax
    'handler_align_read': (0x5c6781b, 4),     # mov 0x10(%rax),%rdx
    'handler_action_call': (0x5c67834, 3),    # call *0x28(%rax)
    # os_handler previous-handler calls (raw fn pointers, not vtable)
    'prev_handler_load_a': (0x5c67790, 4),    # mov 0x8(%rax),%rcx
    'prev_handler_call_a': (0x5c677ab, 2),    # call *%rcx
    'prev_handler_call_b': (0x5c677c9, 2),    # call *%rax
    'prev_handler_call_c': (0x5c677d0, 2),    # call *%rax
    'prev_handler_call_d': (0x5c67a00, 2),    # call *%rcx
    # entry_init spin-wait: sched_yield through its GOT slot
    'sched_yield_load': (0x5cdc4ad, 7),       # mov 0x64e1558(%rip),%r14
    'sched_yield_call': (0x5cdc510, 3),       # call *%r14
    # registry_insert: memmove through its GOT slot
    'memmove_load': (0x5cdde3b, 7),            # mov 0x64df568(%rip),%rax
    'memmove_call': (0x5cdde42, 2),            # call *%rax
    # io_error_ctor: drop slot of an unrelated boxed-error object
    'error_vtable_load': (0x5cdd2b5, 4),      # mov (%r12),%rax
    'error_drop_call': (0x5cdd2c1, 2),        # call *%rax
    # raw_table_insert: the table's own hasher fn field at +0x30
    'rawtab_fn_load': (0x5cde900, 4),         # mov 0x10(%rdi),%rax
    'rawtab_fn_call': (0x5cde904, 3),         # call *0x30(%rax)
}

GOT_SLOTS = {
    'sched_yield_slot': 0x64e1558,
    'memmove_slot': 0x64df568,
}


class Elf:
    def __init__(self, data):
        if type(data) not in (bytes, bytearray, memoryview):
            raise ValueError("data must be an exact byte buffer")
        self.data = data
        phoff = struct.unpack_from('<Q', data, 0x20)[0]
        phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
        self.segs = []
        for i in range(phnum):
            t, _fl, off, va, _pa, fsz, _msz, _al = struct.unpack_from(
                '<IIQQQQQQ', data, phoff + i * phentsize)
            if t == 1:
                self.segs.append((va, off, fsz))
        shoff = struct.unpack_from('<Q', data, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
        secs = []
        for i in range(shnum):
            secs.append(struct.unpack_from('<IIQQQQIIQQ', data,
                                           shoff + i * shentsize))
        shstr = secs[shstrndx]
        self.sections = {}
        for nm, _ty, _fl, addr, off, sz, *_rest in secs:
            end = data.index(b'\0', shstr[4] + nm)
            self.sections[data[shstr[4] + nm:end].decode()] = (addr, off, sz)
        self.rela = {}
        for name in ('.rela.dyn', '.rela.plt'):
            if name not in self.sections:
                continue
            _va, off, sz = self.sections[name]
            for j in range(sz // 24):
                r_off, r_info, r_add = struct.unpack_from(
                    '<QQq', data, off + j * 24)
                self.rela[r_off] = (r_info & 0xffffffff, r_add, r_info >> 32)
        self.fdes = self._load_fdes()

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

    def u64(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        return struct.unpack('<Q', self.read(va, 8))[0]

    def _load_fdes(self):
        hva, hoff, hsz = self.sections['.eh_frame_hdr']
        hdr = self.data[hoff:hoff + hsz]
        assert hdr[0] == 1 and hdr[1] == 0x1b and hdr[2] == 0x03 \
            and hdr[3] == 0x3b
        i = 4
        i += 4  # eh_frame_ptr
        count = struct.unpack_from('<I', hdr, i)[0]
        i += 4
        fdes = []
        for _k in range(count):
            init_loc = hva + struct.unpack_from('<i', hdr, i)[0]
            i += 4
            fde_rel = struct.unpack_from('<i', hdr, i)[0]
            i += 4
            fo = self.va2off(hva + fde_rel)
            addr_range = struct.unpack_from('<I', self.data, fo + 12)[0]
            fdes.append((init_loc, init_loc + addr_range))
        fdes.sort()
        return fdes

    def body_of(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        import bisect
        starts = [s for s, _e in self.fdes]
        idx = bisect.bisect_right(starts, va) - 1
        if idx < 0:
            return None
        s, e = self.fdes[idx]
        if s <= va < e:
            return (s, e)
        return None

    def dynsym_name(self, idx):
        _exact_int(idx, "idx", 1 << 512, -(1 << 512))
        _va, off, _sz = self.sections['.dynsym']
        _va2, off2, _sz2 = self.sections['.dynstr']
        st_name = struct.unpack_from('<I', self.data, off + idx * 24)[0]
        end = self.data.index(b'\0', off2 + st_name)
        return self.data[off2 + st_name:end].decode()

    def text(self):
        va, off, sz = self.sections['.text']
        return va, self.data[off:off + sz]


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
    _exact_dict(GOT_SLOTS, "got slots")
    _exact_pinned(GOT_SLOTS, "got slots")
    _exact_int(NEIGHBOUR_WORD, "neighbour word", 1 << 512, -(1 << 512))
    _exact_int(REGISTRY_BASE, "registry base", 1 << 512, -(1 << 512))
    _exact_int(REGISTRY_END, "registry end", 1 << 512, -(1 << 512))
    _exact_int(SCAN_HI, "scan hi", 1 << 512, -(1 << 512))
    _exact_int(SCAN_LO, "scan lo", 1 << 512, -(1 << 512))
    _exact_int(WAKE_CALL, "wake call", 1 << 512, -(1 << 512))
    _exact_int(WAKE_CALL_ONCE, "wake call once", 1 << 512, -(1 << 512))
    _exact_int(WAKE_VTABLE, "wake vtable", 1 << 512, -(1 << 512))
    if type(_CMT_RE).__name__ != "Pattern":
        raise ValueError(" cmt re must be an exact pattern")
    if type(_DISP_RE).__name__ != "Pattern":
        raise ValueError(" disp re must be an exact pattern")
    if type(_LINE_RE).__name__ != "Pattern":
        raise ValueError(" line re must be an exact pattern")

def _lea_vtable_sites(elf):
    """Every REX.W lea with a RIP-relative target == WAKE_VTABLE.

    Exact encoding match: (48|4c) 8d /r with mod=0, rm=5. Any such
    byte pattern anywhere in .text is reported, aligned or not."""
    _exact_obj(elf, "elf")
    tva, text = elf.text()
    b = np.frombuffer(text, dtype=np.uint8).astype(np.int64)
    n = len(b)
    rex = (b[:-6] == 0x48) | (b[:-6] == 0x4c)
    lea = b[1:n - 5] == 0x8d
    modrm = b[2:n - 4]
    riprel = (modrm & 0xC7) == 0x05
    disp = (b[3:n - 3] | (b[4:n - 2] << 8) | (b[5:n - 1] << 16)
            | (b[6:n] << 24))
    disp = np.where(disp >= 0x80000000, disp - 0x100000000, disp)
    pos = tva + np.arange(n - 6, dtype=np.int64)
    tgt = pos + 7 + disp
    hits = np.nonzero(rex & lea & riprel & (tgt == WAKE_VTABLE))[0]
    return sorted(hex(tva + int(i)) for i in hits)


def _raw_candidate_bodies(elf):
    """Bodies containing at least one raw disp32 window whose
    RIP-relative target (with 0, 4 or 8 trailing bytes) lands in
    [SCAN_LO, SCAN_HI). Candidates only: most are byte-pattern
    phantoms; the genuine set is decided by decode (objdump)."""
    _exact_obj(elf, "elf")
    tva, text = elf.text()
    b = np.frombuffer(text, dtype=np.uint8).astype(np.int32)
    disp = (b[:-3] | (b[1:-2] << 8) | (b[2:-1] << 16)
            | (b[3:].astype(np.int64) << 24))
    disp = np.where(disp >= 0x80000000, disp - 0x100000000, disp)
    pos = tva + np.arange(len(disp), dtype=np.int64)
    bodies = set()
    for imm in (0, 4, 8):
        tgt = pos + 4 + imm + disp
        for i in np.nonzero((tgt >= SCAN_LO) & (tgt < SCAN_HI))[0]:
            bd = elf.body_of(tva + int(i))
            bodies.add(bd[0] if bd else None)
    return bodies


def _raw_ff_census(elf):
    """Raw byte-pattern census of FF /2 (call) and FF /4 (jmp) whose
    memory operand carries displacement 0x18, 0x20 or 0x28 (mod=1
    disp8 form, plus the mod=2 disp32 form), and of the register
    form (mod=3). SIB bytes are stepped over. This is a superset of
    the decoded census: patterns may start mid-instruction. Exact
    decoded totals are recorded as packet evidence
    (census_decoded.json), not here."""
    _exact_obj(elf, "elf")
    _tva, text = elf.text()
    b = np.frombuffer(text, dtype=np.uint8)
    n = len(b)
    ff = b[:n - 7] == 0xFF
    modrm = b[1:n - 6]
    mod = modrm >> 6
    reg = (modrm >> 3) & 7
    sib = (modrm & 7) == 4
    calljmp = (reg == 2) | (reg == 4)
    out = {}
    for d in (0x18, 0x20, 0x28):
        hit = ff & calljmp & (mod == 1) & ~sib & (b[2:n - 5] == d)
        hit |= ff & calljmp & (mod == 1) & sib & (b[3:n - 4] == d)
        hit |= (ff & calljmp & (mod == 2) & ~sib & (b[2:n - 5] == d)
                & (b[3:n - 4] == 0) & (b[4:n - 3] == 0)
                & (b[5:n - 2] == 0))
        hit |= (ff & calljmp & (mod == 2) & sib & (b[3:n - 4] == d)
                & (b[4:n - 3] == 0) & (b[5:n - 2] == 0)
                & (b[6:n - 1] == 0))
        out[f'disp_{d:#x}'] = int(np.count_nonzero(hit))
    out['reg_form'] = int(np.count_nonzero(ff & calljmp & (mod == 3)))
    return out


_LINE_RE = re.compile(r'^\s+([0-9a-f]+):\t(?:[0-9a-f]{2} )+\s*\t(.*)$')
_CMT_RE = re.compile(r'#\s+([0-9a-f]+)\s')
_DISP_RE = re.compile(r'\*(-?0x[0-9a-f]+)\(')


def _objdump_range(path, start, end):
    _exact_path_or_text(path, "path")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    out = subprocess.run(
        ['objdump', '-d', '--start-address', hex(start),
         '--stop-address', hex(end), str(path)],
        capture_output=True, text=True, check=True).stdout
    lines = []
    for line in out.splitlines():
        m = _LINE_RE.match(line)
        if m:
            lines.append((int(m.group(1), 16), m.group(2).strip(), line))
    return lines


def _decode_layer(elf, path):
    """Genuine registry references and the indirect-call inventory,
    from objdump decodes of the candidate and cluster bodies."""
    _exact_obj(elf, "elf")
    _exact_path_or_text(path, "path")
    cand = _raw_candidate_bodies(elf)
    genuine = {}
    for s, e in sorted(elf.fdes):
        if s not in cand:
            continue
        refs = set()
        for _site, _asm, line in _objdump_range(path, s, e):
            cm = _CMT_RE.search(line)
            if cm:
                t = int(cm.group(1), 16)
                if SCAN_LO <= t < SCAN_HI:
                    refs.add(t)
        if refs:
            genuine[s] = sorted(hex(t) for t in refs)
    genuine = {hex(s): genuine[s] for s in sorted(genuine)}
    phantom = sorted(hex(s) for s in cand
                     if s is not None and s not in
                     {int(k, 16) for k in genuine})
    if None in cand:
        phantom.append(None)
    inventory = {}
    for name, anchor in BODY_ANCHORS.items():
        s, e = elf.body_of(anchor)
        disp = {}
        reg = []
        rip = 0
        for site, asm, _line in _objdump_range(path, s, e):
            if not (asm.startswith('call') or asm.startswith('jmp')):
                continue
            if '*' not in asm:
                continue
            if '(%rip)' in asm:
                rip += 1
            elif '%' in asm.split('*', 1)[1] and '(' not in asm:
                reg.append(hex(site))
            else:
                dm = _DISP_RE.search(asm)
                if dm:
                    disp.setdefault(dm.group(1), []).append(hex(site))
        inventory[name] = {'disp': disp, 'reg': sorted(reg),
                           'rip_indirect': rip}
    return genuine, phantom, inventory


def analyze(data, artifact_path=None):
    _exact_image_data(data, "data")
    if artifact_path is not None:
        _exact_path_or_text(artifact_path, "artifact_path")
    _exact_tables()
    elf = Elf(data)
    rec = {}
    rec['artifact'] = {
        'sha256': hashlib.sha256(data).hexdigest(),
        'size': len(data),
    }
    bodies = {}
    for name, anchor in BODY_ANCHORS.items():
        s, e = elf.body_of(anchor)
        bodies[name] = {
            'start': hex(s), 'end': hex(e), 'bytes': e - s,
            'sha256': hashlib.sha256(elf.read(s, e - s)).hexdigest(),
        }
    rec['bodies'] = bodies
    rec['byte_pins'] = {
        name: {'addr': hex(a), 'bytes': elf.read(a, n).hex()}
        for name, (a, n) in BYTE_PINS.items()
    }
    # ---- wake vtable layout ----
    slots = {}
    for off in (0x00, 0x08, 0x10, 0x18, 0x20, 0x28):
        va = WAKE_VTABLE + off
        r = elf.rela.get(va)
        slots[f'+{off:#x}'] = {
            'file_qword': hex(elf.u64(va)),
            'rela': None if r is None else {
                'type': r[0], 'addend': hex(r[1]), 'sym': r[2]},
        }
    rec['wake_vtable'] = {'address': hex(WAKE_VTABLE), 'slots': slots}
    # ---- vtable address materialisation census ----
    lea_sites = _lea_vtable_sites(elf)
    ins = elf.body_of(int(lea_sites[0], 16)) if lea_sites else None
    rec['vtable_materialisation'] = {
        'lea_sites': lea_sites,
        'all_in_registry_insert': bool(lea_sites) and all(
            ins[0] <= int(x, 16) < ins[1] for x in lea_sites),
        'qword_occurrences_in_file': data.count(
            struct.pack('<Q', WAKE_VTABLE)),
        'rela_addend_occurrences': sum(
            1 for _t, add, _s in elf.rela.values() if add == WAKE_VTABLE),
    }
    # ---- GOT slot resolutions ----
    got = {}
    for name, slot in GOT_SLOTS.items():
        t, _add, sym = elf.rela[slot]
        got[name] = {'slot': hex(slot), 'rela_type': t,
                     'symbol': elf.dynsym_name(sym)}
    rec['got'] = got
    rec['raw_ff_census'] = _raw_ff_census(elf)
    # ---- decode layer (needs the artifact on disk for objdump) ----
    if artifact_path is None:
        default = (Path(__file__).resolve().parents[1]
                   / 'artifacts' / 'node' / '115' / 'hl-node')
        artifact_path = default if default.exists() else None
    if artifact_path is not None:
        genuine, phantom, inventory = _decode_layer(elf, artifact_path)
        rec['registry_global'] = {
            'struct_range': [hex(REGISTRY_BASE), hex(REGISTRY_END)],
            'neighbour_word': hex(NEIGHBOUR_WORD),
            'genuine_refs': genuine,
            'phantom_bodies': phantom,
        }
        rec['cluster_indirect_inventory'] = inventory
    return rec


if __name__ == '__main__':
    p = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        Path(__file__).resolve().parents[1]
        / 'artifacts' / 'node' / '115' / 'hl-node')
    print(json.dumps(analyze(p.read_bytes(), p), indent=1, sort_keys=True))
