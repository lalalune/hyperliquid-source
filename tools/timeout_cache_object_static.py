"""RE-005 node 115: what the park slow-path refresh caches.

Re-derives, from the authenticated hl-node 115 artifact
only: the identity of the global object the park /
park_timeout slow-path refresh body 0x5cee650 caches at
0x64fee08 (key word 0x64fee10, lock byte 0x64fee00). The
packet pins the refresh body and its three call sites,
the registry lookup 0x5cde710 it is the sole caller of,
the entry-object getter 0x5cfcf90, the cached object's
0x150-byte Arc layout and its two reference counts, the
orphan reap pass 0x5cee900 the refresh drives when the
object's event counter at [obj+0x138] moves, and the
pair+0x38 driver-liveness cell the lookup dereferences.
Any drift in a body hash, census, slot resolution,
Location, byte pin or message fails verification rather
than silently rewriting the packet.
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
SNAPSHOT = 'artifacts/node/115/hl-node'
TARGET_SIZE = 105896032
TARGET_SHA256 = ('a6e2897cd051213d004802deca416e8eca62b7a8278'
                 'fa39f249e98c3867b5301')
WORK_ITEM = 'RE-005-node115-timeout-cache-object'
OUT = ROOT / 'research' / 'work-items' / WORK_ITEM

BODIES = {
    'refresh': 0x5cee650,
    'lookup': 0x5cde710,
    'getobj': 0x5cfcf90,
    'notify': 0x5cee900,
    'convert': 0x5c902e0,
    'once_entry': 0x5cdf535,
    'once_globals': 0x5cdf582,
    'drop_err': 0x5cee460,
    'release_weak': 0x5ce8860,
    'runclosure': 0x5ce57c0,
    'draincb': 0x5cfcc50,
    'pair_ctor': 0x5ce01f0,
}

GLOBALS = {
    'lock_refresh': 0x64fee00,
    'cache_obj': 0x64fee08,
    'cache_key': 0x64fee10,
    'globals_base': 0x64fee20,
    'reg_base': 0x64fee28,
    'reg_count': 0x64fee30,
    'globals_state': 0x64fee38,
    'lock_orphan': 0x64fede0,
    'queue_base': 0x64fedf0,
    'queue_len': 0x64fedf8,
}

SLOTS = {
    0x64e01e8: ('relative', '0x5ce57c0'),
    0x64ecc58: ('relative', '0x5ce8860'),
    0x64df4a0: ('relative', '0x635de30'),
    0x64ec898: ('relative', '0x5c902e0'),
    0x64ecba8: ('relative', '0x5cfcc50'),
    0x64df9f0: ('relative', '0x5c87d50'),
    0x64dfe78: ('glob_dat', 'close'),
    0x64ec8a0: ('glob_dat', 'waitpid'),
}

MESSAGES = {
    0x44ce8e: 'Refusing to register signal ',
    0x94d26c: 'signal driver gone',
    0x452ef0: 'signal too large',
    0x94c765: 'registering signal handler failed',
}

LOCATIONS = {
    0x64c6e80: ('/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/'
                'src/signal/registry.rs', 73, 32),
    0x64c6ff0: ('/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/'
                'src/signal/unix.rs', 28, 20),
    0x64c6498: ('/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/'
                'src/process/unix/orphan.rs', 118, 20),
}

PINS = {
    0x5cee6f1: 'be11000000',        # refresh: mov esi, 0x11 (17)
    0x5cee6f6: '4889da',            # refresh: mov rdx, rbx (arg fwd)
    0x5cde72a: 'b8100b0800',        # lookup: mov eax, 0x80b10
    0x5cfcfbb: '488b9038010000',    # getobj: mov rdx, [rax+0x138]
    0x5cfcfc2: 'f048ff8040010000',  # getobj: lock inc [rax+0x140]
    0x5ce8870: 'be50010000',        # release_weak: mov esi, 0x150
    0x5cee922: '488d0cc0',          # notify: lea rcx, [rax+rax*8] (x28)
}

FINDINGS = [
    'The cached object at 0x64fee08 is an Arc clone of the '
    'vendored tokio signal registry entry for signal 17 '
    '(SIGCHLD): the refresh body 0x5cee650 is the sole '
    'direct caller of the registry lookup 0x5cde710, and '
    'it passes the immediate 17 as the lookup second '
    'argument (pin 0x5cee6f1). The lookup validates the '
    'value as a signal number (refusal mask 0x80b10 = '
    'signals 4, 8, 9, 11, 19; messages "Refusing to '
    'register signal ", "signal driver gone", "signal '
    'too large", "registering signal handler failed") '
    'and clones entry 16\'s object through the getter '
    '0x5cfcf90, whose panic Location is z_vendor/tokio/'
    'src/signal/registry.rs:73:32.',
    'Correction to the timeout-pair-writers packet '
    '(PR #2944): its "0x5cde710 keyed by 17 bytes at the '
    'argument" reads the constant 17 as a byte count. '
    'The 17 is the SIGCHLD signal number; the pointer '
    'argument is the address of the pair+0x38 slot '
    '(the selectors pass pair+0x38 itself: sel_timeout '
    'computes r14+0x38 from the pair base, the park '
    'forwarder computes X+0x30 from X = pair+8; the '
    'refresh forwards the pointer unchanged, pin '
    '0x5cee6f6), which the lookup dereferences twice as a '
    'driver-liveness cell: value -1 or a zero first word '
    'at the pointee yields "signal driver gone". The '
    'pair constructor 0x5ce01f0 writes the slot once, '
    'from the first qword of its config (builder '
    '0x5cf9600 passes its own config field at +0x60).',
    'Cached object layout (allocation size 0x150 = 336, '
    'from the dealloc size in the weak-release body '
    '0x5ce8860): +0x00 Arc strong count (incremented by '
    'the getter 0x5cfcf90, decremented last on release), '
    '+0x08 Arc weak count (decremented by 0x5ce8860, '
    'which frees 0x150 bytes at zero), +0x110 a tagged '
    'function word with a spin byte at +0x118 (an '
    'embedded deferred-drop sub-object, run by '
    '0x5ce57c0 when the second count reaches zero), '
    '+0x130 the lock word the SIGCHLD drain 0x5ce7380 '
    'CASes 0 -> 8, +0x138 the event counter the drain '
    'advances by 2 per delivery (bit 0 is a separate '
    'flag; the getter returns [obj+0x138] & ~1 as the '
    'snapshot word), +0x140 a second reference count '
    '(incremented by the getter, decremented first on '
    'release; at zero the 0x5ce57c0 closure runs).',
    'Refresh contract: the refresh lock byte 0x64fee00 '
    'is claimed by cmpxchg; contention returns at once. '
    'Cache hit with [obj+0x138] & ~1 equal to the '
    'cached key 0x64fee10 returns without further work. '
    'A moved counter updates the key, takes the orphan '
    'lock byte 0x64fede0 and runs the reap pass '
    '0x5cee900. An empty cache resolves the SIGCHLD '
    'object through the lookup only when the orphan '
    'queue is non-empty; a failed lookup drops the '
    'error value through 0x5cee460, leaves the cache '
    'empty and returns without panicking.',
    'The reap pass 0x5cee900 (panic Location '
    'z_vendor/tokio/src/process/unix/orphan.rs:118:20) '
    'walks the global orphan queue (base 0x64fedf0, '
    'length 0x64fedf8, record stride 0x1c) from the '
    'last record down: the helper 0x5c902e0 tries to '
    'reap the record pid through waitpid@GLIBC (slot '
    '0x64ec8a0, WNOHANG) and builds an ExitStatus-shaped '
    'result; a finished record is swap-removed, its '
    'four i32 words at +0xc..+0x18 are closed through '
    'close@GLIBC (slot 0x64dfe78) when not -1, and its '
    'attached value is dropped through 0x5cee460.',
    'Census: the refresh body has exactly three direct '
    'call sites in .text (sel_timeout 0x5ce0160 tail '
    'jump, sel_park 0x5ce0850 tail jump, park forwarder '
    '0x5cfdd00 call); the lookup has exactly one (the '
    'refresh); the getter has exactly one (the lookup); '
    'the reap pass has exactly two (both in the '
    'refresh). The cache globals 0x64fee00/0x64fee08/'
    '0x64fee10 are referenced only inside the refresh '
    'body. No stored pointer and no .rela.dyn addend '
    'anywhere in the file names the cache globals, the '
    'lookup, the refresh, the getter or the reap pass. '
    'The static block 0x64fede0..0x64fee38 lies in '
    '.data: the lock bytes, cache object/key words, '
    'registry vector pointer/count and queue length '
    'all start at 0; the queue base word at 0x64fedf0 '
    'starts at 4 (its unpopulated marker; it is only '
    'dereferenced once the length is non-zero), the '
    'registry once-state word at 0x64fee38 starts at 3 '
    '(the not-yet-run value the once helpers test), '
    'and the neighbouring id counter at 0x64fee18 '
    'starts at 1.',
]

OPEN_EDGES = [
    'The orphan queue records (stride 0x1c) have no '
    'static pusher: no .text site outside the reap '
    'pass references the queue base/length words, so '
    'records reach the queue through a path that does '
    'not address these globals directly (for example '
    'through a heap-held queue handle). Who enqueues a '
    'record, and the exact source-level name of the '
    'four closed i32 words at +0xc..+0x18, stay open.',
    'The cached object fields +0x10..+0x108 are not '
    'individually identified here; only +0x110 onward '
    'is pinned by the getter and release paths.',
    'The pair+0x38 pointee (the driver-liveness cell) '
    'is identified mechanically: the constructor '
    'stores the builder config +0x60 qword there. '
    'Which source-level driver object that qword '
    'names is not settled by this packet.',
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
    _exact_dict(BODIES, "bodies")
    _exact_pinned(BODIES, "bodies")
    _exact_list(FINDINGS, "findings")
    _exact_pinned(FINDINGS, "findings")
    _exact_dict(GLOBALS, "globals")
    _exact_pinned(GLOBALS, "globals")
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_dict(MESSAGES, "messages")
    _exact_pinned(MESSAGES, "messages")
    _exact_list(OPEN_EDGES, "open edges")
    _exact_pinned(OPEN_EDGES, "open edges")
    _exact_path(OUT, "out")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_path(ROOT, "root")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_str(SNAPSHOT, "snapshot")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_str(WORK_ITEM, "work item")

def check(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise AssertionError(message)


def sha(raw):
    _exact_image_data(raw, "raw")
    return hashlib.sha256(raw).hexdigest()


def sections(data):
    _exact_image_data(data, "data")
    check(data[:4] == b'\x7fELF', 'not an ELF')
    e_shoff = struct.unpack_from('<Q', data, 0x28)[0]
    e_shentsize = struct.unpack_from('<H', data, 0x3a)[0]
    e_shnum = struct.unpack_from('<H', data, 0x3c)[0]
    e_shstrndx = struct.unpack_from('<H', data, 0x3e)[0]
    raw = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from(
            '<IIQQQQ', data, off)
        raw.append((name, typ, flags, addr, offset, size))
    strbase = raw[e_shstrndx][4]
    out = {}
    for name, typ, flags, addr, offset, size in raw:
        end = data.index(b'\x00', strbase + name)
        sname = data[strbase + name:end].decode()
        out[sname] = {'type': typ, 'addr': addr,
                      'offset': offset, 'size': size}
    return out


def va_slice(data, secs, va, size):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    for sec in secs.values():
        if sec['type'] == 8:  # NOBITS has no file bytes
            continue
        if sec['addr'] <= va < sec['addr'] + sec['size']:
            off = sec['offset'] + (va - sec['addr'])
            return data[off:off + size]
    raise AssertionError(f'va {va:#x} not in a file-backed section')


def fde_table():
    text = subprocess.run(
        ['readelf', '--debug-dump=frames', str(TARGET)],
        capture_output=True, text=True, check=True).stdout
    table = []
    for line in text.splitlines():
        m = re.search(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', line)
        if m:
            table.append((int(m.group(1), 16), int(m.group(2), 16)))
    table.sort()
    return table


def fde_of(table, va):
    if type(table) not in (list, tuple):
        raise ValueError("table must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    for start, end in table:
        if start <= va < end:
            return start, end
    return None


def rel32_census(data, secs, targets):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    if type(targets) not in (list, tuple, set, frozenset):
        raise ValueError("targets must be an exact container")
    text_sec = secs['.text']
    base = text_sec['addr']
    blob = data[text_sec['offset']:text_sec['offset'] + text_sec['size']]
    found = {t: [] for t in targets}
    for i in range(len(blob) - 5):
        op = blob[i]
        if op in (0xe8, 0xe9):
            rel = struct.unpack_from('<i', blob, i + 1)[0]
            tgt = base + i + 5 + rel
            if tgt in found:
                found[tgt].append((base + i, 'call' if op == 0xe8
                                   else 'jmp'))
    return found


def rip_census(data, secs, table, globals_map):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    if type(table) not in (list, tuple):
        raise ValueError("table must be an exact list or tuple")
    _exact_dict(globals_map, "globals_map")
    text_sec = secs['.text']
    base = text_sec['addr']
    blob = data[text_sec['offset']:text_sec['offset'] + text_sec['size']]
    found = {name: [] for name in globals_map}
    wanted = {g: name for name, g in globals_map.items()}
    for i in range(len(blob) - 4):
        disp = struct.unpack_from('<i', blob, i)[0]
        tgt = base + i + 4 + disp
        if tgt in wanted:
            found[wanted[tgt]].append(base + i + 4)
    out = {}
    for name, ends in found.items():
        rows = []
        for end in sorted(set(ends)):
            fde = fde_of(table, end - 1)
            rows.append({'disp_end': hex(end),
                         'in_body': hex(fde[0]) if fde else None})
        out[name] = rows
    return out


def rela_map():
    text = subprocess.run(['readelf', '-rW', str(TARGET)],
                          capture_output=True, text=True,
                          check=True).stdout
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2].startswith('R_X86_64'):
            try:
                off = int(parts[0], 16)
            except ValueError:
                continue
            kind = parts[2]
            if kind == 'R_X86_64_RELATIVE':
                out[off] = ('relative', parts[-1].lower())
            elif kind == 'R_X86_64_GLOB_DAT' and len(parts) >= 5:
                out[off] = ('glob_dat',
                            parts[4].split('@')[0].lower())
    return out


def analyze(data):
    _exact_image_data(data, "data")
    check(len(data) == TARGET_SIZE, 'artifact size drift')
    check(sha(data) == TARGET_SHA256, 'artifact sha256 drift')
    secs = sections(data)
    table = fde_table()

    pinned = {}
    for role, va in BODIES.items():
        fde = fde_of(table, va)
        check(fde is not None and fde[0] == va,
              f'{role}: {va:#x} is not an FDE start')
        raw = va_slice(data, secs, va, fde[1] - va)
        pinned[role] = {'va': hex(va), 'size': fde[1] - va,
                        'sha256': sha(raw)}

    calls = rel32_census(data, secs, [BODIES['refresh'],
                                      BODIES['lookup'],
                                      BODIES['getobj'],
                                      BODIES['notify']])
    call_records = {}
    names = {BODIES['refresh']: 'refresh', BODIES['lookup']: 'lookup',
             BODIES['getobj']: 'getobj', BODIES['notify']: 'notify'}
    for tgt, sites in calls.items():
        rows = []
        for site, kind in sorted(sites):
            fde = fde_of(table, site)
            rows.append({'site': hex(site), 'kind': kind,
                         'in_body': hex(fde[0]) if fde else None})
        call_records[names[tgt]] = rows

    rip = rip_census(data, secs, table, GLOBALS)

    stored = {}
    needles = list(GLOBALS.values()) + [BODIES['lookup'],
                                        BODIES['refresh'],
                                        BODIES['getobj'],
                                        BODIES['notify']]
    for va in needles:
        pat = struct.pack('<Q', va)
        hits = []
        pos = 0
        while True:
            pos = data.find(pat, pos)
            if pos < 0:
                break
            hits.append(pos)
            pos += 1
        stored[hex(va)] = hits
        check(not hits, f'stored pointer to {va:#x} appeared')

    rela = rela_map()
    slot_records = {}
    for slot, want in SLOTS.items():
        got = rela.get(slot)
        check(got is not None, f'slot {slot:#x} missing')
        if want[0] == 'relative':
            check(got[0] == 'relative' and
                  int(got[1], 16) == int(want[1], 16),
                  f'slot {slot:#x}: {got} != {want}')
        else:
            check(got == want, f'slot {slot:#x}: {got} != {want}')
        slot_records[hex(slot)] = {'kind': got[0], 'value': got[1]}
    addend_hits = sorted(
        hex(off) for off, (kind, val) in rela.items()
        if kind == 'relative' and int(val, 16) in needles)
    check(not addend_hits, f'rela addend names a needle: {addend_hits}')

    messages = {}
    for va, want in MESSAGES.items():
        raw = va_slice(data, secs, va, len(want))
        check(raw.decode() == want, f'message drift at {va:#x}')
        messages[hex(va)] = want

    locations = {}
    for struct_va, (path, line, col) in LOCATIONS.items():
        ptr_off = None
        for off, (kind, val) in rela.items():
            if off == struct_va and kind == 'relative':
                ptr_off = int(val, 16)
        check(ptr_off is not None,
              f'no rela file pointer for Location {struct_va:#x}')
        raw = va_slice(data, secs, ptr_off, len(path))
        check(raw.decode() == path,
              f'Location file drift at {struct_va:#x}')
        meta = va_slice(data, secs, struct_va + 8, 16)
        length, ln = struct.unpack_from('<QI', meta, 0)
        cl = struct.unpack_from('<I', meta, 12)[0]
        check(length == len(path) and ln == line and cl == col,
              f'Location meta drift at {struct_va:#x}')
        locations[hex(struct_va)] = {'path': path, 'line': line,
                                     'col': col}

    pins = {}
    for va, want_hex in PINS.items():
        raw = va_slice(data, secs, va, len(want_hex) // 2)
        check(raw.hex() == want_hex, f'pin drift at {va:#x}')
        pins[hex(va)] = want_hex

    data_sec = secs['.data']
    block_lo = GLOBALS['lock_orphan']
    block_hi = GLOBALS['globals_state'] + 8
    check(data_sec['addr'] <= block_lo and
          block_hi <= data_sec['addr'] + data_sec['size'],
          'globals block outside .data')
    initial = {}
    for va in range(block_lo, block_hi, 8):
        raw = va_slice(data, secs, va, 8)
        initial[hex(va)] = struct.unpack_from('<Q', raw, 0)[0]
    expected_initial = {
        '0x64fede0': 0, '0x64fede8': 0, '0x64fedf0': 4,
        '0x64fedf8': 0, '0x64fee00': 0, '0x64fee08': 0,
        '0x64fee10': 0, '0x64fee18': 1, '0x64fee20': 0,
        '0x64fee28': 0, '0x64fee30': 0, '0x64fee38': 3,
    }
    check(initial == expected_initial,
          f'globals initial values drift: {initial}')

    return {
        'work_item': WORK_ITEM,
        'artifact': {'size': TARGET_SIZE, 'sha256': TARGET_SHA256,
                     'snapshot': SNAPSHOT},
        'pinned_bodies': pinned,
        'call_census': call_records,
        'rip_refs': rip,
        'stored_ptr_refs': stored,
        'slots': slot_records,
        'messages': messages,
        'locations': locations,
        'pins': pins,
        'globals_initial': initial,
        'findings': FINDINGS,
        'open_edges': OPEN_EDGES,
    }


def exports(role):
    _exact_str(role, "role")
    va = BODIES[role]
    table = fde_table()
    fde = fde_of(table, va)
    out = subprocess.run(
        ['objdump', '-d', f'--start-address={va:#x}',
         f'--stop-address={fde[1]:#x}', str(TARGET)],
        capture_output=True, text=True, check=True).stdout
    lines = out.splitlines()
    lines[0] = f'{SNAPSHOT}:     file format elf64-x86-64'
    return '\n'.join(lines) + '\n'


def frame_lines():
    text = subprocess.run(
        ['readelf', '--debug-dump=frames', str(TARGET)],
        capture_output=True, text=True, check=True).stdout
    keep = []
    wanted = {hex(va)[2:].zfill(16) for va in BODIES.values()}
    for line in text.splitlines():
        m = re.search(r'pc=([0-9a-f]+)\.\.', line)
        if m and m.group(1) in wanted:
            keep.append(line + '\n')
    return keep


def generate(records):
    _exact_dict(records, "records")
    _exact_tables()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'records.json').write_text(
        json.dumps(records, indent=1, sort_keys=True) + '\n')
    for role in BODIES:
        (OUT / f'{role}.objdump.txt').write_text(exports(role))
    (OUT / 'frames.txt').write_text(''.join(frame_lines()))
    manifest = []
    for path in sorted(OUT.iterdir()):
        if path.name == 'MANIFEST.sha256':
            continue
        manifest.append(f'{sha(path.read_bytes())}  {path.name}\n')
    (OUT / 'MANIFEST.sha256').write_text(''.join(manifest))


def main(argv):
    _exact_argv(argv)
    _exact_tables()
    data = TARGET.read_bytes()
    records = analyze(data)
    if '--generate' in argv:
        generate(records)
        print(json.dumps({'generated': True}))
        return 0
    expected = json.loads((OUT / 'records.json').read_text())
    print(json.dumps({'matches': records == expected}))
    return 0 if records == expected else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
