#!/usr/bin/env python3
"""Classify .text gaps that no .eh_frame FDE covers and find validated references into them.

Static only: GNU objdump decodes bytes of the authenticated captured binary; nothing is executed.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

from elf_index import sections
from fde_extents import fde_extents
from gnu_binutils import validated_banner

ROOT = Path(__file__).resolve().parents[1]
SHT_RELA, SHT_NOBITS = 4, 8
SHF_WRITE, SHF_ALLOC = 1, 2
MAX_INSN = 15  # Longest x86-64 instruction in bytes.
RELOCATION_KINDS = {8: 'relative', 37: 'irelative'}  # R_X86_64_RELATIVE, R_X86_64_IRELATIVE
PREFIXES = {'data16', 'cs', 'ds'}
FILL_MNEMONICS = {'int3', 'nop', 'nopl', 'nopw'}
# Canonical NOP bodies after optional 0x66 prefixes and one optional 0x2e, longest first.
NOP_BODIES = [bytes.fromhex(h) for h in ('0f1f840000000000', '0f1f8000000000', '0f1f440000', '0f1f4000', '0f1f00', '90')]
# One validated reader for the whole objdump-output family: the --version
# banner, the raw instruction rows and the --no-show-raw-insn reference
# stream are read through the same grammar table, so a line can never be
# silently skipped as "not an instruction", a target can never be spelled
# two ways, and a non-GNU tool can never attest the decode. Canonical
# spellings are the positive controls: one file-format header, section and
# label lines, minimal lowercase hex addresses, and a branch/RIP target in
# exactly one spelling: `1030 <sym+0x10>` (symbol near), bare `1030`, or
# `0x1030` (no symbol) -- never the mixed `0x1030 <sym>` objdump does not
# print.
_ADDR = r'(?:0|[1-9a-f][0-9a-f]*)'  # minimal lowercase hex, no leading zeros
_SYMBOL = r'[^<>\s](?:[^<>]*[^<>\s])?'
_TARGET = rf'(?:({_ADDR})(?: <{_SYMBOL}>)?|0x({_ADDR}))'
_HEADER = re.compile(r'^.+:\s+file format \S+$')
_SECTION = re.compile(r'^Disassembly of section (\S+):$')
_LABEL = re.compile(rf'^([0-9a-f]{{16}}) <({_SYMBOL})>:$')
_INSN = re.compile(rf'^ *({_ADDR}):\t((?:[0-9a-f]{{2}} )+) *\t(\S.*)$')
_STREAM = re.compile(rf'^ *({_ADDR}):\t(\S.*)$')
_TARGET_RE = re.compile(rf'^{_TARGET}$')
_RIP_COMMENT = re.compile(rf' # {_TARGET}$')
_BRANCH_MNEMONICS = frozenset(
    'call jmp ja jae jb jbe jc je jg jge jl jle jna jnae jnb jnbe jnc jne jng '
    'jnge jnl jnle jno jnp jns jnz jo jp jpe jpo js jz jcxz jecxz jrcxz '
    'loop loope loopne loopnz loopz'.split())
# Prefix words objdump prints before a mnemonic; bnd/notrack only ever
# qualify the branches named here.
_TEXT_PREFIXES = frozenset({'data16', 'cs', 'ds', 'ss', 'es', 'fs', 'gs', 'bnd', 'notrack'})
_PREFIX_BRANCHES = {'bnd': {'call', 'jmp'}, 'notrack': {'jmp'}}
UNLISTED_ROLES = ('internal_jump', 'internal_pointer')
LIMITATIONS = ('An island is the non-fill bytes between int3 runs in one FDE gap, decoded by objdump from the '
               'gap start; it is not a validated function boundary. References are direct branches and '
               'RIP-relative operands from a linear objdump sweep of .text, each re-decoded from its containing '
               'FDE or gap, plus RELATIVE/IRELATIVE relocation addends and RIP-relative reads of those '
               'relocation slots. Computed, register-indirect and '
               'relative jump-table targets are not followed, so an unreferenced island is not proven dead. '
               'Only FDE-covered code and relocation slots can make an entry: island bytes may be data decoded '
               'as instructions, and a pointer to a non-endbr64 address may address data. No island is '
               'attributed to a library or component.')


def _exact_json_value(value, path="$"):
    """Return value as an exact JSON value or refuse it.

    Evidence packets must not silently rewrite what the analysis
    produced: json.dumps by default emits the invalid JSON tokens
    NaN/Infinity, coerces non-string dict keys to strings (so 1 and
    True collide and one entry silently overwrites the other), and
    passes lone-surrogate escapes through to the packet file.  Only
    exact JSON values are accepted here; anything else is refused
    before any packet text is produced.
    """
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return value
    if kind is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError(
                "exact JSON packet refuses non-finite float at %s: %r"
                % (path, value))
        return value
    if kind is str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError(
                "exact JSON packet refuses lone surrogate at %s" % path)
        return value
    if kind is list or kind is tuple:
        return [_exact_json_value(item, "%s[%d]" % (path, index))
                for index, item in enumerate(value)]
    if kind is dict:
        exact = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(
                    "exact JSON packet refuses non-string key at %s: %r "
                    "(json.dumps would coerce it and colliding keys "
                    "would silently overwrite each other)" % (path, key))
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise ValueError(
                    "exact JSON packet refuses lone-surrogate key at %s"
                    % path)
            exact[key] = _exact_json_value(item, "%s.%s" % (path, key))
        return exact
    raise ValueError(
        "exact JSON packet refuses %s at %s: %r (it has no exact JSON "
        "form and must not be stringified into the packet)"
        % (kind.__name__, path, value))


def _exact_json_text(value, **kwargs):
    """json.dumps for evidence packets, with exactness enforced first.

    Well-formed packets render byte-for-byte as json.dumps rendered
    them; fabricated values are refused with ValueError instead of
    being written as invalid or lossy JSON.  A default= stringifier
    is dropped: after exact validation it could only mask a value
    that should have been refused.
    """
    kwargs.pop("default", None)
    kwargs["allow_nan"] = False
    return json.dumps(_exact_json_value(value), **kwargs)


def objdump_version(objdump):
    """The validated GNU objdump banner line; anything else attests nothing."""
    proc = subprocess.run([objdump, '--version'], capture_output=True, text=True, errors='replace')
    banner = validated_banner('objdump', proc.stdout) if proc.returncode == 0 else None
    if banner is None:
        lines = [line for line in (proc.stdout or '').splitlines() if line.strip()]
        raise ValueError(f'objdump is not GNU binutils (got {lines[0] if lines else "(empty --version)"!r})')
    return banner


class _ObjdumpReader:
    """Classify every objdump output line; an unclassified line is an error.

    The old readers skipped any line their regex missed, so a truncated
    final instruction, an uppercase-hex row or a second file-format header
    (a concatenated decode of another binary) vanished silently and the
    remaining rows still classified gaps and counted references.
    """

    def __init__(self):
        self.seen_header = False
        self.sections = set()
        self.labels = set()
        self.pending_labels = []
        self.rows = 0
        self.last_row_end = None

    def feed(self, line):
        """Return (kind, match) for one line, or raise ValueError."""
        if line == '':
            return 'blank', None
        if _HEADER.match(line):
            if self.seen_header or self.sections or self.labels or self.rows:
                raise ValueError(f'Misplaced or duplicate objdump header: {line!r}')
            self.seen_header = True
            return 'header', None
        match = _SECTION.match(line)
        if match:
            if match.group(1) in self.sections:
                raise ValueError(f'Duplicate objdump section block: {line!r}')
            self.sections.add(match.group(1))
            return 'section', match
        match = _LABEL.match(line)
        if match:
            va, symbol = int(match.group(1), 16), match.group(2)
            if (va, symbol) in self.labels:
                raise ValueError(f'Duplicate objdump label: {line!r}')
            self.labels.add((va, symbol))
            self.pending_labels.append(va)
            return 'label', match
        match = _INSN.match(line) or _STREAM.match(line)
        if match:
            va = int(match.group(1), 16)
            if va >= 1 << 64:
                raise ValueError(f'Objdump address out of range: {line!r}')
            self.pending_labels = []
            return 'insn', match
        raise ValueError(f'Unrecognized objdump line: {line!r}')

    def row(self, va, size):
        self.rows += 1
        self.last_row_end = va + size

    def finish(self):
        if self.pending_labels and self.rows:
            raise ValueError('Objdump output ends at a label with no instruction row')
        if not self.rows:
            raise ValueError('Objdump output has no instruction rows')


def _instruction_text(raw_text, line):
    if any(ord(ch) < 0x20 and ch != '\t' for ch in raw_text):
        raise ValueError(f'Control character in objdump instruction text: {line!r}')
    return ' '.join(raw_text.split())


def parse_instructions(text):
    """Parse `objdump -d -z --insn-width=15` lines into address, raw bytes and decoded text."""
    reader = _ObjdumpReader()
    rows = []
    for line in text.splitlines():
        kind, match = reader.feed(line)
        if kind != 'insn':
            continue
        if len(match.groups()) != 3:
            raise ValueError(f'Instruction line without raw bytes: {line!r}')
        raw = bytes.fromhex(match.group(2))
        if not 1 <= len(raw) <= MAX_INSN:
            raise ValueError(f'Instruction wider than {MAX_INSN} bytes: {line!r}')
        va = int(match.group(1), 16)
        if rows and va != rows[-1]['va'] + len(rows[-1]['raw']):
            raise ValueError(f'Non-contiguous decode at {va:#x}')
        rows.append({'va': va, 'raw': raw, 'text': _instruction_text(match.group(3), line)})
        reader.row(va, len(raw))
    reader.finish()
    return rows


def decode(binary, start, end, objdump='objdump'):
    command = [objdump, '-d', '-z', '--insn-width=15', f'--start-address={start:#x}',
               f'--stop-address={end:#x}', str(binary)]
    rows = parse_instructions(subprocess.check_output(command, text=True))
    if not rows or rows[0]['va'] != start:
        raise ValueError(f'Decode does not start at {start:#x}')
    return rows


def is_fill(text):
    words = text.split()
    while words and words[0] in PREFIXES:
        words.pop(0)
    return bool(words) and (words[0] in FILL_MNEMONICS or words == ['xchg', '%ax,%ax'])


def is_invalid(text):
    return '(bad)' in text or text.startswith('.byte')


def fill_length(raw, pos):
    """Independent byte matcher: length of an int3 or canonical NOP at raw[pos], else 0."""
    if raw[pos] == 0xcc:
        return 1
    cursor = pos
    while cursor < len(raw) and raw[cursor] == 0x66 and cursor - pos < 13:
        cursor += 1
    if cursor < len(raw) and raw[cursor] == 0x2e:
        cursor += 1
    for body in NOP_BODIES:
        if raw.startswith(body, cursor):
            return cursor + len(body) - pos
    return 0


def leading_fill(raw):
    pos = 0
    while pos < len(raw):
        step = fill_length(raw, pos)
        if not step:
            break
        pos += step
    return pos


def classify(raw, start, rows):
    """Class one gap from its decode and split its non-fill bytes into int3-separated islands.

    `rows` may run past the gap (objdump truncates an instruction at --stop-address into `.byte`,
    so the caller decodes MAX_INSN bytes further). The gap end must then be an instruction start.
    The independent byte matcher must agree with objdump on where leading fill stops.
    """
    end = start + len(raw)
    aligned = any(r['va'] == end for r in rows) or rows[-1]['va'] + len(rows[-1]['raw']) == end
    rows = [r for r in rows if r['va'] < end]
    code = [r for r in rows if not is_fill(r['text'])]
    result = {'start': start, 'end': end, 'leading_fill_bytes': (code[0]['va'] if code else end) - start,
              'fill_instruction_bytes': sum(len(r['raw']) for r in rows if is_fill(r['text'])),
              'decode_ends_at_gap_end': aligned}
    result['byte_matcher_agrees'] = leading_fill(raw) == result['leading_fill_bytes']
    starts = {r['va']: r['text'] for r in rows}
    islands, current = [], []
    for row in rows + [None]:
        if row is not None and row['text'] != 'int3':
            current.append(row)
            continue
        while current and is_fill(current[-1]['text']):
            current.pop()
        while current and is_fill(current[0]['text']):
            current.pop(0)
        if current:
            lower, upper = current[0]['va'], current[-1]['va'] + len(current[-1]['raw'])
            body = raw[lower - start:upper - start]
            islands.append({'start': lower, 'end': upper, 'gap_start': start, 'starts': starts,
                            'sha256': hashlib.sha256(body).hexdigest(), 'instructions': len(current),
                            'invalid_encodings': sum(is_invalid(r['text']) for r in current),
                            'zero_bytes_only': not body.strip(b'\0'),
                            'endbr64': [r['va'] for r in current if r['text'] == 'endbr64']})
        current = []
    if not islands:
        result['class'] = 'fill'
    elif all(i['zero_bytes_only'] for i in islands):
        result['class'] = 'zero_bytes'
    else:
        result['class'] = 'non_fill'
    result['islands'] = len(islands)
    return result, islands


def island_index(islands, target):
    index = bisect.bisect_right([i['start'] for i in islands], target) - 1
    return index if index >= 0 and target < islands[index]['end'] else None


def _target_value(match):
    value = int(match.group(1) or match.group(2), 16)
    if value >= 1 << 64:
        raise ValueError(f'Objdump target out of range: {match.group(0)!r}')
    return value


def _reference_target(text):
    """(kind, target) for one instruction text, or None; malformed raises.

    A branch-like or RIP-relative text that does not spell its target in
    the one canonical form is an error, never a silently lost reference:
    the old regexes accepted `jzz`, `bnd jne`, the mixed `0x2000 <x>`
    spelling and trailing junk, and dropped `call 2000garbage` entirely.
    """
    words = text.split(' ')
    prefixes = []
    while words and words[0] in _TEXT_PREFIXES:
        prefixes.append(words.pop(0))
    if not words:
        raise ValueError(f'Objdump instruction is only prefixes: {text!r}')
    mnemonic, operand = words[0], ' '.join(words[1:])
    for prefix in prefixes:
        allowed = _PREFIX_BRANCHES.get(prefix)
        if allowed is not None and mnemonic not in allowed:
            raise ValueError(f'Objdump prefix {prefix} cannot qualify {mnemonic}: {text!r}')
    rip = _RIP_COMMENT.search(text)
    if '(%rip)' in text:
        if rip is None or text.count(' # ') != 1:
            raise ValueError(f'RIP-relative operand without one canonical target comment: {text!r}')
        if mnemonic in _BRANCH_MNEMONICS and not operand.startswith('*'):
            raise ValueError(f'Direct branch with a RIP-relative comment: {text!r}')
        return 'rip', _target_value(rip)
    if ' # ' in text:
        raise ValueError(f'Objdump target comment without a RIP-relative operand: {text!r}')
    if mnemonic in _BRANCH_MNEMONICS:
        if operand.startswith('*'):
            return None  # Indirect branch: no direct target to read.
        match = _TARGET_RE.match(operand)
        if match is None:
            raise ValueError(f'Malformed direct-branch target: {text!r}')
        return ('call' if mnemonic == 'call' else 'jump'), _target_value(match)
    if mnemonic.startswith(('j', 'loop')):
        raise ValueError(f'Unknown branch mnemonic: {text!r}')
    return None


def stream_references(lines, islands, slots=None):
    """Direct-branch and RIP-relative operands whose target lies inside an island.

    A RIP-relative operand that addresses a relocation slot in `slots` is a read of that pointer.
    """
    slots = slots or {}
    lowers = [i['start'] for i in islands]
    reader = _ObjdumpReader()
    found = []
    previous_va = None
    for line in lines:
        kind, match = reader.feed(line.rstrip('\n'))
        if kind != 'insn':
            continue
        if len(match.groups()) != 2:
            raise ValueError(f'Stream line carries raw bytes: {line!r}')
        source = int(match.group(1), 16)
        if previous_va is not None and source <= previous_va:
            raise ValueError(f'Objdump stream does not advance at {source:#x}')
        previous_va = source
        reader.row(source, 1)
        text = _instruction_text(match.group(2), line)
        reference = _reference_target(text)
        if reference is None:
            continue
        kind, target = reference
        if kind == 'rip' and target in slots:
            pointer = slots[target]
            found.append({'source': source, 'target': pointer['target'], 'kind': 'slot_read',
                          'slot': target, 'text': text, 'island': pointer['island']})
            continue
        index = bisect.bisect_right(lowers, target) - 1
        if index >= 0 and target < islands[index]['end']:
            found.append({'source': source, 'target': target, 'kind': kind, 'text': text,
                          'island': islands[index]['start']})
    reader.finish()
    return found


def relocation_references(data, secs, islands):
    """RELATIVE and IRELATIVE relocations whose addend lies inside an island."""
    found, seen = [], set()
    for section in secs:
        if section['type'] != SHT_RELA:
            continue
        if section['size'] % 24:
            raise ValueError(f'{section["name"]} size is not a multiple of 24')
        for pos in range(section['offset'], section['offset'] + section['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, pos)
            kind = RELOCATION_KINDS.get(info & 0xffffffff)
            if kind is None:
                continue
            # analyze() resolves slot reads through {source: pointer},
            # so a second credited relocation for one slot would
            # silently decide which target every read of it names.
            if slot in seen:
                raise ValueError(f'Duplicate relocation slot: {slot:#x}')
            seen.add(slot)
            index = island_index(islands, addend)
            if index is not None:
                found.append({'source': slot, 'target': addend, 'kind': kind, 'text': section['name'],
                              'island': islands[index]['start']})
    return found


def container(secs, va):
    """The allocated, file-backed section holding `va`; NOBITS .tbss overlaps later addresses."""
    for section in secs:
        if (section['type'] != SHT_NOBITS and section['flags'] & SHF_ALLOC
                and section['address'] <= va < section['address'] + section['size']):
            return section
    return None


def role(ref, island):
    """Entry: from FDE-covered code or a relocation slot, a branch or an endbr64-targeting pointer.

    Island bytes may be data decoded as instructions, so island sources never make an entry.
    """
    if not ref['validated']:
        return 'source_not_confirmed'
    if not ref['target_is_instruction_start']:
        return 'target_not_instruction_start'
    if ref['container'].startswith('island:'):
        if ref['container'] != f'island:{island["start"]:#x}' or ref['kind'] == 'slot_read':
            return 'from_other_island'
        return {'call': 'internal_call', 'jump': 'internal_jump'}.get(ref['kind'], 'internal_pointer')
    if ref['kind'] == 'slot_read':
        return 'slot_reader'
    if ref['kind'] in ('call', 'jump') or ref['target_is_endbr64']:
        return 'entry'
    return 'pointer_without_landing_pad'


def validate(binary, refs, ordered, islands, secs, objdump='objdump'):
    """Confirm each code source is the same instruction in a decode from its FDE or gap start."""
    starts = [f['start'] for f in ordered]
    max_span = max((f['end'] - f['start'] for f in ordered), default=0)
    by_start = {i['start']: i for i in islands}
    decoded = {}
    for ref in refs:
        island = by_start[ref['island']]
        ref['target_is_instruction_start'] = ref['target'] in island['starts']
        ref['target_is_endbr64'] = island['starts'].get(ref['target']) == 'endbr64'
        if ref['kind'] in RELOCATION_KINDS.values():
            slot = container(secs, ref['source'])
            if slot is None or not slot['flags'] & SHF_WRITE:
                raise ValueError(f'Relocation slot {ref["source"]:#x} is not in a writable section')
            ref['container'], ref['validated'] = f'section:{slot["name"]}', True
        else:
            owner = island_index(islands, ref['source'])
            # FDE extents may nest or overlap (fde_extents sweeps them
            # that way), so the last FDE starting at or before the source
            # need not be the one containing it: a source in an outer FDE
            # past a nested FDE's end is still FDE-covered. Scan back
            # over earlier starts that could still reach the source,
            # keeping the latest-start containing FDE when several do.
            index = bisect.bisect_right(starts, ref['source']) - 1
            fde = None
            while index >= 0 and ordered[index]['start'] + max_span > ref['source']:
                if ref['source'] < ordered[index]['end']:
                    fde = ordered[index]
                    break
                index -= 1
            if owner is not None:
                ref['container'] = f'island:{islands[owner]["start"]:#x}'
                ref['validated'] = islands[owner]['starts'].get(ref['source']) == ref['text']
            elif fde is not None:
                key = (fde['start'], fde['end'])
                if key not in decoded:
                    rows = decode(binary, fde['start'], fde['end'], objdump)
                    decoded[key] = {r['va']: r['text'] for r in rows}
                ref['container'] = f'fde:{fde["start"]:#x}'
                ref['validated'] = decoded[key].get(ref['source']) == ref['text']
            else:
                ref['container'], ref['validated'] = 'outside_fde_and_islands', False
        ref['role'] = role(ref, island)
    return refs


def analyze(binary, objdump='objdump'):
    objdump_version(objdump)  # Identity first: never trust a non-GNU decode.
    data = binary.read_bytes()
    secs = sections(data)
    fde_summary, ordered, gaps = fde_extents(data)
    by_name = {s['name']: s for s in secs}
    classes, islands = [], []
    for gap in gaps:
        if gap['int3_only']:
            continue
        section = by_name[gap['section']]
        offset = section['offset'] + gap['start'] - section['address']
        raw = data[offset:offset + gap['end'] - gap['start']]
        stop = min(gap['end'] + MAX_INSN, section['address'] + section['size'])
        result, found = classify(raw, gap['start'], decode(binary, gap['start'], stop, objdump))
        classes.append(result)
        islands += found
    pointers = relocation_references(data, secs, islands)
    command = [objdump, '-d', '-z', '--no-show-raw-insn', '-j', '.text', str(binary)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
        refs = stream_references(proc.stdout, islands, {p['source']: p for p in pointers})
        if proc.wait() != 0:
            raise ValueError('Full .text disassembly failed')
    refs = validate(binary, refs + pointers, ordered, islands, secs, objdump)
    refs.sort(key=lambda r: (r['target'], r['source'], r['kind']))
    return data, fde_summary, classes, islands, refs


def island_row(island, refs):
    mine = [r for r in refs if r['island'] == island['start']]
    entries = sorted({r['target'] for r in mine if r['role'] == 'entry'})
    pointers = sorted({r['target'] for r in mine if r['role'] == 'pointer_without_landing_pad'})
    if island['zero_bytes_only']:
        kind = 'zero_bytes'
    elif entries:
        kind = 'entered'
    elif pointers:
        kind = 'pointer_operand_only'
    else:
        kind = 'unreferenced'
    reached = set(entries) | {r['target'] for r in mine if r['role'] == 'internal_call'}
    return {'start_va': hex(island['start']), 'end_va': hex(island['end']), 'gap_va': hex(island['gap_start']),
            'bytes': island['end'] - island['start'], 'class': kind, 'sha256': island['sha256'],
            'instructions': island['instructions'], 'invalid_encodings': island['invalid_encodings'],
            'endbr64': len(island['endbr64']),
            'endbr64_not_entered': len([v for v in island['endbr64'] if v not in reached]),
            'entrypoints': [hex(v) for v in entries],
            'entrypoints_with_slot_reader': [hex(v) for v in sorted({r['target'] for r in mine
                                                                     if r['role'] == 'slot_reader'})],
            'pointer_targets_without_landing_pad': [hex(v) for v in pointers],
            'roles': dict(sorted(collections.Counter(r['role'] for r in mine).items()))}


def report(data, fde_summary, classes, islands, refs, version):
    counts = collections.Counter()
    for item in classes:
        counts[f'{item["class"]}_gaps'] += 1
        counts[f'{item["class"]}_bytes'] += item['end'] - item['start']
    rows = [island_row(island, refs) for island in islands]
    return {'binary_sha256': hashlib.sha256(data).hexdigest(), 'objdump': version,
            'fde_other_bytes_gaps': fde_summary['same_section_gaps']['other_bytes_gaps'],
            'classified_gaps': len(classes), 'gap_classes': dict(sorted(counts.items())),
            'byte_matcher_disagreements': sum(not c['byte_matcher_agrees'] for c in classes),
            'gaps_whose_decode_overruns_the_gap': sum(not c['decode_ends_at_gap_end'] for c in classes),
            'island_classes': dict(sorted(collections.Counter(r['class'] for r in rows).items())),
            'reference_roles': dict(sorted(collections.Counter(f'{r["kind"]}:{r["role"]}' for r in refs).items())),
            'islands': rows, 'captured_binary_executed': False, 'limitations': LIMITATIONS}


def write(prefix, summary, classes, refs):
    prefix.parent.mkdir(parents=True, exist_ok=True)
    with prefix.with_name(prefix.name + '-gap-classes.tsv').open('w', newline='') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(['gap_start_va', 'gap_end_va', 'size', 'class', 'islands', 'leading_fill_bytes',
                         'fill_instruction_bytes', 'byte_matcher_agrees', 'decode_ends_at_gap_end'])
        for c in classes:
            writer.writerow([hex(c['start']), hex(c['end']), c['end'] - c['start'], c['class'], c['islands'],
                             c['leading_fill_bytes'], c['fill_instruction_bytes'],
                             str(c['byte_matcher_agrees']).lower(), str(c['decode_ends_at_gap_end']).lower()])
    with prefix.with_name(prefix.name + '-gap-xrefs.tsv').open('w', newline='') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(['target_va', 'island_va', 'kind', 'role', 'source_va', 'source_container', 'validated',
                         'target_is_instruction_start', 'target_is_endbr64', 'source_instruction'])
        for r in refs:
            if r['role'] in UNLISTED_ROLES:
                continue  # Internal jumps and pointer operands are counted per island, not listed.
            text = re.sub(r' <[^>]*>', '', r['text'])  # Nearest-symbol annotations are not evidence.
            writer.writerow([hex(r['target']), hex(r['island']), r['kind'], r['role'], hex(r['source']),
                             r['container'], *(str(r[k]).lower() for k in
                                               ('validated', 'target_is_instruction_start', 'target_is_endbr64')),
                             text])
    prefix.with_name(prefix.name + '-gap-classes.json').write_text(_exact_json_text(summary, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', choices=['115'], default='115')
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'work/index')
    parser.add_argument('--objdump', default='objdump')
    args = parser.parse_args()
    from artifacts import check, manifest_item
    rel = f'artifacts/node/{args.release}/hl-node'
    item = manifest_item(ROOT, rel)
    check(ROOT / rel, item)
    data, fde_summary, classes, islands, refs = analyze(ROOT / rel, args.objdump)
    if len(classes) != fde_summary['same_section_gaps']['other_bytes_gaps']:
        raise ValueError('Classified gap count differs from the FDE decoder')
    summary = report(data, fde_summary, classes, islands, refs, objdump_version(args.objdump))
    write(args.output_dir / f'node-{args.release}', summary, classes, refs)
    print(json.dumps({k: v for k, v in summary.items() if k != 'islands'}, indent=2))


if __name__ == '__main__':
    main()
