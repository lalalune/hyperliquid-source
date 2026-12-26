#!/usr/bin/env python3
"""Re-derive the node #115 FDE census for .text starts in band 3c."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-001-node115-fde-band3c-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
PACKET_NAME = 'RE-001-node115-fde-band3c-census'
BAND_START = 0x3A80000
BAND_END = 0x3AC0000
REQUIRED = ('README.md', 'evidence.json', 'frames.txt', 'window.txt', 'tools.json', 'MANIFEST.sha256')
# One validated identity reader for the whole census family: section flags,
# FDE/CIE record identity, objdump decoding and the saved packet are all read
# through the exact grammars below, never token-scraped or substring-matched.
_SHT_PROGBITS = 1
_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4
# GNU objdump pads the byte column to seven bytes of "xx ", so a row with exactly
# seven bytes has one space before the tab.
_ROW = re.compile(r'^( *)([0-9a-f]+):(\t| )((?:[0-9a-f]{2} )*[0-9a-f]{2})'
                  r'(?:(?: {2,}[ \t]*| ?\t[ \t]*)(\S.*))?[ \t]*$')
_MNEMONIC = re.compile(r'^\.?[a-z][a-z0-9]*(?:\.[a-z0-9]+)*$')
_PREFIXES = frozenset(('lock', 'rep', 'repz', 'repne', 'repnz', 'data16',
                       'rex', 'rex.W', 'rex.R', 'rex.X', 'rex.B'))
_LABEL = re.compile(r'^([0-9a-f]{16}) <([^<>\s]+)>:$')
_HEX_ID = re.compile(r'^0x(?:0|[1-9a-f][0-9a-f]*)$')
_OBJDUMP_VERSION = re.compile(
    r'^(?:GNU objdump \(GNU Binutils[^)]*\) \d+\.\d+(?:\.\d+)?'
    r'|Apple LLVM version \d+\.\d+\.\d+'
    r'|LLVM version \d+\.\d+\.\d+)$')
_PYTHON_VERSION = re.compile(r'^3\.\d+\.\d+$')
_TOOLS_INVOCATION = 'objdump -d --start-address=<FDE start> --stop-address=<FDE end>'
_TOOLS_PARSER = 'tools/elf_index.py + tools/fde_extents.py'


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


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def run(command, cwd=None):
    result = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        raise AssertionError('command failed: %s: %s' % (' '.join(command), result.stderr.strip()))
    return result.stdout


def target_sections(data):
    found = sections(data)
    picked = {}
    for name, wanted, banned in (
            ('.text', _SHF_ALLOC | _SHF_EXECINSTR, _SHF_WRITE),
            ('.eh_frame', _SHF_ALLOC, _SHF_WRITE | _SHF_EXECINSTR)):
        named = [section for section in found if section['name'] == name]
        if len(named) != 1:
            raise AssertionError('expected unique file-backed .text and .eh_frame sections')
        section = named[0]
        if (section['type'] != _SHT_PROGBITS or section['size'] <= 0
                or section['flags'] & wanted != wanted or section['flags'] & banned):
            raise AssertionError('%s section identity mismatch: type=%r flags=%r' %
                                 (name, section['type'], section['flags']))
        picked[name] = section
    return found, picked['.text'], picked['.eh_frame']


def checked_rows(data, found, text, frames=None):
    _, fdes = eh_frame_records(data, found)
    rows = sorted((fde for fde in fdes if BAND_START <= fde['start'] < BAND_END),
                  key=lambda fde: (fde['start'], fde['end'], fde['fde']))
    if not rows:
        raise AssertionError('no FDE starts in band 3c')
    previous = None
    seen_fde = set()
    for fde in rows:
        start, end = fde['start'], fde['end']
        for key in ('start', 'end', 'fde', 'cie'):
            if type(fde[key]) is not int:
                raise AssertionError('FDE %s is not an integer: %r' % (key, fde[key]))
        if fde['fde'] in seen_fde or fde['cie'] == fde['fde']:
            raise AssertionError('duplicate or self-referential FDE record: %x' % fde['fde'])
        seen_fde.add(fde['fde'])
        if frames is not None:
            for key in ('fde', 'cie'):
                if not frames['address'] <= fde[key] < frames['address'] + frames['size']:
                    raise AssertionError('FDE %s record outside .eh_frame: %x' % (key, fde[key]))
        if end <= start:
            raise AssertionError('empty FDE: %x..%x' % (start, end))
        if not text['address'] <= start < end <= text['address'] + text['size']:
            raise AssertionError('FDE outside .text: %x..%x' % (start, end))
        if previous is not None:
            if start == previous['start']:
                raise AssertionError('duplicate FDE start: %x' % start)
            if start < previous['end']:
                raise AssertionError('overlapping FDE ranges: %x < %x' % (start, previous['end']))
        previous = fde
    return rows


def record_bytes(data, section, address):
    offset = section['offset'] + address - section['address']
    # Bounds were checked only against the section's declared
    # size, never against the bytes actually present: a file
    # truncated inside the section either died with a raw
    # struct.error on the length header or, worse, returned a
    # silently short record slice whose hash then entered the
    # census as if it were the whole FDE/CIE record.
    if (offset < section['offset']
            or offset + 4 > section['offset'] + section['size']
            or offset + 4 > len(data)):
        raise AssertionError('DWARF record header outside section: %x' % address)
    length = struct.unpack_from('<I', data, offset)[0]
    if (length < 4 or length == 0xFFFFFFFF
            or offset + 4 + length > section['offset'] + section['size']
            or offset + 4 + length > len(data)):
        raise AssertionError('unsupported or truncated DWARF record: %x' % address)
    return data[offset:offset + 4 + length]


def _read_row(line):
    match = _ROW.match(line)
    if not match or len(match.group(1)) > 8:
        raise AssertionError('malformed objdump row: %r' % line)
    address_text = match.group(2)
    if len(address_text) > 1 and address_text.startswith('0'):
        raise AssertionError('non-canonical objdump address: %r' % line)
    raw = bytes.fromhex(match.group(4).replace(' ', ''))
    tail = match.group(5)
    if tail is None:
        return int(address_text, 16), raw, False
    if any(not 0x20 <= ord(char) <= 0x7E and char != '\t' for char in tail):
        raise AssertionError('non-printable objdump row: %r' % line)
    fields = re.split(r'\t| +', tail, maxsplit=1)
    mnemonic = fields[0]
    if mnemonic in _PREFIXES and len(fields) == 2:
        fields = re.split(r'\t| +', fields[1], maxsplit=1)
        mnemonic = fields[0]
    if not _MNEMONIC.match(mnemonic):
        raise AssertionError('malformed objdump mnemonic: %r' % line)
    if len(fields) == 2 and (not fields[1] or fields[1] != fields[1].strip()
                             or '\t' in fields[1]):
        raise AssertionError('malformed objdump operands: %r' % line)
    return int(address_text, 16), raw, True


def _checked_rows(rows):
    """Rows must decode one contiguous byte stream, instruction by instruction."""
    if not rows:
        raise AssertionError('no objdump rows')
    cursor = None
    group = 0
    for address, raw, has_instruction in rows:
        if cursor is not None and address != cursor:
            raise AssertionError('objdump rows are not contiguous: %x != %x' % (address, cursor))
        if has_instruction:
            group = len(raw)
        else:
            if cursor is None:
                raise AssertionError('objdump continuation row before any instruction')
            group += len(raw)
        if group > 15:
            raise AssertionError('objdump instruction longer than 15 bytes at %x' % address)
        cursor = address + len(raw)
    return rows


def objdump_rows(text):
    """Yield address, bytes, and whether a row contains decoded instruction text."""
    rows = []
    for line in text.splitlines():
        if (not line or line.startswith('Disassembly of section ')
                or _LABEL.match(line) or 'file format elf64-x86-64' in line):
            continue
        rows.append(_read_row(line))
    yield from _checked_rows(rows)


def parse_objdump(text):
    """Count mnemonic-bearing address rows; byte-only continuation rows are not instructions."""
    if not text.endswith('\n') or '\r' in text:
        raise AssertionError('objdump rows must be newline-terminated')
    lines = text.splitlines()
    if any(not line for line in lines):
        raise AssertionError('blank line inside objdump rows')
    rows = _checked_rows([_read_row(line) for line in lines])
    addresses = [address for address, raw, has in rows if has]
    return addresses, sum(len(raw) for address, raw, has in rows)


def _read_objdump_output(text, start, end, display_path=None, text_address=None):
    """Read one whole objdump invocation: banner, .text label, contiguous rows."""
    if not text.endswith('\n') or '\r' in text:
        raise AssertionError('objdump output must be newline-terminated')
    lines = text.splitlines()
    banners = []
    if display_path is not None:
        banners = ['%s:\tfile format elf64-x86-64' % display_path,
                   '%s:     file format elf64-x86-64' % display_path]
    index = 0
    if index < len(lines) and lines[index] == '':
        index += 1
    if index >= len(lines) or (banners and lines[index] not in banners) or (
            not banners and not re.match(r'^\S+:(?:\t|     )file format elf64-x86-64$',
                                         lines[index])):
        raise AssertionError('objdump banner does not name the target')
    index += 1
    while index < len(lines) and lines[index] == '':
        index += 1
    if index >= len(lines) or lines[index] != 'Disassembly of section .text:':
        raise AssertionError('objdump output is not the .text section')
    index += 1
    while index < len(lines) and lines[index] == '':
        index += 1
    label = _LABEL.match(lines[index]) if index < len(lines) else None
    if not label:
        raise AssertionError('objdump output has no section label')
    label_address, symbol = int(label.group(1), 16), label.group(2)
    if label_address != start and not (symbol == '.text'
                                       and (text_address is None
                                            or label_address == text_address)):
        raise AssertionError('objdump label does not name the requested range')
    rows = _checked_rows([_read_row(line) for line in lines[index + 1:]])
    if rows[0][0] != start or not rows[0][2]:
        raise AssertionError('objdump decoding does not start at %x' % start)
    total = sum(len(raw) for address, raw, has in rows)
    if total != end - start:
        raise AssertionError('objdump decoded %d bytes for %x..%x (%d expected)' %
                             (total, start, end, end - start))
    return rows


def disassemble(target, start, end):
    objdump = shutil.which('objdump')
    if not objdump:
        raise AssertionError('objdump is required to derive instruction counts')
    resolved = Path(target).resolve()
    try:
        display_path = str(resolved.relative_to(ROOT.resolve()))
        cwd = ROOT
    except ValueError:
        display_path = str(resolved)
        cwd = None
    output = run([objdump, '-d', '--start-address=0x%x' % start,
                  '--stop-address=0x%x' % end, display_path], cwd=cwd)
    rows = _read_objdump_output(output, start, end, display_path=display_path)
    addresses = [address for address, raw, has in rows if has]
    return output, len(addresses), end - start


def derive(target):
    target = Path(target)
    if target.stat().st_size != TARGET_SIZE:
        raise AssertionError('target size mismatch')
    data = target.read_bytes()
    target_sha = sha256(data)
    if target_sha != TARGET_SHA256:
        raise AssertionError('target SHA-256 mismatch: %s' % target_sha)
    found, text, frame_section = target_sections(data)
    rows = checked_rows(data, found, text, frame_section)
    evidence_rows = []
    raw_frame_lines = []
    for fde in rows:
        start, end = fde['start'], fde['end']
        offset = text['offset'] + start - text['address']
        body = data[offset:offset + end - start]
        if len(body) != end - start:
            raise AssertionError('short body for FDE %x..%x' % (start, end))
        _, instruction_count, decoded_bytes = disassemble(target, start, end)
        fde_raw = record_bytes(data, frame_section, fde['fde'])
        cie_raw = record_bytes(data, frame_section, fde['cie'])
        if struct.unpack_from('<I', cie_raw, 4)[0] != 0:
            raise AssertionError('CIE record %x has a non-zero CIE id' % fde['cie'])
        cie_pointer = struct.unpack_from('<I', fde_raw, 4)[0]
        if fde['fde'] + 4 - cie_pointer != fde['cie']:
            raise AssertionError('FDE %x CIE pointer does not name CIE %x' %
                                 (fde['fde'], fde['cie']))
        evidence_rows.append({
            'fde_va': hex(fde['fde']), 'cie_va': hex(fde['cie']),
            'start': hex(start), 'end': hex(end), 'body_size': len(body),
            'body_sha256': sha256(body), 'instruction_count': instruction_count,
            'decoded_bytes': decoded_bytes, 'fde_sha256': sha256(fde_raw),
            'cie_sha256': sha256(cie_raw),
        })
        raw_frame_lines.append('fde=%s cie=%s range=%s..%s bytes=%d fde_raw=%s' %
                               (hex(fde['fde']), hex(fde['cie']), hex(start), hex(end),
                                len(fde_raw), fde_raw.hex()))
    smallest = min(evidence_rows, key=lambda row: (row['body_size'], int(row['start'], 16)))
    start, end = int(smallest['start'], 16), int(smallest['end'], 16)
    window_bytes = min(16, end - start)
    offset = text['offset'] + start - text['address']
    prologue = data[offset:offset + window_bytes]
    window_output, _, _ = disassemble(target, start, min(end, start + 64))
    version_line = run([shutil.which('objdump') or 'objdump', '--version']).splitlines()[0]
    if not _OBJDUMP_VERSION.match(version_line):
        raise AssertionError('unrecognised objdump version banner: %r' % version_line)
    evidence = {
        'packet': PACKET_NAME, 'target': 'node115', 'target_size': TARGET_SIZE,
        'target_sha256': target_sha, 'component_allocation': 'foundation',
        'band': {'start': hex(BAND_START), 'end': hex(BAND_END), 'rule': 'FDE start in half-open band'},
        'text': {'address': hex(text['address']), 'offset': hex(text['offset']), 'size': hex(text['size'])},
        'fde_count': len(evidence_rows), 'fdes': evidence_rows,
        'smallest': {'start': smallest['start'], 'end': smallest['end'],
                     'body_size': smallest['body_size'], 'body_sha256': smallest['body_sha256'],
                     'instruction_count': smallest['instruction_count'], 'prologue_hex': prologue.hex()},
        'limitations': ['FDE extents are unwind descriptions, not validated function boundaries.',
                        'No behavior, source name, component ownership, or whole-module denominator is claimed.',
                        'The target was read as data and never executed or copied.'],
    }
    frames = '\n'.join(['# Raw .eh_frame FDE records for starts in band 3c'] + raw_frame_lines) + '\n'
    window = ('smallest_fde=%s..%s\nprologue_hex=%s\nobjdump_output:\n%s' %
              (smallest['start'], smallest['end'], prologue.hex(), window_output))
    tools = {'python': sys.version.split()[0], 'objdump_version': version_line,
             'objdump_invocation': 'objdump -d --start-address=<FDE start> --stop-address=<FDE end>',
             'parser': 'tools/elf_index.py + tools/fde_extents.py'}
    return evidence, frames, window, tools


def _packet_names(packet, complete):
    packet = Path(packet)
    if packet.is_symlink() or not packet.is_dir():
        raise AssertionError('missing packet: %s' % packet)
    names = []
    for entry in packet.iterdir():
        if entry.is_symlink() or not entry.is_file():
            raise AssertionError('packet entry is not a regular file: %s' % entry.name)
        names.append(entry.name)
    allowed = set(REQUIRED) if complete else set(REQUIRED)
    if complete and set(names) != allowed:
        raise AssertionError('packet file set %r != required %r' %
                             (sorted(names), sorted(allowed)))
    if not complete and not set(names) <= allowed:
        raise AssertionError('unexpected packet files: %r' % sorted(set(names) - allowed))
    return sorted(names)


def manifest_entries(packet):
    names = [name for name in _packet_names(packet, complete=False)
             if name != 'MANIFEST.sha256']
    return {name: file_sha256(Path(packet) / name) for name in names}


def write_packet(packet, evidence, frames, window, tools):
    packet = Path(packet)
    if packet.exists():
        _packet_names(packet, complete=False)
    packet.mkdir(parents=True, exist_ok=True)
    (packet / 'evidence.json').write_text(_exact_json_text(evidence, indent=2) + '\n', encoding='utf-8')
    (packet / 'frames.txt').write_text(frames, encoding='utf-8')
    (packet / 'window.txt').write_text(window, encoding='utf-8')
    (packet / 'tools.json').write_text(_exact_json_text(tools, indent=2) + '\n', encoding='utf-8')
    entries = manifest_entries(packet)
    (packet / 'MANIFEST.sha256').write_text(''.join('%s  %s\n' % (value, name)
                                                     for name, value in entries.items()), encoding='utf-8')


def _exact_json(text, label):
    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise AssertionError('duplicate JSON key in %s: %s' % (label, key))
            result[key] = value
        return result
    def no_constants(value):
        raise AssertionError('non-JSON constant in %s: %s' % (label, value))
    if not text.endswith('\n') or '\r' in text:
        raise AssertionError('%s must be newline-terminated' % label)
    try:
        return json.loads(text, object_pairs_hook=no_duplicates,
                          parse_constant=no_constants)
    except ValueError as error:
        raise AssertionError('malformed %s: %s' % (label, error))


def _strict_equal(actual, expected, path='evidence'):
    if type(actual) is not type(expected):
        raise AssertionError('%s type mismatch: %r != %r' % (path, actual, expected))
    if isinstance(expected, dict):
        if set(actual) != set(expected):
            raise AssertionError('%s keys mismatch: %r != %r' %
                                 (path, sorted(actual), sorted(expected)))
        for key in expected:
            _strict_equal(actual[key], expected[key], '%s.%s' % (path, key))
    elif isinstance(expected, list):
        if len(actual) != len(expected):
            raise AssertionError('%s length mismatch' % path)
        for index, (saved, derived) in enumerate(zip(actual, expected)):
            _strict_equal(saved, derived, '%s[%d]' % (path, index))
    elif actual != expected:
        raise AssertionError('%s mismatch: %r != %r' % (path, actual, expected))
    return True


def _read_tools(text):
    tools = _exact_json(text, 'tools.json')
    if not isinstance(tools, dict) or set(tools) != {
            'python', 'objdump_version', 'objdump_invocation', 'parser'}:
        raise AssertionError('missing or invalid analysis tool identity')
    if not isinstance(tools['python'], str) or not _PYTHON_VERSION.match(tools['python']):
        raise AssertionError('invalid recorded Python version: %r' % (tools['python'],))
    if (not isinstance(tools['objdump_version'], str)
            or not _OBJDUMP_VERSION.match(tools['objdump_version'])):
        raise AssertionError('invalid recorded objdump version: %r' % (tools['objdump_version'],))
    if tools['objdump_invocation'] != _TOOLS_INVOCATION or tools['parser'] != _TOOLS_PARSER:
        raise AssertionError('missing or invalid analysis tool identity')
    return tools


def verify_window(packet, evidence):
    text = (Path(packet) / 'window.txt').read_text(encoding='utf-8')
    smallest = evidence['smallest']
    for key in ('start', 'end'):
        if not isinstance(smallest[key], str) or not _HEX_ID.match(smallest[key]):
            raise AssertionError('window smallest %s is not canonical hex' % key)
    prologue = smallest['prologue_hex']
    if (not isinstance(prologue, str) or len(prologue) % 2
            or not re.fullmatch(r'[0-9a-f]+', prologue)):
        raise AssertionError('window prologue is not canonical hex')
    if type(smallest.get('body_size')) is int:
        if len(prologue) != 2 * min(16, smallest['body_size']):
            raise AssertionError('window prologue length does not match smallest FDE')
    header = ('smallest_fde=%s..%s\nprologue_hex=%s\nobjdump_output:\n' %
              (smallest['start'], smallest['end'], prologue))
    if not text.startswith(header):
        raise AssertionError('window header does not match evidence')
    start, end = int(smallest['start'], 16), int(smallest['end'], 16)
    window_end = min(end, start + 64)
    text_address = None
    if isinstance(evidence.get('text'), dict) and _HEX_ID.match(
            str(evidence['text'].get('address', ''))):
        text_address = int(evidence['text']['address'], 16)
    rows = _read_objdump_output(text[len(header):], start, window_end,
                                display_path='artifacts/node/115/hl-node',
                                text_address=text_address)
    decoded = b''.join(raw for address, raw, has in rows)
    if decoded[:len(prologue) // 2] != bytes.fromhex(prologue):
        raise AssertionError('saved objdump prologue does not match target bytes')
    return True


def verify_manifest(packet):
    packet = Path(packet)
    names = _packet_names(packet, complete=True)
    text = (packet / 'MANIFEST.sha256').read_text(encoding='utf-8')
    if not text.endswith('\n') or '\r' in text:
        raise AssertionError('manifest must be newline-terminated')
    listed = {}
    order = []
    for line in text.splitlines():
        digest, separator, name = line.partition('  ')
        if not separator or not re.fullmatch(r'[0-9a-f]{64}', digest) or not name:
            raise AssertionError('malformed manifest line: %r' % line)
        if name in listed:
            raise AssertionError('duplicate manifest path: %s' % name)
        listed[name] = digest
        order.append(name)
    present = [name for name in names if name != 'MANIFEST.sha256']
    if present != sorted(listed):
        raise AssertionError('manifest file set differs from packet')
    if order != present:
        raise AssertionError('manifest entries are not in sorted order')
    for name, digest in listed.items():
        actual = file_sha256(packet / name)
        if actual != digest:
            raise AssertionError('manifest mismatch: %s' % name)
    return True


def verify(packet=None, target=None):
    packet = Path(packet) if packet else PACKET
    target = Path(target) if target else TARGET
    _packet_names(packet, complete=True)
    readme = (packet / 'README.md').read_text(encoding='utf-8')
    if not readme.strip():
        raise AssertionError('packet README is empty')
    evidence, frames, _, _ = derive(target)
    saved = _exact_json((packet / 'evidence.json').read_text(encoding='utf-8'),
                        'evidence.json')
    try:
        _strict_equal(saved, evidence)
    except AssertionError as error:
        raise AssertionError('saved evidence differs from target-derived records: %s' % error)
    if (packet / 'frames.txt').read_text(encoding='utf-8') != frames:
        raise AssertionError('saved raw FDE records differ from target')
    _read_tools((packet / 'tools.json').read_text(encoding='utf-8'))
    verify_window(packet, evidence)
    verify_manifest(packet)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', default=str(TARGET))
    parser.add_argument('--packet', default=str(PACKET))
    parser.add_argument('--write', action='store_true', help='derive and write the packet')
    args = parser.parse_args()
    if args.write:
        evidence, frames, window, tools = derive(args.target)
        write_packet(Path(args.packet), evidence, frames, window, tools)
        print('wrote fdes=%d band=%s..%s smallest=%s..%s' %
              (evidence['fde_count'], hex(BAND_START), hex(BAND_END),
               evidence['smallest']['start'], evidence['smallest']['end']))
    else:
        evidence = verify(args.packet, args.target)
        print('verified fdes=%d band=%s..%s smallest=%s..%s' %
              (evidence['fde_count'], hex(BAND_START), hex(BAND_END),
               evidence['smallest']['start'], evidence['smallest']['end']))


if __name__ == '__main__':
    main()
