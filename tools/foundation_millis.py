"""Shared ELF/instruction helpers retained for the node #115 validators.

Extracted from the historical research module; no retired-target entry point.
"""


def _strict_int_base16(value):
    """Parse a canonical hex integer, refusing silent canonicalisation.

    Plain int(value, 16) silently accepts surrounding whitespace, a
    leading + or - sign, and underscores between digits, so malformed
    hex evidence fields are quietly normalised instead of refused.
    Only bare hex digits with an optional 0x/0X prefix are accepted.
    """
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("ascii")
    if not isinstance(value, str) or not value:
        raise ValueError("non-canonical hex integer: %r" % (value,))
    digits = value[2:] if value[:2] in ("0x", "0X") else value
    if not digits or any(c not in "0123456789abcdefABCDEF" for c in digits):
        raise ValueError("non-canonical hex integer: %r" % (value,))
    return int(digits, 16)

import argparse


import calendar


import datetime


import hashlib


import json


from pathlib import Path


import re


import struct


import subprocess


import sys


from elf_index import sections


def require(condition, message):
    # The guard every attestation below goes through: a truthy
    # spelling (1, "false") passed as the checked fact, and a
    # non-str message rode into the ValueError unchecked.
    if type(condition) is not bool or type(message) is not str:
        raise ValueError('require requires exact bool condition and str message')
    if not condition:
        raise ValueError(message)


# One validated reader for the objdump rows decode_export attests.
# GNU objdump prints an instruction row as a space-padded lowercase hex
# address (no leading zeros), a colon, the raw bytes as lowercase hex
# pairs separated by single spaces, padding, and a mnemonic. A row whose
# mnemonic field is empty is not an instruction of its own: it is the
# wrapped tail of the previous instruction, which objdump only emits
# after a full seven-byte chunk (its default byte field; wider
# --insn-width values fit every x86 instruction, at most 15 bytes, on
# one row). Anything that looks like an address row but is not spelled
# that way -- uppercase or leading-zero addresses, uppercase, truncated
# or respaced byte pairs, a missing mnemonic, a continuation after a
# short chunk -- is refused instead of being silently skipped or merged,
# because skipping it would attest bytes and instruction boundaries the
# output never actually claimed.
_ROW = re.compile(
    r"^ *([0-9a-f]+):[ \t]+((?:[0-9a-f]{2} )*[0-9a-f]{2})"
    r"(?:[ \t]+(\S(?:.*\S)?))?[ \t]*$"
)
_ROW_LIKE = re.compile(r"^ *(?:0[xX][0-9A-Fa-f]+|[0-9A-Fa-f]+[ \t]*):")
_LABEL = re.compile(r"^([0-9a-f]+) <.+>:$")
_LABEL_LIKE = re.compile(r"^[0-9A-Fa-f]+ <.*>:$")
_RELOCATION = re.compile(
    r"^ *([0-9a-f]+):[ \t]+R_[A-Z0-9_]+(?:[ \t]+\S.*)?$"
)
_FILE_HEADER = re.compile(r"^[^:\s][^:]*:[ \t]+file format \S+$")
_SECTION_HEADER = re.compile(r"^Disassembly of section \S+:$")


def decode_export(output, start, end, body):
    require(type(output) is str, 'Disassembly output must be text')
    require(type(start) is int and type(end) is int,
            'Disassembly extent must be exact integers')
    require(type(body) is bytes, 'Disassembly body must be exact bytes')
    require(0 <= start <= end, 'Disassembly extent is inverted or negative')
    require(len(body) == end - start, 'Disassembly bytes/extent changed')
    rows = []
    cursor = start
    last_chunk = 0
    # Split on LF only: splitlines() would also break rows at form feeds,
    # vertical tabs and Unicode line separators, respelling one output
    # into another. A CR is only the CR of a CRLF line ending.
    for line in output.split('\n'):
        if line.endswith('\r'):
            line = line[:-1]
        require(all(char in '\t' or char == ' ' or char.isprintable()
                    for char in line),
                'Disassembly output contains a control character')
        if not line.strip():
            continue
        if _FILE_HEADER.match(line) or _SECTION_HEADER.match(line):
            continue
        label = _LABEL.match(line)
        if label:
            # objdump labels the next instruction (adjusting a containing
            # symbol to --start-address), so a label names the cursor: the
            # start before any row, the next boundary between rows, or the
            # end after the last row. Any other label is a foreign block.
            # GNU objdump prints x86-64 labels at full address width
            # even when the instruction addresses below are unpadded.
            # Match the cursor exactly in either supported spelling.
            require(label[1] in (format(cursor, 'x'), format(cursor, '016x')),
                    'Disassembly label does not name the next instruction')
            continue
        require(not _LABEL_LIKE.match(line), 'Malformed disassembly label')
        relocation = _RELOCATION.match(line)
        if relocation:
            address = _strict_int_base16(relocation[1])
            require(relocation[1] == format(address, 'x')
                    and start <= address < end,
                    'Relocation row outside the disassembly extent')
            continue
        match = _ROW.match(line)
        if match is None:
            require(not _ROW_LIKE.match(line),
                    'Malformed disassembly row')
            # Headers and interleaved source lines carry no bytes or
            # boundaries, so they neither attest nor hide anything.
            continue
        address = _strict_int_base16(match[1])
        require(match[1] == format(address, 'x'),
                'Disassembly address is not canonical hex')
        raw = bytes.fromhex(match[2])
        require(address == cursor,
                'Noncontiguous disassembly or off-by-one address')
        if match[3] is None:
            # Wrapped tail: canonical objdump ends such a row with the
            # space after its last byte pair, and only wraps after a
            # full seven-byte chunk. An empty mnemonic anywhere else is
            # a truncated row, not a boundary the output claimed.
            require(line.rstrip('\t').endswith(' ')
                    and rows and last_chunk == 7,
                    'Disassembly continuation without a wrapped instruction')
            require(len(rows[-1][1]) + len(raw) <= 15,
                    'Disassembly instruction exceeds 15 bytes')
            rows[-1] = (rows[-1][0], rows[-1][1] + raw)
        else:
            require(len(raw) <= 15,
                    'Disassembly instruction exceeds 15 bytes')
            rows.append((address, raw))
        last_chunk = len(raw)
        cursor += len(raw)
    require(cursor == end and b''.join(raw for _, raw in rows) == body,
            'Disassembly bytes/extent changed')
    return dict(rows)
