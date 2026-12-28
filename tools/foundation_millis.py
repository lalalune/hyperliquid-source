"""Shared ELF/instruction helpers retained for the node #115 validators.

Extracted from the historical research module; no retired-target entry point.
"""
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
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()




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
        if not _strip_strict(line):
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
            address = int(relocation[1], 16)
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
        address = int(match[1], 16)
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
