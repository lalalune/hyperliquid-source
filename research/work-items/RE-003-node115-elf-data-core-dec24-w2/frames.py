#!/usr/bin/env python3
"""Unwind records (.eh_frame FDEs) of registered functions, from the objects that rebuild.py of packet w1 keeps.

  frames.py INDEX...   the harnesses on those lines of w1's harnesses.tsv. Result: WORK/frames/INDEX.json

A compiled function is bound to a registered window by code, as in w1's match.py. Its FDE is taken as compiled if the whole
unwind record is equal to the node's: range, frame program with padding, CIE, personality, and exception table with its types.
"""
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
W1 = HERE.with_name('RE-003-node115-elf-data-core-dec24-w1')
if str(W1) not in sys.path:
    sys.path.append(str(W1))
import match  # noqa: E402
import rebuild  # noqa: E402

unwind, ROOT = match.unwind, match.ROOT
SHARD = 'research/data-windows/elf-data-core-dec24-w2.json'
RESULTS = rebuild.WORK / 'frames'
OTHERS = {('storage', None), ('transport', None)}  # first-party code whose data has its own packets


class Node(match.Node):
    """The node, with the .eh_frame bytes that other shards cover."""

    def __init__(self):
        match.SHARD = SHARD  # the shard that taken() leaves out
        super().__init__()
        self.cies = {}
        for va, cie in self.image.cies.items():
            blob, _ = unwind.blank_personality(self.image._record_bytes(va), cie['augmentation'])
            slot = cie['personality_slot']
            self.cies[va] = blob, unwind.plain(self.image.slots[slot]) if slot else None

    def record(self, function):
        return self.image._record_bytes(self.fdes[function]['fde'])

    def open(self, function):
        """The function's FDE is registered by no other shard, and its data is not another packet's task."""
        at = self.fdes[function]['fde']
        return self.windows[function][1:] not in OTHERS and self.free(at, at + len(self.record(function)))


def filled(compiled, at, function, cie, table):
    """The FDE at address at: CIE pointer, start of the function and exception table pointer computed for that place."""
    blob = bytearray(compiled)
    struct.pack_into('<i', blob, 4, at + 4 - cie)
    struct.pack_into('<i', blob, 8, function - (at + 8))
    if table is not None:
        struct.pack_into('<i', blob, 17, table - (at + 17))
    return bytes(blob)


def blanked(blob, table):
    """An FDE without the three link fields."""
    out = bytearray(blob)
    for at in (4, 8) + ((17,) if table is not None else ()):
        out[at:at + 4] = bytes(4)
    return bytes(out)


def compiled_record(obj, section, at):
    """(FDE with a zero CIE pointer, CIE without personality field, personality, has a table), or None."""
    if (section, at) not in obj.frame_places():
        return None
    index, begin, end, (cie_blob, cie), cie_at = obj._sites[section, at]
    fields = {f - begin: r for f, r in obj.relocations(index).items() if begin <= f < end}
    blob = obj.section(index)[begin:end]
    if set(fields) - {8, 17} or 8 not in fields or any(r[0] != 2 for r in fields.values()):
        return None
    if any(blob[f:f + 4] != bytes(4) for f in fields):
        return None
    clean, field = unwind.blank_personality(cie_blob, cie['augmentation'])
    personality = None if field is None else unwind.plain(obj.symbol(obj.relocations(index)[cie_at + field][1]))
    return blob[:4] + bytes(4) + blob[8:], clean, personality, 17 in fields


def collect(node, blobs):
    """function -> (compiled FDE, CIE address) for one build."""
    node.windows = {s: w for s, w in node.windows.items() if node.open(s)}
    matcher, out = match.Matcher(node, blobs), {}
    for obj in matcher.objects:
        for _, section, at, size in obj.functions():
            if size not in matcher.by_size:
                continue
            body, fields = obj.body(section, at, size)
            if size - sum(w for _, w in fields) < 8:
                continue
            direct = [f - at for f, (kind, _, _) in obj.relocations(section).items() if at <= f < at + size and kind in (2, 4)]
            for start in matcher.candidates(size, body, fields):
                if start in out or not matcher.equal_code(obj, section, at, size, start) \
                        or node.bad_calls(start, node.code(start), direct)[1]:
                    continue
                made, frame = compiled_record(obj, section, at), obj.frame(section, at)
                if not made or unwind.cause(frame, node.image.frame(start)) != 'equal':
                    continue
                blob, cie, personality, table = made
                places = [va for va, content in node.cies.items() if content == (cie, personality)]
                if len(places) == 1 and table == (node.fdes[start]['lsda'] is not None):
                    out[start] = blob, places[0]
    return out


def objects(index):
    """Kept objects of a harness; their digests must be those that w1's builds.tsv records."""
    blobs = {rebuild.digest(b): b for b in map(Path.read_bytes, sorted((rebuild.WORK / 'objects' / str(index)).iterdir()))}
    row = (W1 / 'builds.tsv').read_text().splitlines()[index + 1].split('\t')
    digest = hashlib.sha256('\n'.join(sorted(blobs)).encode()).hexdigest()
    unwind.require((row[0], row[4]) == (str(index), digest), f'harness {index}: other objects than in builds.tsv')
    return [blobs[k] for k in sorted(blobs)], digest


def job(index):
    blobs, digest = objects(index)
    got = collect(Node(), blobs)
    RESULTS.mkdir(parents=True, exist_ok=True)
    doc = dict(crate=rebuild.harnesses()[index][0], objects_sha256=digest,
               found=[[start, blob.hex(), cie] for start, (blob, cie) in sorted(got.items())])
    (RESULTS / f'{index}.json').write_text(json.dumps(doc, sort_keys=True) + '\n')
    return f'{index} {doc["crate"]}: {len(got)} FDEs, {sum(len(b) for b, _ in got.values())} bytes'


if __name__ == '__main__':
    with ProcessPoolExecutor(4) as pool:
        for line in pool.map(job, map(int, sys.argv[1:])):
            print(line, flush=True)
