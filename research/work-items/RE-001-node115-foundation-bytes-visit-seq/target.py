"""What #115 itself says about a function: its strings, its callers and the names that they state."""
from pathlib import Path
import importlib.util
import re
import struct

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = load("rmp_struct_readers", HERE.parent / "RE-002-node115-elf-rmp-struct-readers/replay.py")
message = load("rmp_message_readers", HERE.parent / "RE-002-node115-elf-rmp-message-readers/replay.py")
TITLE = re.compile(rb"struct (\w+) with \d+ elements?")
NAMING = re.compile(rb"(?:struct|tuple struct|enum) (\w+)")
LENGTH = re.compile(rb"\xba(.)\0\0\0", re.S)  # mov edx, LENGTH: the third argument of write_str
LEA = re.compile(rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4}))", re.S)
CALL = re.compile(rb"(?=[\xe8\xe9](.{4}))", re.S)


class Target:
    def __init__(self):
        self.image = base.readers.Image()
        self.fdes = self.image.fdes
        self.known = {}

    def code(self, start):
        return self.image.read(start, self.fdes[start] - start, ".text")

    def callers(self, wanted):
        return message.Names(self.image, set(wanted)).callers

    def leas(self, start):
        for m in LEA.finditer(self.code(start)):
            yield start + m.start() + 7 + struct.unpack("<i", m[1])[0]

    def calls(self, start):
        for m in CALL.finditer(self.code(start)):
            at = start + m.start() + 5 + struct.unpack("<i", m[1])[0]
            if at in self.fdes:
                yield at

    def text(self, at):
        try:
            return self.image.read(at, 80, ".rodata")
        except ValueError:
            return b""

    def own_names(self, start):
        """NAME of every text "struct NAME with N elements" that the function itself refers to."""
        out = set()
        for at in self.leas(start):
            if at in self.image.relative and (m := TITLE.match(self.text(self.image.relative[at]))):
                out.add(m[1].decode())
        return out

    def expected(self, at):
        """NAME written by the formatter in the first method slot of a vtable."""
        fn = self.image.relative.get(at + 24)
        if fn not in self.fdes or self.fdes[fn] - fn > 400:
            return set()
        sizes = {m[1][0] for m in LENGTH.finditer(self.code(fn))}
        return {m[1].decode() for x in self.leas(fn) for n in sizes if (m := NAMING.fullmatch(self.text(x)[:n]))}

    def reader_names(self, start):
        """NAMEs a reader states itself, through its visitor vtables, or through its error helpers."""
        if start not in self.known:
            out = self.own_names(start)
            for at in self.leas(start):
                out |= self.expected(at)
            for fn in set(self.calls(start)):
                if 60 <= self.fdes[fn] - fn <= 180:
                    for at in self.leas(fn):
                        out |= self.expected(at)
            self.known[start] = set(out)
        return set(self.known[start])
