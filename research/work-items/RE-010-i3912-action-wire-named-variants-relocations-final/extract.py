#!/usr/bin/env python3
"""extract.py OBJECTS PROBE BUILD OUT: the bodies of the windows that windows.json gives to this build; writes OUT/PROBE-BUILD.json.
extract.py --join OUT: bodies.bin and bodies.json from those files.

A body is taken when it equals node #115 in length and in every byte outside the compiler's relocation fields, and when every text
that one of its fields leads to is the text that #115 has there. Needs pyelftools.
"""
import hashlib
import io
import json
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402

WINDOWS = json.loads((HERE / "windows.json").read_text())
LEA, SIZE = re.compile(rb"\x48\x8d\x35(....)", re.S), re.compile(rb"\xba(..\0\0)", re.S)


def printable(raw):
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        return None
    return text if text and text.isprintable() else None


class Object:
    def __init__(self, raw):
        self.elf = ELFFile(io.BytesIO(raw))
        self.data, self.relas = {}, {}
        for sec in self.elf.iter_sections():
            if sec["sh_type"] == "SHT_RELA":
                table = self.elf.get_section(sec["sh_link"])
                self.relas[sec["sh_info"]] = {r["r_offset"]: (r["r_info_type"], r["r_addend"], table.get_symbol(r["r_info_sym"]))
                                              for r in sec.iter_relocations()}
        table = self.elf.get_section_by_name(".symtab")
        self.symbols = [s for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"] if table else []

    def bytes(self, index):
        if index not in self.data:
            self.data[index] = self.elf.get_section(index).data()
        return self.data[index]

    def fields(self, index, begin, end):
        return [(off - begin, *r) for off, r in sorted(self.relas.get(index, {}).items()) if begin <= off < end]

    def text(self, symbol, addend):
        """What an address in this object says: ["slice", text] for a &str, ["visitor", text] for a vtable whose method writes a text."""
        index = symbol["st_shndx"]
        if not isinstance(index, int) or self.elf.get_section(index)["sh_flags"] & 4:
            return None
        at, relas = symbol["st_value"] + addend, self.relas.get(index, {})
        if at in relas:
            _, add, to = relas[at]
            if isinstance(to["st_shndx"], int) and not self.elf.get_section(to["st_shndx"])["sh_flags"] & 4:
                size, begin = struct.unpack_from("<Q", self.bytes(index), at + 8)[0], to["st_value"] + add
                text = printable(self.bytes(to["st_shndx"])[begin:begin + size]) if size < 4096 else None
                return text and ["slice", text]
        if at + 24 in relas:
            _, add, to = relas[at + 24]
            code = to["st_shndx"]
            if isinstance(code, int) and self.elf.get_section(code)["sh_flags"] & 4:
                begin = to["st_value"] + add
                body = self.bytes(code)[begin:begin + 32]
                lea, size = LEA.search(body), SIZE.search(body)
                hit = lea and self.relas.get(code, {}).get(begin + lea.start(1))
                if size and hit and isinstance(hit[2]["st_shndx"], int):
                    start, size = hit[2]["st_value"] + hit[1] + 4, struct.unpack("<I", size[1])[0]
                    text = printable(self.bytes(hit[2]["st_shndx"])[start:start + size]) if size < 4096 else None
                    return text and ["visitor", text]
        return None


def target_text(image, va, kind):
    """The same reading of #115 at an address."""
    if kind == "slice":
        at, size = image.relative(va), struct.unpack("<Q", image.read(va + 8, 8))[0]
        return printable(image.read(at, size)) if at and size < 4096 else None
    method = image.relative(va + 24)
    if method is None or image.section(method) != ".text":
        return None
    body = image.read(method, 32)
    lea, size = LEA.search(body), SIZE.search(body)
    if not (lea and size):
        return None
    return printable(image.read(method + lea.end() + struct.unpack("<i", lea[1])[0], struct.unpack("<I", size[1])[0]))


def objects(folder):
    """The ELF objects of a folder, also those inside an rlib."""
    for path in sorted(Path(folder).iterdir()):
        raw = path.read_bytes()
        if raw[:4] == b"\x7fELF":
            yield raw
        elif raw[:8] == b"!<arch>\n":
            at = 8
            while at < len(raw):
                size = int(raw[at + 48:at + 58])
                if raw[at + 60:at + 64] == b"\x7fELF":
                    yield raw[at + 60:at + 60 + size]
                at += 60 + size + size % 2


def run(folder, probe, build, out):
    image = engine.Image()
    want = {int(a, 16): w for a, w in WINDOWS.items() if w[1] == probe and w[2] == build}
    lengths, targets = {}, {}
    for start, (end, *_) in want.items():
        lengths.setdefault(end - start, []).append(start)
        targets[start] = image.read(start, end - start)
    found, refused = {}, {}
    for raw in objects(folder):
        obj = Object(raw)
        for s in obj.symbols:
            for start in lengths.get(s["st_size"], ()):
                begin, index = s["st_value"], s["st_shndx"]
                body = obj.bytes(index)[begin:begin + s["st_size"]]
                fields = obj.fields(index, begin, begin + len(body))
                if start in found or body[:16] != targets[start][:16] and not any(f[0] < 16 for f in fields):
                    continue
                relocations = [{"offset": off, "width": 4, "kind": kind, "addend": add} for off, kind, add, _ in fields]
                if not engine.byte_progress.compare(body, targets[start], relocations)["relocation_qualified"]:
                    continue
                texts, wrong = {}, []
                for off, kind, add, to in fields:
                    text = obj.text(to, add + 4) if kind == 2 else None
                    if text:
                        va = start + off + 4 + struct.unpack_from("<i", targets[start], off)[0]
                        texts[str(off)] = text
                        got = target_text(image, va, text[0])
                        if got != text[1]:
                            wrong.append([off, text[1], got])
                if wrong:
                    refused.setdefault(start, []).append(wrong)
                    continue
                for r, f in zip(relocations, fields):
                    r["symbol"] = f[3].name or obj.elf.get_section(f[3]["st_shndx"]).name
                found[start] = {"start": start, "end": start + len(body), "build": "%s %s" % (probe, build), "symbol": s.name,
                                "source_body_sha256": hashlib.sha256(body).hexdigest(),
                                "target_body_sha256": hashlib.sha256(targets[start]).hexdigest(),
                                "texts": texts, "relocations": relocations, "body": body.hex()}
    for start in sorted(set(want) - set(found)):
        print("%#x: no body%s" % (start, "; texts differ: %s" % refused[start][0][:2] if start in refused else ""))
    print("%s %s: %d of %d windows" % (probe, build, len(found), len(want)))
    (Path(out) / ("%s-%s.json" % (probe, build))).write_text(json.dumps([found[k] for k in sorted(found)]) + "\n")


def join(out):
    records = sorted((r for p in sorted(Path(out).glob("*-u*.json")) for r in json.loads(p.read_text())), key=lambda r: r["start"])
    blob, lines = b"", []
    for r in records:
        body = bytes.fromhex(r.pop("body"))
        offset = blob.find(body)
        if offset < 0:
            offset, blob = len(blob), blob + body
        lines.append(json.dumps({**r, "source_offset": offset}))
    (HERE / "bodies.bin").write_bytes(blob)
    (HERE / "bodies.json").write_text('{"target_sha256": "%s", "records": [\n%s\n]}\n' % (engine.SHA256, ",\n".join(lines)))
    print("%d windows, %d bytes of bodies" % (len(records), len(blob)))


if __name__ == "__main__":
    join(sys.argv[2]) if sys.argv[1] == "--join" else run(*sys.argv[1:])
