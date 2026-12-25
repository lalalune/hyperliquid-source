"""Bind the borrowed probe's linked instances to their post-ThinLTO object records."""
import struct
import subprocess

from byte_progress import compare, digest, require
require = (lambda ok, message, _r=require: _r(bool(ok), message))  # noqa: E731; byte_progress.require takes an exact bool since bad2042874
from elf_index import sections


def _part(data, section):
    return data[section["offset"]:section["offset"] + section["size"]]


def _symbols(data, secs):
    names = _part(data, next(s for s in secs if s["name"] == ".strtab"))
    symbols = _part(data, next(s for s in secs if s["name"] == ".symtab"))
    return [(names[i:names.index(0, i)].decode(), info & 15, index, va, size)
            for i, info, _, index, va, size in struct.iter_unpack("<IBBHQQ", symbols)]


def save_objects(probe, path, linked):
    # ThinLTO rlib members are bitcode. Preserve the native compiler output on the final link.
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--manifest-path", str(probe / "bin/Cargo.toml"), "--target-dir", str(path),
                    "--", "-C", "save-temps"], check=True, capture_output=True)
    require((path / "release/hl_l1s_maser_bin").read_bytes() == linked, "save-temps changed ELF")
    out = {}
    for file in sorted((path / "release/deps").glob("*hl_l1s_maser_l1*.o")):
        obj = file.read_bytes()
        if obj[:4] != b"\x7fELF":
            continue
        require(struct.unpack_from("<HH", obj, 16) == (1, 62), "not x86-64 ET_REL")
        for section in sections(obj):
            name = section["name"]
            if name.startswith(".rela.text.") and "Agent$GT$9serialize" in name:
                symbol = name[len(".rela.text."):]
                require(symbol not in out, "duplicate probe object")
                out[symbol] = obj
    return out


def literal_definition(path, name):
    """The owned Vec probe keeps Time in a different ThinLTO object."""
    found = []
    for file in (path / "release/deps").glob("*hl_l1s_maser_l1*.o"):
        data = file.read_bytes()
        if data[:4] != b"\x7fELF" or name.encode() not in data:
            continue
        secs = sections(data)
        for key, kind, index, off, n in _symbols(data, secs):
            if key == name and kind == 1 and index:
                found.append((data, secs[index], off, n))
    require(len(found) == 1, "nonunique literal definition")
    return found[0]


def check_object(obj, symbol, body, link, linked, historical, path=None):
    secs = sections(obj)
    text, = [s for s in secs if s["name"] == ".text." + symbol]
    rela, = [s for s in secs if s["name"] == ".rela.text." + symbol]
    syms = _symbols(obj, secs)
    require((symbol, 2, secs.index(text), 0, len(body)) in syms, "wrapper symbol")
    objects = {(name, va, n) for name, kind, _, va, n in _symbols(linked, sections(linked)) if kind == 1}
    fields = []
    for row, (off, info, add) in zip(historical, struct.iter_unpack("<QQq", _part(obj, rela)), strict=True):
        kind = info & 0xffffffff
        # The old report called the GOT mask 41. The retained compiler object supplies the type.
        expected = 9 if row["type"] == 41 else row["type"]
        require((off, kind, add) == (row["offset"], expected, -4), "borrowed RELA field")
        name, tag, index, start, size = syms[info >> 32]
        if kind == 2:
            ref = link["data"][off]
            text_bytes = ref["literal"].encode()
            provider, section = obj, secs[index]
            if not index:
                require(path is not None and name and tag == 0, "undefined literal")
                provider, section, start, size = literal_definition(path, name)
                tag = 1
            require(section["name"].startswith(".rodata.") and
                    _part(provider, section)[start:start + len(text_bytes)] == text_bytes, "object literal")
            if tag == 1:
                require(size == len(text_bytes) and (name, ref["address"], size) in objects,
                        "linked literal symbol")
            else:
                require(tag == 3 and start == 0 and section["size"] == len(text_bytes), "literal section")
        else:
            destination = link["calls"][off] if kind == 4 else link["data"][off]
            require(name == destination["symbol"], "object callee symbol")
        fields.append(dict(offset=off, kind=kind, addend=add, width=4))
    result = compare(_part(obj, text), body, fields)
    require(result["relocation_qualified"], "object to linked comparison")
    return dict(symbol=symbol, sha256=digest(obj), fields=fields, comparison=result)
