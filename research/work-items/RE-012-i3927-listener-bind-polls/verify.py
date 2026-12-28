# SPDX-License-Identifier: MIT
"""RE-012 #3927. Place both Rust polls and their ten switch tables."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
C = runpy.run_path(str(HERE / "compiler.py"))
uc, W, require = C["uc"], C["W"], C["require"]
V = runpy.run_path(str(C["PAIR"] / "verify.py"))
POLLS = {"A": (V["A"], 0x2a64bd7, 0x603058, 0x607018),
         "B": (V["B"], 0x2b91042, 0x607308, 0x60f8f2)}
COUNTS = (4, 4, 5, 4, 4)
BINDINGS = json.loads((HERE / "bindings.json").read_bytes())
LENGTHS = {0x60f8f2: 14, 0x444d45: 40, 0x434a4e: 22, 0x60f787: 31,
           0x457be0: 32, 0x4423df: 55, 0x60ebfa: 43}


def digest(raw):
    return sha256(raw).hexdigest()


def rodata(image, address, length):
    i = image._offset(".rodata", address)
    return image.data[i:i+length]


def check_close(image, slot):
    section = image.secs[".rela.dyn"]
    i = section["offset"]
    entries = struct.iter_unpack("<QQq", image.data[i:i+section["size"]])
    (info, add), = [(info, add) for pos, info, add in entries if pos == slot]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 6 and add == 0 and symbols[info >> 32][0] == "close",
            "GLOB_DAT close")


def tables(image, item, ops, start, table):
    starts = {ins.address for ins in ops}
    require(len(item["cells"]) == sum(COUNTS), "switch count")
    rows, data = [], bytearray()
    for count in COUNTS:
        base = len(data)
        cases = []
        for n in range(count):
            # LLVM's PC32 addend includes the displacement from the start
            # of this subtable to the cell. Each dispatch adds its own base.
            add = item["cells"][len(data)//4]
            case = add - n*4
            require(case in starts, "switch instruction boundary")
            data.extend(struct.pack("<i", start + add - table - len(data)))
            cases.append(case)
        rows.append(dict(address=table+base, cases=cases))
    require(rodata(image, table, len(data)) == data, "switch data")
    return bytes(data), rows


def compare(image, item, key, bindings=None):
    start, end, table, ports = POLLS[key]
    if bindings is None:
        bindings = BINDINGS[key]
    extra = int(key == "A")
    lengths = LENGTHS.copy()
    if extra:
        for source, target in ((0x60f8f2, ports), (0x60f787, 0x606cdc), (0x60ebfa, 0x605542)):
            lengths[target] = lengths.pop(source)
    raw = bytes.fromhex(item["body"])
    require(C["POLL"] in item["name"] and len(raw) == end-start
            and image.fdes[start]["end"] == end, "poll extent")
    native = image.body(start, end-start)
    require(item["unwind"] == W["unwind"](image.frame(start)), "unwind")
    ops = V["decode"](raw)
    require(len(ops) == 542 + 2*extra, "instruction count")
    V["check_state"](ops)
    fields = item["fields"]
    # A splits the shared exception resume. Check both E8 calls and
    # validate the other 88 fields with the earlier poll decoder.
    resumes = [r for r in fields if r["symbol"] == "_Unwind_Resume"]
    require(len(resumes) == 1 + extra and all(
            r["kind"] == 4 and r["addend"] == -4 and raw[r["offset"]-1] == 0xe8
            for r in resumes), "resume calls")
    V["check_fields"](ops, [(r["offset"], r["kind"], r["addend"]) for r in fields
                            if not extra or r is not resumes[0]])
    require(len(bindings) == 51 and {f["symbol"] for f in fields} == set(bindings), "symbols")
    code = bytearray(raw)
    placed, seen, jumps = [], set(), []
    for field in fields:
        at, symbol = field["offset"], field["symbol"]
        addr, kind, to = bindings[symbol]
        base = int(addr, 16)
        require(kind == field["kind"] and at >= 0 and code[at:at+4] == bytes(4)
                and not seen.intersection(range(at, at+4)), "relocation")
        seen.update(range(at, at+4))
        if kind == 9:
            if to == "close":
                require(symbol == to, "close symbol")
                check_close(image, base)
            else:
                require(to is not None and image.slots[base] == to, "GOT destination")
        elif kind == 4:
            require(base in image.fdes or (base == 0x63f0a50 and symbol == "_Unwind_Resume"),
                    "direct call")
        if base == table:
            require(symbol == ".rodata." + item["name"], "table symbol")
            jumps.append(field["addend"] + 4)
        struct.pack_into("<i", code, at, base + field["addend"] - start - at)
        placed.append(dict(field, address=base, destination=int(to, 16) if to and to != "close" else base))
    require(jumps == [0, 16, 32, 52, 68], "dispatch bases")
    require(code == native, "placed text")
    data, switches = tables(image, item, ops, start, table)
    constants = {}
    for symbol, hexdata in item["literals"].items():
        address = int(bindings[symbol][0], 16)
        buf = bytes.fromhex(hexdata)
        require(len(buf) == lengths[address] and rodata(image, address, len(buf)) == buf,
                "literal data")
        constants[address] = len(buf)
    require(constants == lengths, "literal set")
    record = dict(start=start, end=end, fde=image.fdes[start], fields=placed,
                  raw_equal=sum(a == b for a, b in zip(raw, native, strict=True)),
                  fixed_equal=len(raw)-len(seen), placed_sha256=digest(code),
                  table=table, table_sha256=digest(data), switches=switches,
                  literals={hex(k): v for k, v in constants.items()})
    return bytes(code), data, record


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    items = json.loads((HERE / "compiler.json").read_bytes())
    if args.rebuild:
        work = HERE.parents[2] / "work"
        work.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as folder:
            rebuilt = C["build"](Path(folder))
        for key in POLLS:
            C["check_rebuild"](items[key], rebuilt[key])
    image = uc.load_target()
    code, data, records = bytearray(), bytearray(), []
    print("Linux x86-64 #115", uc.SHA256)
    for key, (start, end, _, port_address) in POLLS.items():
        item = items[key]
        body, dispatch, row = compare(image, item, key)
        ports, = [bytes.fromhex(value) for name, value in item["literals"].items()
                  if int(BINDINGS[key][name][0], 16) == port_address]
        require(struct.unpack("<7H", ports) == (4001, 4002, 4003, 4004, 4005, 3998, 3999), "ports")
        records.append(dict(row, code_offset=len(code), data_offset=len(data), ports=port_address))
        code.extend(body)
        data.extend(dispatch + ports)
        print(key, hex(start), end-start, "bytes,", row["raw_equal"], "equal before placement,",
              row["fixed_equal"], "fixed bytes,", len(row["fields"]), "placements, 0 mismatches")
        print("Unwind equal,", len(image.frame(start)["sites"]), "LSDA sites, five switches,",
              len(dispatch), "bytes,", sum(LENGTHS.values()), "literal bytes")
    result = dict(target_sha256=uc.SHA256, records=records)
    for name, blob in (("placed.bin", code), ("tables.bin", data),
                       ("records.json", (json.dumps(result, indent=2)+"\n").encode())):
        if args.write:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, name)


if __name__ == "__main__":
    main()
