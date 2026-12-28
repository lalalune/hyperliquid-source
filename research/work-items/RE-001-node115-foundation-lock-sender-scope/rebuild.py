#!/usr/bin/env python3
"""Compare the probe lock scope that owns a tokio sender with node #115 0x4f1c5a0.

Static only: the probe is compiled, never run, and the node is read as bytes.
`--build DIR` runs build.sh into DIR and reads the post-ThinLTO driver objects; `--write` then refreshes
records.json and body.bin. Without `--build` the stored body is compared with the node again.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import compare as registry_compare  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x4f1c5a0
PAYLOAD = "5chans6drive2"
NODE_LOCK_PATH = "base/src/lock_id.rs"
# Node location -> source text that starts at it (the lock-snapshot packet uses the same table).
TOKENS = {(73, 43): "borrow();", (98, 27): "borrow_mut().push(",
          (108, 43): "borrow().as_slice().to_vec()", (115, 74): "borrow().as_slice().to_vec()"}
sys.path.insert(0, str(HERE))
from sources import lock_source  # noqa: E402


class Target:
    def __init__(self):
        self.data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
        if sha256(self.data).hexdigest() != SHA:
            raise ValueError("Target digest mismatch")
        self.fdes = {r["start"]: r for r in fde_extents(self.data)[1]}
        at, = struct.unpack_from("<Q", self.data, 0x28)
        size, count = struct.unpack_from("<HH", self.data, 0x3a)
        self.relative, self.imports = {}, {}
        heads = [struct.unpack_from("<IIQQQQIIQQ", self.data, at+i*size) for i in range(count)]
        for head in heads:
            if head[1] != 4:
                continue
            symbols, strings = heads[head[6]], heads[heads[head[6]][6]]
            for i in range(head[4], head[4]+head[5], 24):
                slot, info, addend = struct.unpack_from("<QQq", self.data, i)
                if info & 0xffffffff == 8:
                    self.relative[slot] = addend
                elif info >> 32:
                    name, = struct.unpack_from("<I", self.data, symbols[4]+24*(info >> 32))
                    begin = strings[4]+name
                    self.imports[slot] = self.data[begin:self.data.index(b"\0", begin)].decode()

    def offset(self, address):
        for i in range(struct.unpack_from("<H", self.data, 0x38)[0]):
            kind, _, offset, start, _, size = struct.unpack_from("<IIQQQQ", self.data, 64+56*i)
            if kind == 1 and start <= address < start+size:
                return offset+address-start
        raise ValueError(hex(address))

    def read(self, address, size):
        at = self.offset(address)
        return self.data[at:at+size]

    def body(self, start):
        return self.read(start, self.fdes[start]["end"]-start)

    def plt_import(self, address):
        stub = self.read(address, 6)
        return self.imports.get(address+6+struct.unpack_from("<i", stub, 2)[0]) if stub[:2] == b"\xff\x25" else None


class Object:
    """Sections, symbols and relocations of one ELF64 object file."""
    def __init__(self, path):
        self.data = path.read_bytes()
        at, = struct.unpack_from("<Q", self.data, 0x28)
        size, count, names = struct.unpack_from("<HHH", self.data, 0x3a)
        self.heads = [struct.unpack_from("<IIQQQQIIQQ", self.data, at+i*size) for i in range(count)]
        self.names = [self.text(self.heads[names], h[0]) for h in self.heads]
        table = next(h for h in self.heads if h[1] == 2)
        strings = self.heads[table[6]]
        self.symbols = []
        for i in range(table[4], table[4]+table[5], 24):
            name, info, _, section, value, length = struct.unpack_from("<IBBHQQ", self.data, i)
            self.symbols.append((self.text(strings, name) if name else self.names[section] if section < count else "",
                                 info & 15, section, value, length))

    def text(self, head, at):
        begin = head[4]+at
        return self.data[begin:self.data.index(b"\0", begin)].decode()

    def content(self, section):
        head = self.heads[section]
        return self.data[head[4]:head[4]+head[5]]

    def relocations(self, section):
        rows = []
        for head in self.heads:
            if head[1] == 4 and head[7] == section:
                for i in range(head[4], head[4]+head[5], 24):
                    offset, info, addend = struct.unpack_from("<QQq", self.data, i)
                    rows.append((offset, info & 0xffffffff, addend, self.symbols[info >> 32][0]))
        return sorted(rows)

    def defined(self, name):
        hits = [(s, v, n) for x, k, s, v, n in self.symbols if x == name and 0 < s < len(self.heads)]
        return hits[0] if len(hits) == 1 else None


def text_of(obj, symbol, addend):
    hit = obj.defined(symbol)
    if not hit:
        return None
    return obj.content(hit[0])[hit[1]+addend:][:64].decode("latin1")


def extract(directory):
    """Return the one LockId::track instance whose relocations reach the drive2 closure."""
    found = []
    for path in sorted((directory/"scope").glob("driver.driver.*-cgu.*.rcgu.o")):
        obj = Object(path)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or "6LockId5track" not in name:
                continue
            rows = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
            if any(PAYLOAD in n for *_, n in rows):
                found.append((obj, name, obj.content(section)[value:value+size], rows))
    if len(found) != 1:
        raise ValueError(f"expected one sender scope, found {len(found)}")
    obj, name, code, rows = found[0]
    lsda = obj.names.index(".gcc_except_table."+name)
    if obj.relocations(lsda):
        raise ValueError("exception table carries relocations")
    data = {}
    for *_, symbol in rows:
        hit = obj.defined(symbol)
        if hit and obj.names[hit[0]].startswith((".rodata", ".data")):
            section, value, size = hit
            content = obj.content(section)[value:value+size if size else None]
            data[symbol] = dict(bytes=content.hex(), strings=bool(obj.heads[section][2] & 0x20),
                                fields=[dict(offset=a-value, kind=k, symbol=n, text=text_of(obj, n, x))
                                        for a, k, x, n in obj.relocations(section) if value <= a < value+len(content)])
    return name, code, rows, obj.content(lsda), data


def constant(target, address, item, at):
    """Compare a constant the probe references with the node bytes at the resolved address."""
    probe = bytes.fromhex(item["bytes"])
    if item["strings"]:
        piece = probe[at:probe.index(b"\0", at)+1]
        if target.read(address, len(piece)) != piece:
            raise ValueError(("string differs", hex(address)))
        return dict(string=piece.decode("latin1"))
    if at:
        raise ValueError(("offset into a data constant", hex(address)))
    node = target.read(address, len(probe))
    masked = set()
    for field in item["fields"]:
        if field["kind"] != 1:
            raise ValueError(("data relocation kind", field))
        masked |= set(range(field["offset"], field["offset"]+8))
    if (len(probe) == 24 and [f["offset"] for f in item["fields"]] == [0]
            and (item["fields"][0]["text"] or "").startswith("lock-snapshot/lock_id.rs")):
        length, = struct.unpack_from("<Q", node, 8)
        path = target.read(target.relative[address], length).decode()
        line, column = struct.unpack_from("<II", node, 16)
        token = TOKENS.get((line, column))
        probe_line, probe_column = struct.unpack_from("<II", probe, 16)
        text = lock_source().splitlines()[probe_line-1][probe_column-1:]
        if path != NODE_LOCK_PATH or token is None or not text.startswith(token):
            raise ValueError(("location", hex(address), path, line, column))
        return dict(location=f"{NODE_LOCK_PATH}:{line}:{column}", probe_location=[probe_line, probe_column], token=token)
    if any(a != b for i, (a, b) in enumerate(zip(probe, node)) if i not in masked):
        raise ValueError(("constant differs", hex(address)))
    return dict(constant_bytes=len(probe), pointer_fields=len(item["fields"]))


def resolve(target, start, body, row, data):
    """Node destination of one operand, checked against what the probe symbol allows."""
    offset, kind, addend, symbol = row
    field, = struct.unpack_from("<i", body, offset)
    place = start+offset
    if kind == 22:
        return dict(tls_offset=field)
    if kind in (9, 41, 42):
        slot = place+field-addend
        if slot in target.imports:
            if target.imports[slot].split("@")[0] != symbol:
                raise ValueError((hex(start), offset, symbol, target.imports[slot]))
            return dict(slot=hex(slot), imported=target.imports[slot])
        destination = target.relative.get(slot)
        if destination not in target.fdes:
            raise ValueError((hex(start), offset, symbol, hex(slot)))
        return dict(slot=hex(slot), destination=hex(destination))
    if kind not in (2, 4):
        raise ValueError((hex(start), offset, kind))
    address = place+field-addend
    if symbol in data:
        return dict(destination=hex(address), **constant(target, address+addend+4, data[symbol], addend+4))
    if address in target.fdes:
        return dict(destination=hex(address))
    name = target.plt_import(address)
    if name and name.split("@")[0] == symbol:
        return dict(destination=hex(address), imported=name)
    raise ValueError((hex(start), offset, symbol, hex(address)))


def compare(target, start, code, rows, table, data):
    body = target.body(start)
    relocations = [dict(offset=a, kind=k, width=4, addend=x, **({"relaxation": "gottpoff-ie-le"} if k == 22 else {}))
                   for a, k, x, _ in rows]
    try:
        stats = registry_compare(code, body, relocations)
    except Exception as error:
        raise ValueError(f"{start:#x} differs outside its relocation fields: {error}") from error
    if not stats["relocation_qualified"]:
        raise ValueError(f"{start:#x} differs outside its relocation fields")
    lsda = target.fdes[start]["lsda"]
    if bool(lsda) != bool(table) or (table and target.read(lsda, len(table)) != table):
        raise ValueError(f"{start:#x} has another exception table")
    operands, seen = [], {}
    for row in rows:
        found = resolve(target, start, body, row, data)
        if seen.setdefault((row[3], row[2]), found) != found:
            raise ValueError(f"{start:#x} sends one symbol to two places")
        operands.append(dict(offset=row[0], kind=row[1], symbol=row[3], **found))
    return body, relocations, operands, stats


def run(directory=None):
    target = Target()
    if directory is None:
        old = json.loads((HERE/"records.json").read_bytes())
        stored = old["records"][0]
        code = (HERE/"body.bin").read_bytes()
        name, table, data = stored["symbol"], bytes.fromhex(stored["exception_table"]), old["constants"]
        rows = [(x["offset"], x["kind"], x["addend"], x["symbol"]) for x in stored["source_relocations"]]
    else:
        name, code, rows, table, data = extract(directory)
    body, relocations, operands, stats = compare(target, START, code, rows, table, data)
    record = dict(start=START, end=START+len(body), symbol=name, length=len(code), source_offset=0,
                  target_body_sha256=sha256(body).hexdigest(), source_body_sha256=sha256(code).hexdigest(),
                  exception_table=table.hex(), raw_equal_bytes=stats["raw_equal_bytes"],
                  relocation_bytes=stats["relocation_bytes"],
                  source_relocations=[dict(offset=a, kind=k, addend=x, symbol=n) for a, k, x, n in rows],
                  relocations=relocations, operands=operands)
    totals = dict(windows=1, bytes=len(body), raw_equal_bytes=stats["raw_equal_bytes"], relocation_fields=len(rows),
                  non_relocation_bytes=stats["non_relocation_bytes"],
                  equal_non_relocation_bytes=stats["equal_non_relocation_bytes"])
    report = dict(work_item=HERE.name, target="node115", target_sha256=SHA, compiler="rustc 1.95.0",
                  totals=totals, records=[record], constants=data)
    return report, code


def main():
    directory = None
    if "--build" in sys.argv:
        directory = Path(sys.argv[sys.argv.index("--build")+1]).resolve()
        if "--no-compile" not in sys.argv:
            subprocess.run(["bash", str(HERE/"build.sh"), str(directory)], cwd=ROOT, check=True)
    report, code = run(directory)
    text = json.dumps(report, indent=1)+"\n"
    if "--write" in sys.argv:
        (HERE/"records.json").write_text(text, encoding="utf-8")
        (HERE/"body.bin").write_bytes(code)
    elif text != (HERE/"records.json").read_text(encoding="utf-8") or code != (HERE/"body.bin").read_bytes():
        raise ValueError("The packet is stale")
    print(json.dumps(report["totals"]))


if __name__ == "__main__":
    main()
