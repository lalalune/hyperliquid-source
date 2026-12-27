"""RE-010 #3924. Place all three dispatch objects before reading any handler body."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

ITEMS = ROOT / "research/work-items"
SRC = ITEMS / "RE-010-i3924-ad23-evmsend"
PROFILES = {
    "central": (0x2c33880, 2857, "direct"),
    "timed": (0x5577ed0, 2568, "timed"),
    "recording": (0x55774c0, 2568, "recording"),
}
# The registry IDs identify separate callee evidence, not the three handler windows.
SHARDS = {
    "dep-rust-alloc-01": {"alloc_error": "std-141e264"},
    "dep-rust-core-01": {"write": "std-1680500", "fmt_panic": "std-1680c30", "cleanup": "std-1680cab"},
    "dep-native-libraries-02": {"malloc": "native-w3-tls-0315", "free": "native-w3-tls-0320"},
    "dep-vendored-crates-05": {"debug": "primitive-types-5bb78a0"},
    "exchange-p07-token-resolver": {"lookup": "p07tokres-46dbba0"},
    "fp-action-dispatch": {"parse": "action-dispatch-hash32-parse-44daf80"},
    "fp-action-wire": {"copy": "i3912-evm-data-clone-567a040"},
}
SYMBOLS = {
    "malloc": "_rjem_malloc", "free": "_rjem_sdallocx", "memcpy": "memcpy",
    "lookup": "11token_index", "debug": "boundary..Address$u20$as$u20$core..fmt..Debug",
    "write": "3fmt5write", "parse": "15parse_recipient", "fmt_panic": "13unwrap_failed",
    "cleanup": "16panic_in_cleanup", "alloc_error": "12handle_error",
    "asset_drop": "drop_in_place$LT$send_to_evm..SendAsset", "prepare": "7prepare17h",
    "commit": "6commit17h", "copy": "11copy_action17h", "resume": "_Unwind_Resume",
}
CONSTANTS = {
    "special": b"\x22"*16, "template": b"\xc0\0",
    "message": b"a Display implementation returned an error unexpectedly",
    "location": struct.pack("<QQII", 0, 75, 2916, 14),
    "debug_error": struct.pack("<4Q", 0, 0, 1, 0),
    "writer": struct.pack("<6Q", 0, 24, 8, 0, 0, 0),
}
# RIP field offsets in other complete FDEs: tuple formatting and its error path.
FORMAT_PEERS = {
    0x2bacad0: (70, 77, 212, 219, 226),
    0x5644fd0: (817, 1462, 3506, 3513, 3520),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path):
    return json.loads(path.read_bytes())


def digest(data):
    return sha256(data).hexdigest()


def signed(raw):
    return int.from_bytes(raw, "little", signed=True)


def at(image, section, addr, size):
    offset = image._offset(section, addr)
    image._offset(section, addr+size-1)
    return image.data[offset:offset+size]


def references(image):
    functions = {}
    for shard, names in SHARDS.items():
        rows = read(ROOT / "research/byte-windows" / (shard+".json"))["windows"]
        wanted = {role: "node115-"+name for role, name in names.items()}
        if shard == "fp-action-dispatch":
            for _, _, layout in PROFILES.values():
                for variant in ("text", "number"):
                    prefix = f"node115-fp-action-dispatch-request-wrapper-{variant}_request-{layout}-"
                    wanted[variant, layout], = [r["id"] for r in rows if r["id"].startswith(prefix)]
        for role, ident in wanted.items():
            row, = [r for r in rows if r["id"] == ident]
            addr = row["start"]
            require(row["end"] == image.fdes[addr]["end"] and row["source"]["body_sha256"]
                    == row["target_body_sha256"] == digest(image.body(addr, row["end"]-addr)), "callee")
            functions[role] = addr

    got, = [s for s in uc.sections(image.data) if s["name"] == ".got"]

    def inside(ptr):
        return got["address"] <= ptr and ptr+8 <= got["address"]+got["size"] and ptr % 8 == 0

    bindings = {"copy": functions["copy"]}
    for role, addr in functions.items():
        if isinstance(role, str) and role != "copy":
            bindings[role], = [s for s, dest in image.slots.items() if inside(s) and dest == hex(addr)]
    dynamic = list(image._symtab(".dynsym", ".dynstr"))

    def imported(section, kind, name):
        sec = image.secs[section]
        raw = image.data[sec["offset"]:sec["offset"]+sec["size"]]
        slot, = [s for s, info, add in struct.iter_unpack("<QQq", raw)
                 if not add and info & 0xffffffff == kind and dynamic[info >> 32][0] == name]
        return slot

    bindings["memcpy"] = imported(".rela.dyn", 6, "memcpy")
    require(inside(bindings["memcpy"]), "memcpy import")
    slot = imported(".rela.plt", 7, "_Unwind_Resume")
    plt = image.secs[".plt"]
    base = plt["address"]
    stubs = at(image, ".plt", base, plt["size"])
    bindings["resume"], = [base+i for i in range(len(stubs)-5)
                           if stubs[i:i+2] == b"\xff\x25" and base+i+6+signed(stubs[i+2:i+6]) == slot]

    predicate = read(ITEMS / "RE-010-i3914-system-address-predicate/records.json")
    start = int(predicate["fde"][0], 16)
    require(image.fdes[start]["end"] == int(predicate["fde"][1], 16), "predicate extent")
    instruction = image.body(start+17, 8)
    require(instruction[:4] == b"\x66\x0f\x74\x05", "vector comparison")
    bindings["special"] = start+25+signed(instruction[4:])
    return functions, bindings


def call(image, start, offset):
    require(start+offset+5 <= image.fdes[start]["end"], "peer extent")
    raw = image.body(start+offset, 5)
    addr = start+offset+5+signed(raw[1:])
    require(raw[0] == 0xe8 and addr in image.fdes, "peer call")
    return addr


def arguments(image, functions, shared, start, layout):
    text = functions["text", layout]
    number = functions["number", layout]
    result = shared.copy()
    result["prepare"] = call(image, text, 0x77)
    result["commit"] = call(image, text, 0x165)
    require(result["commit"] == call(image, number, 0x1c3), "commit witnesses")
    move = image.body(text+0x123, 7)
    require(move[:3] == b"\x48\x8b\x2d" and text+0x12a+signed(move[3:]) == result["memcpy"], "copy witness")
    peer = min(FORMAT_PEERS, key=lambda a: abs(a-start))
    for name, p in zip(("writer", "template", "message", "debug_error", "location"), FORMAT_PEERS[peer], strict=True):
        require(peer+p+4 <= image.fdes[peer]["end"], "format extent")
        raw = image.body(peer+p-3, 7)
        require(raw[1] == 0x8d and raw[2] & 0xc7 == 5, "RIP-relative LEA")
        result[name] = peer+p+4+signed(raw[3:])
    for name, data in CONSTANTS.items():
        section = ".data.rel.ro" if name in ("writer", "debug_error", "location") else ".rodata"
        require(at(image, section, result[name], len(data)) == data, "formatter object")
    return result


def drop(image, obj, start, free):
    (_, sec, pos, n), = [r for r in obj.functions() if any(SYMBOLS["asset_drop"] in s for s in r[0])]
    raw = obj.body(sec, pos, n)[0]
    offsets = sorted(obj.relocations(sec))
    require(n == 135 and len(offsets) == 6 and pos == 0, "drop extent")
    mask = {p+i for p in offsets for i in range(4)}
    found = []
    for addr, fde in image.fdes.items():
        if fde["end"]-addr != n:
            continue
        body = image.body(addr, n)
        if all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, body))):
            found.append(addr)
    candidate = min(found, key=lambda addr: (abs(addr-start), addr))
    for p, (kind, sym, add) in obj.relocations(sec).items():
        label, _, _, _, _ = obj.syms[sym]
        require(kind == 9 and add == -4 and obj.text(label) == "_rjem_sdallocx", "drop symbol")
        require(candidate+p+4+signed(image.body(candidate+p, 4)) == free, "drop slot")
    return candidate, len(found)


def compiler(obj):
    (_, sec, pos, n), = [r for r in obj.functions() if any("11send_to_evm11send_to_evm17h" in s for s in r[0])]
    raw = obj.body(sec, pos, n)[0]
    require(pos == 0 and n == len(obj.section(sec)), "object extent")
    rows = []
    for off, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        label, _, segment, begin, _ = obj.syms[sym]
        require(add == -4 and raw[off:off+4] == bytes(4), "operand")
        if kind == 2:
            values = obj.section(segment)[begin:]
            role, = [k for k, value in CONSTANTS.items() if values.startswith(value)]
        else:
            name = obj.text(label) or obj.section_name(segment)
            role, = [key for key, token in SYMBOLS.items() if token in name]
            require(kind == (4 if role in ("copy", "asset_drop", "prepare", "commit", "resume") else 9),
                    "symbol type")
        rows.append((off, kind, add, role))
    return raw, rows


def place(start, raw, rows, roles):
    data, end = bytearray(raw), 0
    for pos, kind, add, role in rows:
        require(end <= pos and raw[pos:pos+4] == bytes(4) and add == -4, "field")
        struct.pack_into("<i", data, pos, roles[role]+add-start-pos)
        end = pos+4
    return bytes(data)


def predict(image):
    objects = read(SRC / "objects.json")
    previous = bytes.fromhex((SRC / "rebuilt.hex").read_text())
    functions, shared = references(image)
    output, log = bytearray(), []
    for name, (start, n, layout) in PROFILES.items():
        obj = uc.Object(bytes.fromhex(objects[name]))
        raw, rows = compiler(obj)
        offset = len(output)
        require(len(raw) == n and raw == previous[offset:offset+n], "registered slice")
        roles = arguments(image, functions, shared, start, layout)
        roles["asset_drop"], count = drop(image, obj, start, shared["free"])
        linked = place(start, raw, rows, roles)
        log.append(dict(profile=name, start=start, size=n, offset=offset, source_sha256=digest(raw),
                        linked_sha256=digest(linked), gain=sum(x != y for x,y in zip(raw, linked)),
                        fields=len(rows), roles=Counter(r[3] for r in rows), drop_candidates=count,
                        destinations={k:hex(roles[k]) for k in sorted({r[3] for r in rows})}))
        output.extend(linked)
    require(len(output) == len(previous) == 7993, "size")
    return bytes(output), log


def calculate(image):
    data, rows = predict(image)
    for row in rows:
        addr, off, size = row["start"], row["offset"], row["size"]
        require(image.fdes[addr]["end"] == addr+size, "FDE")
        require(data[off:off+size] == image.body(addr, size), "placement")
    require(sum(r["gain"] for r in rows) == 417 and sum(r["fields"] for r in rows) == 124, "totals")
    return data, dict(target_sha256=uc.SHA256, records=rows)


if __name__ == "__main__":
    data, record = calculate(uc.load_target())
    require(data == (HERE / "linked.bin").read_bytes() and record == read(HERE / "records.json"), "replay")
    print("Dispatch layouts: 7576 -> 7993 bytes, 124 fields")
