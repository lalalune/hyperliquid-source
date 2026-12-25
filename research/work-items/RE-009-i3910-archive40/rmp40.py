"""Select the RMP sink family without a size, vicinity or expected destination for the differing helpers."""
from bisect import bisect_right
from collections import Counter, defaultdict
import struct

import numpy as np

from common40 import CS, only, require, same

KEYS = ("block", "receipts", "system_txs", "read_precompile_calls", "highest_precompile_address")
TAGS = {"map": "write_map_len", "array": "write_array_len", "str": "write_str",
        "block": "m_evmblockwire", "receipts": "m_receipt7Receipt", "system_txs": "m_systemtx8SystemTx",
        "maps": "m_l1map", "some": "FixedBytesKj14_", "none": "serialize_none"}


def direct(v, a):
    return [to for _, to in v.direct(a)]


def role(f):
    if f["kind"] == 2:
        return "key."+bytes.fromhex(f["compiled"]["data"]).decode()
    name = f["symbol"]
    require(f["kind"] == 4 and "FallibleWriter" in name, "RMP sink")
    found = only(k for k, tag in TAGS.items() if tag in name)
    if found in ("receipts", "system_txs"):
        require("collect_seq" in name and "3Vec" in name, "typed vector")
    if found == "maps":
        require(all(tag in name for tag in ("Address", "ReadPrecompileInput", "ReadPrecompileResult")),
                "nested L1Map")
    return found


def bindings(row):
    raw = bytes.fromhex(row["body"])
    expected = ["map", "array"]
    for key, call in zip(KEYS, ("block", "receipts", "system_txs", "maps", "some"), strict=True):
        expected += ["key."+key, "str", call]
    expected.append("none")
    same([role(f) for f in row["fields"]], expected, "wrong archive order")
    for f in row["fields"]:
        if f["kind"] == 2:
            n = len(bytes.fromhex(f["compiled"]["data"]))
            i = f["offset"]+4
            same(raw[i:i+5], b"\xba"+struct.pack("<I", n), "encoded key length")
    return {role(f): f["compiled"] for f in row["fields"]}


def relative_sources(v, values, lea):
    """Scan all text by byte, then insist each proposed site is a decoded instruction in another FDE."""
    s = v.secs[".text"]
    off, size, base = s["offset"], s["size"], s["address"]
    u = np.frombuffer(v.data, np.uint8, offset=off, count=size)
    rel = np.ndarray((size-3,), dtype="<i4", buffer=v.data, offset=off, strides=(1,))
    starts = sorted(v.extents)
    out = defaultdict(list)
    targets = sorted(values)
    for lo in range(0, size-4, 1 << 21):
        hi = min(lo+(1 << 21), size-4)
        op = u[lo:hi]
        if lea:
            pos = lo+np.flatnonzero(op == 0x8d)
            pos = pos[(pos > 0) & (pos+6 <= size)]
            pos = pos[((u[pos-1] & 0xfb) == 0x48) & ((u[pos+1] & 0xc7) == 5)]+2
        else:
            pos = lo+np.flatnonzero((op & 0xfe) == 0xe8)+1
        dst = base+pos+4+rel[pos]
        for q in np.flatnonzero(np.isin(dst, targets)):
            pc, dest = base+int(pos[q])-(3 if lea else 1), int(dst[q])
            i = bisect_right(starts, pc)-1
            if i < 0:
                continue
            a = starts[i]
            if pc+5 > a+v.extents[a] or a in v.held:
                continue
            ok = any(p == pc and ((n == 7 and m == "lea" and "rip" in arg) if lea else
                                 (n == 5 and m in ("call", "jmp") and arg == hex(dest)))
                     for p, n, m, arg in v.decode(a))
            if ok:
                out[dest].append((a, pc-a+(3 if lea else 1)))
    return out


def literals(v, a):
    result = []
    seq = v.decode(a)
    for i, (pc, n, mnemonic, arg) in enumerate(seq):
        if mnemonic != "lea" or n != 7 or "rip" not in arg:
            continue
        regs = {"rsi": "edx", "rdx": "ecx"}
        dest = regs.get(arg.split(",")[0])
        if dest is None:
            continue
        p = v.memory_operand(a, pc-a+3)
        for _, _, m, x in seq[i+1:i+4]:
            if m != "mov" or not x.startswith(dest+", "):
                continue
            try:
                length = int(x.split(", ")[1], 0)
            except ValueError:
                break
            if 0 < length <= 48 and v.in_section(p, length, ".rodata"):
                raw = v.read(p, length)
                if raw.isascii():
                    result.append((pc-a+3, p, raw.decode()))
            break
    return result


def string_witnesses(v, peers):
    # Each typed peer has one complete fixed-byte match among all remaining FDEs.
    seen = {k: v.peer(peers[k]) for k in ("input", "result", "json")}
    get = lambda name: [word for _, _, word in literals(v, seen[name])]
    same(get("input"), ["input", "gas_limit"])
    same(get("result"), ["Ok", "Error", "UnexpectedError", "OutOfGas", "gas_used", "bytes"])
    same(get("json"), list(KEYS))
    out = {"key."+word: p for _, p, word in literals(v, seen["json"])}
    links = {
        "map": {"input": [0x34], "result": [0x3f, 0x89]},
        "array": {"input": [0x66], "result": [0x133]},
        "str": {"input": [0xb8], "result": [0x62, 0xbb, 0xe5, 0x119, 0x162]},
    }
    for label, witnesses in links.items():
        out[label] = only(v.edge(seen[key], offset) for key, offsets in witnesses.items() for offset in offsets)
    for label, expected in (("map", (0x80, 0xde, 0xdf)), ("array", (0x90, 0xdc, 0xdd)),
                            ("str", (0xa0, 0xd9, 0xda, 0xdb))):
        instructions = v.decode(out[label])
        for value in expected:
            require(any(m in ("mov", "cmp", "xor") and arg.endswith(", "+hex(value))
                        for _, _, m, arg in instructions), "missing MessagePack marker")
    return seen, out, links


def find_writers(v, sink):
    anchors = {"block": "Reth115", "receipts": "cumulative_gas_used", "system_txs": "receipt"}
    s = v.secs[".rodata"]
    literals_by_role = {}
    for k, word in anchors.items():
        i = s["offset"]
        found = []
        while True:
            i = v.data.find(word.encode(), i, s["offset"]+s["size"])
            if i < 0:
                break
            found.append(s["address"]+i-s["offset"])
            i += 1
        literals_by_role[k] = found
    users = relative_sources(v, set().union(*literals_by_role.values()), True)
    names = {"block": ["Reth115"], "receipts": ["tx_type", "success", "cumulative_gas_used", "logs"],
             "system_txs": ["tx", "receipt", "from"]}
    chosen = {}
    search = {}
    for k, addresses in literals_by_role.items():
        raw = {a for addr in addresses for a, _ in users[addr]}
        keys = {a for a in raw if [s for _, _, s in literals(v, a) if s in names[k]] == names[k]}
        need = {sink["map"], sink["str"]}
        if k != "block":
            need.add(sink["array"])
        matches = [a for a in keys if need <= set(direct(v, a))]
        chosen[k] = only(matches)
        search[k] = dict(rodata=len(addresses), lea_users=sorted(map(hex, raw)), keys=sorted(map(hex, keys)),
                         selected=hex(chosen[k]), literals=[[hex(i), hex(p), s] for i, p, s in literals(v, chosen[k])])
    require(chosen["receipts"] in direct(v, chosen["system_txs"]), "nested receipt type")
    seq = v.decode(chosen["system_txs"])
    same(sum(m == "mov" and x.startswith("byte ptr [") and x.endswith(", 0xc0") for _, _, m, x in seq), 2)
    return chosen, search


def collect(v, writers, array):
    edges = relative_sources(v, (writers["receipts"], writers["system_txs"]), False)
    out, evidence = {}, {}
    for k, stride in (("receipts", 40), ("system_txs", 288)):
        child = writers[k]
        callers = Counter(a for a, _ in edges[child])
        choices = [a for a, n in callers.items() if n == 3 and array in direct(v, a)]
        root = only(choices)
        require(sum(m == "add" and x.endswith(", "+hex(stride)) for _, _, m, x in v.decode(root)) >= 2,
                "sequence stride")
        out[k] = root
        evidence[k] = dict(calls=[[hex(a), hex(i)] for a, i in edges[child]], selected=hex(root), stride=stride)
    return out, evidence


def maps(v, model, seen, array):
    # Enumerate every normalized L1Map wrapper. The outer and inner collectors both
    # carry a two-element marker, and the inner must call both typed precompile writers.
    def pair(a):
        return array in direct(v, a) and any(m == "mov" and arg.startswith("byte ptr [")
                                            and arg.endswith(", 0x92") for _, _, m, arg in v.decode(a))
    paths = []
    alternatives = {}
    for root in v.code(model):
        outer = only(direct(v, root))
        alternatives[hex(root)] = hex(outer)
        if not pair(outer):
            continue
        for inner in direct(v, outer):
            if pair(inner) and {seen["input"], seen["result"]} <= set(direct(v, inner)):
                paths.append((root, outer, inner))
    root, outer, inner = only(paths)
    require(sum(m == "imul" and arg.endswith(", 0x38") for _, _, m, arg in v.decode(root)) == 3, "deque stride")
    return root, dict(choices=alternatives, chain=[hex(x) for x in (root, outer, inner)])


def options(v, models, sink, system):
    some = v.code(models["some"])
    ok = only(a for a in some if sink["str"] in direct(v, a) and a in direct(v, system))
    common = set.intersection(*(set(direct(v, sink[k])) for k in ("map", "array", "str")), set(direct(v, system)))
    same(len(common), 2, "shared allocation paths")
    none = v.code(models["none"])
    nil = only(a for a in none if set(direct(v, a)) == common)
    require(any(m == "mov" and x.startswith("byte ptr [") and x.endswith(", 0xc0")
                for _, _, m, x in v.decode(nil)), "nil marker")
    return dict(some=ok, none=nil), dict(some=list(map(hex, some)), none=list(map(hex, none)),
                                         shared=list(map(hex, sorted(common))))


def predict(v, row, peers):
    models = bindings(row)
    seen, sink, links = string_witnesses(v, peers)
    writers, search = find_writers(v, sink)
    seq, seq_details = collect(v, writers, sink["array"])
    nested, paths = maps(v, models["maps"], seen, sink["array"])
    tail, option_details = options(v, models, sink, writers["system_txs"])
    table = dict(sink, block=writers["block"], maps=nested, **seq, **tail)
    fields = [(f["offset"], table[role(f)], role(f)) for f in row["fields"]]
    return fields, dict(peers={k: hex(a) for k, a in seen.items()}, links=links, writers=search, vectors=seq_details,
                        maps=paths, option=option_details, roles={k: hex(a) for k, a in table.items()})
