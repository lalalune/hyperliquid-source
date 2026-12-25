"""Derive BlockBody and Display symbol assignments without the four functions."""
from bisect import bisect_right
from collections import defaultdict
import struct

import numpy as np

from hold import A, B, C, D, N, ROLES, only, places, rels, require, sha, witness


def words(t, candidates):
    """An over-approximation of references. Include unaligned and non-instruction words."""
    sec = only(s for s in t.sections if s["name"] == ".text")
    start = sec["address"]
    fdes = sorted(t.fdes)
    refs = defaultdict(list)
    for off in range(0, sec["size"]-3, 1 << 20):
        pos = start+off
        q = sec["offset"]+off
        end = min(q+(1 << 20)+3, sec["offset"]+sec["size"])
        data = np.ndarray(shape=(end-q-3,), buffer=t.data, dtype="<i4", offset=q, strides=(1,))
        addr = data+np.arange(pos+4, pos+4+len(data), dtype=np.int32)
        for i in np.flatnonzero(np.isin(addr, np.array(candidates, dtype=np.int32), kind="sort")):
            va, dest = pos+int(i), int(addr[i])
            if any(va < a+n and va+4 > a for a, n in N.items()):
                continue
            j = bisect_right(fdes, va)-1
            a = fdes[j] if j >= 0 and va < t.fdes[fdes[j]]["end"] else 0
            refs[dest].append([a, va-a])
    return refs


def context(t, m, pools):
    # One entry for each step of the same generic context destructor.
    items = {}
    for outer in pools["context"]:
        root = places(t, outer)
        ring, block = root[105], root[225]
        require(ring in pools["ring"] and root[243] == block, "context field calls")
        calls = places(t, ring)
        tx = only({calls[k] for k in (241, 449, 528, 640)})
        require(tx in pools["tx"], "ring element drop")
        items[outer] = dict(block=block, ring=ring, element=tx)
        if block != B:
            require(block in pools["429"]+pools["446"], "outside block")
            entries = places(t, block)
            require(entries[49] == entries[353] == tx and entries[393] in pools["header"],
                    "outside wrapper disagrees")
            items[outer]["header"] = entries[393]
    parent = only(p for p, row in items.items() if row["block"] == B)
    require(len(items) == 4, "outside controls")
    tx = items[parent]["element"]
    require(tx == only({x["element"] for x in items.values()}), "element grouping")
    # The closest 748-byte copy in address order competes with the owner graph.
    closest = min(pools["tx"], key=lambda a: abs(a-B))
    require(closest != tx, "address control")
    headers = pools["header"]
    refs = words(t, headers)
    seen = {}
    for h in headers:
        callers = []
        for a, off in refs[h]:
            if a and t.read(a+off-1, 1) in (b"\xe8", b"\xe9"):
                found = t.external(a).get(off)
                if found and found[1] == h:
                    callers.append([a, off])
        seen[h] = dict(words=len(refs[h]), callers=callers,
                       relative=[ptr for ptr, dest in t.relative.items() if dest == h])
    chosen = only(h for h, v in seen.items() if not v["words"] and not v["relative"])
    require(all(v["callers"] or v["relative"] for h, v in seen.items() if h != chosen),
            "unused header competitor")
    for block in [B, *pools["429"], *pools["446"]]:
        expected = min(h for h in headers if h > block)
        if block == B:
            require(expected == chosen, "header adjacency and incoming use disagree")
        else:
            require(places(t, block)[393] == expected, "outside adjacency")
    t.proof["ownership"] = dict(contexts=items, parent=parent, sibling_drop=tx, rejected_nearest=closest,
                                header=chosen, outside_header_uses=seen)
    return tx, chosen


def diagnostic(t, model, pools):
    pad = only(pools["pad"])
    slot = t.got(pad)
    require(len(pools["string"]) == 61 and all(places(t, a) == {16: slot} for a in pools["string"]),
            "sibling disagreement")
    callers = {}
    for caller in (0x5a07ec0, 0x5a08720):
        sites = t.external(caller)
        selected = []
        for off, target in ((0x236, C), (0x2b8, D)):
            op, dest = sites[off]
            require(op.mnemonic == "lea" and dest == target and op.address == caller+off-3,
                    "formatter reference")
            store = next(t.decoder.disasm(t.read(op.address+op.size, 8), op.address+op.size))
            require(store.mnemonic == "mov" and store.op_str == "qword ptr [rsp + 8], rax",
                    "formatter argument slot")
            selected.append([op.address, dest])
        callers[caller] = selected
    t.proof["diagnostic"] = dict(pad=pad, slot=slot, users=callers)
    return slot


def plan(t, model):
    pools = {k: t.matches(k, bytes.fromhex(o["body"]), rels(o))
             for k, o in model.items() if k != "block"}
    tx, header = context(t, model, pools)
    slot = diagnostic(t, model, pools)
    symbols = {model["pad"]["symbol"]: slot}
    runtime = {}
    for role in ("tx", "header"):
        for a in pools[role]:
            edges = places(t, a)
            for off, name, kind, add in model[role]["fields"]:
                if name in ("_rjem_sdallocx", "_Unwind_Resume") or "panic_in_cleanup" in name:
                    require(runtime.setdefault(name, edges[off]) == edges[off], "runtime controls")
    imports = witness.imports(t)
    require(len(runtime) == 3 and runtime["_Unwind_Resume"] == imports["resume"], "PLT")
    t.proof["runtime"] = runtime
    symbols.update(runtime)
    for off, name, kind, add in model["block"]["fields"]:
        if "EthereumTxEnvelope" in name:
            symbols[name] = tx
        if "header..Header" in name:
            symbols[name] = header
        require(name in symbols and add == -4 and kind in (4, 9), "unplaced drop symbol")
    return symbols, pools


def link(a, obj, symbols):
    raw = bytearray.fromhex(obj["body"])
    for off, name, kind, add in obj["fields"]:
        require(raw[off:off+4] == bytes(4) and add == -4, "nonzero placeholder")
        struct.pack_into("<i", raw, off, symbols[name]+add-a-off)
    return bytes(raw)


def frames(t, model):
    for a, role in ROLES.items():
        p = t.plans[a]
        fde = p["fde"]
        obj = model[role]
        if a == B:
            require(obj["augmentation"] == "zPLR", "drop augmentation")
            # The original object projection retains the CFI program and strips
            # terminal zero fill. Both physical extents are fixed by neighbors.
            tail = bytearray(b"\x04"+bytes(4)+bytes.fromhex(obj["cfi"]))
            table = bytes.fromhex(obj["lsda"])
            require(len(table) == t.spans[p["lsda"]] and len(tail)+17 == t.spans[fde], "CFI padding")
            tail.append(0)
            struct.pack_into("<i", tail, 1, p["lsda"]-fde-17)
            prog = struct.pack("<IiiI", 12+len(tail), fde+4-p["cie"], a-fde-8, N[a])+tail
            parsed = witness.unwind.parse_lsda(table, 0, len(table), None)
            require(not parsed["types"], "LSDA types")
            p.update(table=table.hex(), sites=parsed["sites"], common=model["429"]["cie"])
        else:
            prog = bytearray.fromhex(obj["fde"])
            require(len(prog) == 20 and prog[8:12] == bytes(4), "string FDE")
            struct.pack_into("<Ii", prog, 4, fde+4-p["cie"], a-fde-8)
            p.update(common=obj["cie"])
        require(t.spans[fde] == len(prog), "frame extent")
        p.update(frame=prog.hex(), index_entry=struct.pack("<ii", a-p["hdr"], fde-p["hdr"]).hex())


def reject_mutations(a, b):
    require(a == b and a and a[:-1] != b and a+b"\0" != b, "exact extent")
    for i in range(len(a)):
        shifted = bytearray(a)
        shifted[i] ^= 1
        require(shifted != b, "accepted byte flip")
    return len(a)


def compare_frame(t, a):
    p, native = t.plans[a], t.fdes[a]
    require(native["end"] == a+N[a] and native["fde"] == p["fde"] and native["cie"] == p["cie"],
            "exact FDE")
    out = {}
    for key, field in (("index", "index_entry"), ("fde", "frame")):
        val = bytes.fromhex(p[field])
        out[key] = reject_mutations(val, t.read(p[key], len(val)))
    common = bytearray.fromhex(p["common"])
    raw = t.read(p["cie"], len(common))
    if a == B:
        ptr = p["cie"]+19+struct.unpack_from("<i", raw, 19)[0]
        require(witness.unwind.TARGET_NAMES[t.relative[ptr]] == "rust_eh_personality", "Rust personality")
        struct.pack_into("<i", common, 19, ptr-p["cie"]-19)
        lsda = bytes.fromhex(p["table"])
        require(native["lsda"] == p["lsda"], "LSDA address")
        out["lsda"] = reject_mutations(lsda, t.read(p["lsda"], len(lsda)))
    out["cie"] = reject_mutations(common, raw)
    return dict(rejected_flips=out, cie_sha256=sha(raw))
