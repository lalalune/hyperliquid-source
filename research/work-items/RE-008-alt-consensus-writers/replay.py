"""Static #3926 placements for #115 consensus writers."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
ELF = runpy.run_path(str(ITEMS / "RE-008-node115-staking-state-field-visitors/verify.py"))
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REPORT = f"research/work-items/{HERE.name}/linked-comparison.json"
CODE = f"research/work-items/{HERE.name}/linked.bin"
PACKETS = ("signing-bindings", "tree-writers", "timed-map", "timeout-writers", "writer-depth")
INPUTS = {f"research/work-items/RE-008-node115-consensus-{p}/records.json" for p in PACKETS}
INPUTS.add("research/work-items/RE-008-node115-consensus-tree-writers/associated.json")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def unanimous(values):
    require(len(values) >= 2 and len(set(values)) == 1, "disagreeing or missing peers")
    return values[0]


def peer(target, start, offset, opcode):
    _, end = target.fde_extent(start)
    field = start + offset
    require(start + len(opcode) <= field <= end - 4, "peer outside FDE")
    require(target.read(field - len(opcode), len(opcode)) == opcode, "peer opcode")
    return field + 4 + struct.unpack("<i", target.read(field, 4))[0]


def panic_pair(t, peers, suffix, line, column):
    # Held-out LEA of Location into RDI immediately followed by indirect panic.
    place = unanimous([peer(t, a, off, b"\x48\x8d\x3d") for a, off in peers])
    slot = unanimous([peer(t, a, off+6, b"\xff\x15") for a, off in peers])
    n, row, col = struct.unpack("<QII", t.read(place+8, 16))
    path = t.read(t.relative[place], n)
    require(path.endswith(suffix) and (line, column) == (row, col), "panic location")
    t.fde_extent(t.relative[slot])
    return place, slot


def bindings(t, index):
    maps = [(0x51382d0, 525), (0x5140ab0, 527)]
    counters = [(0x58220e0, 109), (0x5822160, 109)]
    tree = b"/library/alloc/src/collections/btree/navigate.rs"
    ascend, unwrap = panic_pair(t, maps, tree, 534, 47)
    nxt, again = panic_pair(t, [(a, off+15) for a, off in maps], tree, 161, 36)
    add, overflow = panic_pair(t, counters, b"z_forks/bincode-fork/src/enc/write.rs", 78, 9)
    require(unwrap == again and "unwrap_failed" in index[t.relative[unwrap]]["label"], "unwrap slot")
    require("overflow_panic3add" in index[t.relative[overflow]]["label"], "add slot")
    reserve_peers = [(0x5822910, 273), (0x58221e0, 99), (0x5821f30, 203)]
    reserve = unanimous([peer(t, a, off, b"\xe8") for a, off in reserve_peers])
    require("do_reserve_and_handle" in index[reserve]["label"], "reserve helper")

    # The matched Signature size writers use different compact helpers for
    # borrowed vs owned writers. Each contains eight limb calls.
    owned, borrowed = [(0x5967f70, [32,61,90,119,144,169,194,219]),
                       (0x59680a0, [29,58,87,116,141,166,191,216])]
    count, borrow = [unanimous([peer(t, a, off, b"\xe8") for off in offsets])
                     for a, offsets in (owned, borrowed)]
    require(count != borrow, "size specialization")
    anchors = {
        count: "varint_encode_usize::<SizeWriter>", borrow: "varint_encode_u64::<SizeWriter>",
        0x5822910: "varint_encode_u64::<VecWriter>", 0x5821f30: "Consensus signing word",
        0x5822160: "EncoderImpl<&mut SizeWriter", 0x58220e0: "EncoderImpl<SizeWriter",
        0x58221e0: "EncoderImpl<VecWriter", 0x58223a0: "EncoderImpl<SizeWriter",
        0x59681d0: "Consensus signing signature", owned[0]: "<Signature as Encode>::encode<SizeWriter>",
        borrowed[0]: "<Signature as Encode>::encode<&mut SizeWriter>",
        0x542c7d0: "round_count", 0x542cb90: "round_ref",
    }
    for a, label in anchors.items():
        require(label in index[a]["label"] and t.fde_extent(a) == (a, index[a]["end"]), "ABI anchor")
    destinations = dict(compact=0x5822910, compact_buffer=0x5822910, compact_size=count,
                        compact_count=count, borrow=borrow, compact_borrow=borrow, queue_compact=borrow,
                        word_buffer=0x5821f30, word_count=0x58220e0, word_borrow=0x5822160,
                        address=0x58221e0, address_size=0x58223a0, reserve=reserve,
                        sig_count=owned[0], sig_borrow=borrowed[0], sig_buffer=0x59681d0,
                        signature=0x59681d0, round=0x542cb90, round_size=0x542c7d0,
                        add_site=add, overflow=overflow, unwrap=unwrap, ascend_site=ascend, next_site=nxt)
    witnesses = dict(maps=maps, counters=counters, reserve=reserve_peers, limbs=[owned, borrowed])
    return destinations, witnesses


def link(start, code, rels, sites, dest):
    body = bytearray(code)
    plan = []
    for field, site in zip(rels, sites, strict=True):
        role, off = site["role"], field["offset"]
        kind = 2 if role.endswith("_site") else 9 if role in ("overflow", "unwrap") else 4
        require(field["type"] == kind and field["addend"] == -4 and field["width"] == 4,
                "unexpected relocation")
        require(body[off:off+4] == bytes(4), "nonzero compiler slot")
        address = dest[role]
        struct.pack_into("<i", body, off, address - start - off - 4)
        plan.append(dict(offset=off, role=role, destination=address))
    return body, plan


def replay(write=False):
    image = (ROOT / ELF["TARGET_REL"]).read_bytes()
    require(sha(image) == DIGEST, "wrong target")
    t = ELF["Target"](image)
    path = ROOT / "research/byte-windows.json"
    registry = json.loads(path.read_bytes()) if write else ELF["byte_progress"].load_registry(ROOT)
    windows = registry["windows"]
    dest, witnesses = bindings(t, {r["start"]: r for r in windows})
    plans = []
    for i, current in enumerate(windows):
        old = current["prior_candidate"] if current["evidence"] == REPORT else current
        if old.get("dependency") or old["component"] != "consensus" or old["evidence"] not in INPUTS:
            continue
        if not old.get("relocations"):
            continue
        ref = old["relocations"]
        data = (ROOT / ref["path"]).read_bytes()
        require(sha(data) == registry["evidence_sha256"][ref["path"]], "evidence changed")
        record = json.loads(data)
        for key in ref["pointer"][:-1]:
            record = record[key]
        start, end = old["start"], old["end"]
        require(record["start"] == start and t.fde_extent(start) == (start, end), "FDE")
        src = old["source"]
        raw = (ROOT / src["path"]).read_bytes()
        require(sha(raw) == registry["evidence_sha256"][src["path"]], "source file")
        if src["encoding"] == "hex":
            raw = bytes.fromhex(raw.decode())
        off = src["offset"]
        code = raw[off:off+end-start]
        require(sha(code) == src["body_sha256"] == record["source_body_sha256"], "source body")
        body, fields = link(start, code, record["relocations"], record["sites"], dest)
        plans.append((i, current, old, code, body, fields))
    require(len(plans) == 23, "writer count")
    result, linked = [], bytearray()
    for i, current, old, code, body, fields in plans:
        start = old["start"]
        native = t.read(start, len(body))
        require(native == body and sha(native) == old["target_body_sha256"], hex(start))
        diffs = [k for k, (x, y) in enumerate(zip(code, native, strict=True)) if x != y]
        for field in fields:
            bad = body.copy()
            bad[field["offset"]] ^= 8
            require(bad != native, "field mutation")
        bad = body.copy()
        bad[0] ^= 1
        require(bad != native, "opcode mutation")
        source = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        result.append(dict(id=old["id"], start=start, end=old["end"], prior_sha256=sha(code),
                           fields=fields, differences=diffs, source=source))
        new = dict(old, prior_candidate=old, source=source, evidence=REPORT, relocations=None)
        if write:
            windows[i] = new
        else:
            require(current == new, "registry drift")
        linked.extend(body)
    stats = dict(windows=len(result), bytes=len(linked), gain=sum(len(r["differences"]) for r in result),
                 fields=sum(len(r["fields"]) for r in result))
    report = dict(target_sha256=DIGEST, stats=stats, witnesses=witnesses, records=result)
    for name, data in [(REPORT, (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / name).write_bytes(data)
            registry["evidence_sha256"][name] = sha(data)
        else:
            require((ROOT / name).read_bytes() == data and registry["evidence_sha256"][name] == sha(data), name)
    if write:
        path.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(HERE.name, DIGEST, stats, "field and opcode controls passed")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    replay(parser.parse_args().write)
