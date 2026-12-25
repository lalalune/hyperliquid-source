"""Resolve native and stand-in scan references using evidence outside the subject."""
from bisect import bisect_right
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

PACKETS = Path.cwd() / "research/work-items"
sys.path.insert(0, str(PACKETS / "RE-009-i3910-archive-tx-placement"))
from check import addresses, one, prior, require, sha, word
from visitor import data, read, rows, secs

START, END = 0x2698000, 0x26985cc
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
dyn, resume = addresses(data, secs)
frames = {r["start"]: r["fde"] for r in rows}

# Peers that are used for an additional search over same-sized FDEs.
PEERS = {
    "point": "node115-fp-storage-block-point-2698f40",
    "key": "node115-fp-storage-block-26990d0",
    "prefix": "node115-fp-storage-reader-2697f20",
    "decode": "node115-fp-storage-errors-26985d0",
    "pair_drop": "node115-storage-archive-pair-drop-26b51d0",
    "raw_drop": "node115-sysroot-storage-reads-26ac0f0",
    "options_drop": "node115-sysroot-storage-reads-2437f20",
    "vec_drop": "node115-vecdrop-variant-26a7a70",
    "grow_one": "node115-harness-rematch-05-5963570",
    "iterator": "node115-rust-vendor-w5-vendored-crates-2a0da50",
}
GOT = {
    "_rjem_sdallocx": "node115-native-w3-tls-0320",
    "panic_in_cleanup": "node115-std-1680cab",
    "unwrap_failed": "node115-std-1680c10",
    "rocksdb_readoptions_create": "node115-vendor-5d34c90",
    "rocksdb_create_iterator": "node115-vendor-5d34520",
    "rocksdb_iter_seek_for_prev": "node115-vendor-5d34890",
    "rocksdb_iter_seek": "node115-vendor-5d34840",
    "rocksdb_iter_valid": "node115-rocksdb-link-5d34810",
    "rocksdb_iter_key": "node115-rocksdb-link-5d34900",
    "rocksdb_iter_value": "node115-rocksdb-link-5d34920",
    "rocksdb_iter_next": "node115-rocksdb-link-5d348e0",
    "rocksdb_iter_prev": "node115-rocksdb-link-5d348f0",
    "rocksdb_iter_destroy": "node115-rocksdb-link-5d347e0",
    "rocksdb_readoptions_destroy": "node115-vendor-5d34d20",
}
DIRECT = {
    "key": ("4keys6Prefix3key17h", "7row_key"),
    "prefix": ("4keys6Prefix10key_prefix17h", "10row_prefix"),
    "decode": ("6reader13decode_stored17h", "7archive10decode_row"),
    "projection": ("16in_place_collect18from_iter_in_place",),
    "pair_drop": ("ptr493drop_in_place$LT$$LP$u64$C$node115_archive_block", "13drop_in_placeTyNt"),
    "raw_drop": ("ptr171drop_in_place$LT$rocksdb..db_iterator..DBRawIterator", "7rocksdb7RawIter"),
    "options_drop": ("ptr53drop_in_place$LT$rocksdb..db_options..ReadOptions", "7rocksdb11ReadOptions"),
    "vec_drop": ("ptr516drop_in_place$LT$alloc..vec..Vec$LT$$LP$u64", "5alloc3vec3VecTyNt"),
}


def frame(va):
    at = frames[va]
    f = read(at, 4 + word(read(at, 4), 0))
    require(at + 8 + word(f, 8) == va, "FDE start")
    return f


def outside(va, size):
    require(va+size <= START or va >= END, "overlapping witness")
    return read(va, size)


def projection():
    # Read the compiler record even when the registry lists placed bytes.
    p = PACKETS / "RE-009-i3910-archive-projection"
    r = one(json.loads((p / "census.json").read_text())["records"])
    b = (p / "bodies.bin").read_bytes()
    require(sha(b) == r["source_body_sha256"] and len(b) == r["end"] - r["start"],
            "projection source")
    return r["start"], r["target_sha256"], b, r["relocations"]


def compiler(w, size):
    # Use the original compiler result even for peers placed by a later wave.
    while "prior_candidate" in w:
        w = w["prior_candidate"]
    source = w["source"]
    path = Path(source["path"])
    b = path.read_bytes() if source["encoding"] == "binary" else bytes.fromhex(path.read_text())
    b = b[source["offset"]:source["offset"]+size]
    require(sha(b) == source["body_sha256"] and len(b) == size, "peer source")
    r = w["relocations"]
    fields = json.loads(Path(r["path"]).read_text())
    for k in r["pointer"]:
        fields = fields[k]
    return b, fields


def candidates(code, refs, entries):
    mask = set()
    for r in refs:
        offset = r["offset"]
        require(0 <= offset <= len(code)-4 and r.get("width", 4) == 4, "peer field")
        mask.update(range(offset, offset+4))
    require(len(mask) == 4*len(refs), "peer overlaps")
    hits = []
    for va in entries:
        body = outside(va, len(code))
        if all(i in mask or a == b for i, (a, b) in enumerate(zip(body, code))):
            require(word(frame(va), 12) == len(code), "peer extent")
            hits.append(va)
    return dict(source_sha256=sha(code), field_bytes=len(mask), same_size=len(entries),
                candidates=sorted(hits))


def inbound(choices):
    # Look for direct calls and tail jumps in disjoint indexed functions.
    # A linear instruction boundary check removes accidental opcode bytes.
    callers = {v: [] for v in choices}
    indices = sorted(frames)
    text = secs[".text"]
    for base, stop in ((text["address"], START), (END, text["address"]+text["size"])):
        code = outside(base, stop-base)
        for opcode in (b"\xe8", b"\xe9"):
            pos = -1
            while (pos := code.find(opcode, pos+1, len(code)-4)) >= 0:
                pc = base + pos
                dest = pc + 5 + word(code, pos+1)
                if dest not in callers:
                    continue
                owner = indices[bisect_right(indices, pc)-1]
                n = word(frame(owner), 12)
                if pc+5 <= owner+n and any(i.address == pc and i.size == 5
                                           for i in md.disasm(outside(owner, n), owner)):
                    callers[dest].append(pc)
    return callers


def peer_records():
    ids = {**PEERS, **GOT, "personality": "node115-std-5cad7b0"}
    wanted = set(ids.values())
    windows = {w["id"]: w for w in prior.load_registry(Path.cwd())["windows"]
               if w["target"] == "node115" and w["id"] in wanted}
    require(set(windows) == wanted, "missing peer")
    by_size = defaultdict(list)
    for va, at in frames.items():
        n = word(read(at+12, 4), 0)
        if va+n <= START or va >= END:
            by_size[n].append(va)
    peers = {}
    for name, wid in ids.items():
        w = windows[wid]
        va, n = w["start"], w["end"] - w["start"]
        digest = sha(outside(va, n))
        require(digest == w["target_body_sha256"], wid)
        p = peers[name] = dict(id=wid, start=va, size=n, sha256=digest)
        if name in PEERS:
            p.update(candidates(*compiler(w, n), by_size[n]))
    va, digest, code, refs = projection()
    require(sha(outside(va, len(code))) == digest, "projection")
    peers["projection"] = dict(id="RE-009-i3910-archive-projection", start=va,
                               size=len(code), sha256=digest,
                               **candidates(code, refs, by_size[len(code)]))
    chosen = {name: one(p["candidates"]) for name, p in peers.items()
              if "candidates" in p and name not in ("raw_drop", "options_drop")}

    def e8(name, off):
        pc = chosen[name] + off
        call = outside(pc, 5)
        require(call[0] == 0xe8, "witness call")
        return pc + 5 + word(call, 1)

    require(e8("point", 0x27) == chosen["key"] and e8("point", 0x84) == chosen["decode"]
            and e8("key", 0x14) == chosen["prefix"], "point and key xrefs")
    # Five destructor copies for each of these types. A separate constructor
    # names the options drop. For the local raw cursor drop use both ordering
    # among archive drops and absence of other direct FDE callers.
    choices = peers["options_drop"]["candidates"]
    require(len(choices) == 5, "options copies")
    chosen["options_drop"] = one(c for c in choices if c == e8("iterator", 0xdb))
    choices = peers["raw_drop"]["candidates"]
    require(len(choices) == 5, "raw cursor copies")
    selected = one(c for c in choices if chosen["vec_drop"] < c < chosen["pair_drop"])
    incoming = inbound(choices)
    require(selected == one(c for c in choices if not incoming[c]), "raw cursor callers")
    peers["raw_drop"]["external_direct_refs"] = {hex(c): sorted(incoming[c]) for c in choices}
    chosen["raw_drop"] = selected
    for name, addr in chosen.items():
        require(addr == peers[name]["start"], "registration mismatch " + name)

    pc = chosen["iterator"] + 0xc4
    inst = outside(pc, 13)
    require(inst[:3] == b"\x48\x8d\x3d" and inst[7:9] == b"\xff\x15" and
            dyn[pc+13+word(inst, 9)] == ("relative", peers["unwrap_failed"]["start"]),
            "iterator Location and unwrap")
    dest = pc + 7 + word(inst, 3)
    tag, path = dyn[dest]
    pattern = struct.pack("<QQII", 0, 64, 109, 51)
    require(tag == "relative" and outside(path, 64).endswith(b"z_vendor/rocksdb/src/db_iterator.rs"),
            "iterator path")
    copies = sorted(a for a, target in dyn.items() if target == (tag, path)
                    and outside(a, 24) == pattern)
    require(dest in copies and len(copies) == 3, "Location copies")
    peers["location"] = dict(start=dest, candidates=copies, witness=pc, path_va=path,
                             path=outside(path, 64).decode(), line=109, column=51)
    return peers


def role(sym, kind):
    if kind == 2:
        require(sym.startswith("anon."), "expected source Location")
        return "location"
    if kind == 4:
        if sym == "_Unwind_Resume":
            return sym
        return one(k for k, tags in DIRECT.items() if any(t in sym for t in tags))
    require(kind == 9, "GOTPCREL")
    if sym in ("bcmp", "memcmp", "memcpy") or sym in GOT:
        return sym
    return one(k for k in ("grow_one", "panic_in_cleanup", "unwrap_failed") if k in sym)


def binding(name, kind, peers):
    if kind == 2:
        return peers[name]["start"], "iterator Location"
    if kind == 4:
        if name == "_Unwind_Resume":
            return resume, "JUMP_SLOT _Unwind_Resume"
        return peers[name]["start"], "direct " + peers[name]["id"]
    if name in ("bcmp", "memcmp", "memcpy"):
        target, via = ("glob", name), "GLOB_DAT " + name
    else:
        target, via = ("relative", peers[name]["start"]), "RELATIVE " + peers[name]["id"]
    slot = one(a for a, dest in dyn.items() if dest == target)
    return slot, via
