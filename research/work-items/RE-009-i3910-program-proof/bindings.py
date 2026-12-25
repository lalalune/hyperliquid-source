"""External symbol and consumer anchors disjoint from the executable-label initializer."""
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

from capture import one, require

ROOT = Path.cwd()
WI = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as elf

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PC = 0x15689d0
OLD = "RE-009-node115-abci-program-label"
STATIC = "RE-009-i3910-static-data"
READ = {}


def sha(data):
    return hashlib.sha256(data).hexdigest()


@lru_cache(maxsize=None)
def read(name):
    content = (WI / name).read_bytes()
    READ[name] = sha(content)
    return content


@lru_cache(maxsize=None)
def document(name):
    data = json.loads(read(name))
    if "target_sha256" in data:
        require(data["target_sha256"] == NODE, "other artifact " + name)
    return data


def blob(view, section, address, size):
    p = view._offset(section, address)
    require(view._offset(section, address + size - 1) == p + size - 1, "section bounds")
    return view.data[p:p + size]


def section(view, name):
    s = view.secs[name]
    return s["address"], memoryview(view.data)[s["offset"]:s["offset"] + s["size"]]


def search(view, raw, offsets=()):
    candidates = [a for a, f in view.fdes.items() if f["end"] - a == len(raw)]
    hits = [a for a in candidates if elf.same_code(raw, offsets, view.body(a, len(raw)))]
    return len(candidates), hits


def symbols(view, source):
    """Identify full linked functions before following any indirect calls."""
    symbols = {}
    proof = []
    for packet, suffix in (
        ("RE-002-node115-sysroot-shared-bindings-link", "19DoubleEndedIterator9next_back"),
        ("RE-002-node115-std-table-link", "5futexNtB5_4Once4call"),
        ("RE-002-node115-std-vtable-link", "rust_eh_personality"),
        ("RE-002-node115-std-float-link", "3str8converts9from_utf8"),
        ("RE-001-node115-reserve-growth", "7raw_vec12handle_error"),
        ("RE-002-node115-jemalloc-source-link", "_rjem_malloc"),
        ("RE-002-node115-jemalloc-source-link", "_rjem_sdallocx"),
    ):
        reserve = "reserve" in packet
        stem = packet + ("/comparison" if reserve else "/linked-comparison")
        candidates = []
        for r in document(stem + ".json")["records"]:
            names = [b["symbol"] for b in r.get("builds", [])]
            names.append(r.get("source_symbol", r.get("symbol", "")))
            for name in set(names):
                if name.endswith(suffix):
                    candidates.append((name, r))
        name, r = one(candidates)
        path = packet + ("/linked.bin" if reserve else "/linked-code.bin")
        size = r["length"] if "length" in r else r["end"] - r["start"]
        off = r["offset"]
        raw = read(path)[off:off + size]
        require(len(raw) == size and sha(raw) == r.get("sha256", r.get("linked_sha256")), "helper source")
        total, hits = search(view, raw)
        address = one(hits)
        symbols[name] = address
        proof.append((name, stem, off, size, total, 0, hex(address), sha(raw)))

    # The sysroot contribution of this very ThinLTO build has a unique
    # 200-byte fixed match. Its five fields are irrelevant to locating it.
    std = source["current_exe"]
    raw = bytes.fromhex(std["raw"])
    require(std["name"].endswith("3env11current_exe") and len(raw) == 220 and len(std["fields"]) == 5,
            "current_exe compiler record")
    mask = [(p, 4) for p, _, _, _ in std["fields"]]
    require(all(raw[p:p + 4] == bytes(4) for p, _ in mask), "current_exe nonzero fields")
    total, hits = search(view, raw, mask)
    address = one(hits)
    packet = "RE-002-node115-thinlto-std-vendor-census"
    census = one(r for r in document(packet + "/census.json")["records"] if r["symbol"] == std["name"])
    off = census["source_offset"]
    require(census["start"] == address and read(packet + "/bodies.bin")[off:off + len(raw)] == raw
            and census["source_body_sha256"] == sha(raw)
            and [(r["offset"], r["width"]) for r in census["relocations"]] == mask,
            "independent current_exe census")
    symbols[std["name"]] = address
    proof.append((std["name"], packet, off, len(raw), total, 20, hex(address), sha(raw)))
    return symbols, proof


def signed(view, pc, prefix):
    raw = blob(view, ".text", pc, len(prefix) + 4)
    require(raw.startswith(prefix), f"unexpected instruction at {pc:#x}")
    return pc + len(raw) + struct.unpack_from("<i", raw, len(prefix))[0]


def diagnostics(view):
    """The direct local symbol is pinned by four calls outside both candidate bodies."""
    calls = []
    for folder, filename, body, wanted in (
        ("RE-001-node115-foundation-pool", "records", "rebuilt.hex", (0x1563a60,)),
        ("RE-001-node115-foundation-io-diagnostics", "comparisons", "bodies.bin", (0x1565e50, 0x1565ec0)),
    ):
        obj = document(f"{folder}/{filename}.json")
        buf = read(f"{folder}/{body}")
        if body.endswith(".hex"):
            buf = bytes.fromhex(buf.decode())
        for row in obj.get("roots", obj.get("records")):
            start = row["start"]
            if start not in wanted:
                continue
            pos, size = row["source_offset"], row["end"] - start
            raw, code = buf[pos:pos + size], view.body(start, size)
            fields = row["relocations"]
            require(all(f["kind"] in (2, 4, 9) and f.get("width", 4) == 4 for f in fields), "caller field width")
            require(view.fdes[start]["end"] == row["end"]
                    and sha(raw) == row.get("source_sha256", row.get("source_body_sha256"))
                    and sha(code) == row.get("target_sha256", row.get("target_body_sha256"))
                    and elf.same_code(raw, [(f["offset"], 4) for f in fields], code), "caller object")
            for edge in row["bindings"]:
                name = edge.get("source_symbol", edge.get("symbol"))
                if "drop_in_place$LT$std..io..error..Error$GT$" not in name:
                    continue
                p = edge["offset"]
                item = one(f for f in fields if f["offset"] == p)
                require((item["kind"], item.get("width", 4), item["addend"]) == (4, 4, -4)
                        and raw[p - 1:p + 4] == b"\xe8" + bytes(4), "disjoint I/O drop field")
                dest = signed(view, start + p - 1, b"\xe8")
                calls.append((hex(start), hex(start + p - 1), name, dest))
    require(len(calls) == 4 and len({r[0] for r in calls}) == 3, "incomplete destructor constraints")
    return one({r[-1] for r in calls}), calls


def dynamic(view, symbols):
    base, buf = section(view, ".rela.dyn")
    relative = [(i, v, a) for i, (v, kind, a) in enumerate(struct.iter_unpack("<QQq", buf)) if kind == 8]
    got, entries = section(view, ".got")
    names = [s for s, *_ in view._symtab(".dynsym", ".dynstr")]
    destinations = {}
    proofs = []
    for name, address in symbols.items():
        idx, pos = one((i, v) for i, v, a in relative if a == address)
        personality = name == "rust_eh_personality"
        sec = ".data" if personality else ".got"
        require(blob(view, sec, pos, 8) == bytes(8), "RELATIVE file image")
        destinations[name] = pos
        proofs.append((name, ".rela.dyn", idx, 8, hex(pos), hex(address), hex(pos)))
    for name, sec, kind in (("memcpy", ".rela.dyn", 6), ("_Unwind_Resume", ".rela.plt", 7)):
        _, source = section(view, sec)
        index, slot = one((j, pos) for j, (pos, info, add) in enumerate(struct.iter_unpack("<QQq", source))
                          if (info & 0xffffffff, add) == (kind, 0) and names[info >> 32] == name)
        if name == "memcpy":
            require(got <= slot < got + len(entries) and blob(view, ".got", slot, 8) == bytes(8), "copy slot")
            binding = slot
        else:
            start, code = section(view, ".plt")
            binding = one(start + i for i in range(16, len(code), 16)
                          if code[i:i + 2] == b"\xff\x25" and
                          start + i + 6 + struct.unpack_from("<i", code, i + 2)[0] == slot)
            require(binding == start + (index + 1) * 16 and blob(view, ".got.plt", slot, 8) == struct.pack("<Q", binding + 6)
                    and blob(view, ".plt", binding + 6, 10) == struct.pack("<BIBi", 0x68, index, 0xe9,
                                                                         start - binding - 16),
                    "unwind PLT ordinal or cell")
        destinations[name] = binding
        proofs.append((name, sec, index, kind, hex(slot), name, hex(binding)))
    return destinations, relative, proofs


def consumers(view, once):
    """Two disjoint guard paths constrain the cell at offsets zero, eight and twenty-four."""
    result, sites = set(), []
    for owner, guard, branch, fast, slow, state, call, expected_pad in (
        (0x38c40f0, 0x38c451d, 0x38c4525, 0x38c452b, 0x38c4f6e, 0x38c4f8a, 0x38c4fa9, 0x38c501f),
        (0x22ed900, 0x22edebf, 0x22edec7, 0x22edecd, 0x22ee033, 0x22ee049, 0x22ee068, 0x22ee073),
    ):
        size = view.fdes[owner]["end"] - owner
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        insns = {i.address: i for i in decoder.disasm(view.body(owner, size), owner)}
        require(signed(view, branch, b"\x0f\x85") == slow and insns[guard + 6].bytes == b"\x85\xc0"
                and signed(view, call, b"\xff\x15") == once and signed(view, call + 6, b"\xe9") == fast,
                "guard, call or return edge")
        require(all(i in insns for i in (guard, branch, fast, slow, state, call, call + 6)), "consumer boundaries")
        targets = {signed(view, guard, b"\x8b\x05") - 24, signed(view, fast, b"\x0f\x10\x05") - 8,
                   signed(view, slow, b"\x48\x8d\x05"), signed(view, state, b"\x48\x8d\x3d") - 24}
        address = one(targets)
        pad = one(owner + pad for p, n, pad, _ in view.frame(owner)["sites"]
                  if owner + p <= call < owner + p + n)
        require(pad == expected_pad and pad in insns, "consumer cleanup")
        sites.append((hex(owner), hex(guard), hex(slow), hex(state), hex(call), hex(pad), hex(fast), hex(address)))
        result.add(address)
    return one(result), sites
