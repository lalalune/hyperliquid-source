"""Static #115 withdrawal unwind replay. Run build.sh first, then compare stdout to records.json."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
from unwind_compare_115 import require
from unwind_registry import frame_digest

WORK = ROOT / "work/i3917-pair-b"
B1 = HERE.with_name("RE-011-node115-bridge-identity-batch-1")
B2 = HERE.with_name("RE-011-node115-bridge-identity-batch-2")
START, END = 0x44D83F0, 0x44D8583
CIE, FDE, LSDA = 0x103D604, 0x12A6FDC, 0x33C1E8
PERSONALITY, SLOT = 0x5CAD7B0, 0x64EFA28
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return sha256(data).hexdigest()


def captured():
    data = (ROOT / uc.TARGET).read_bytes()
    require(digest(data) == SHA, "artifact")
    secs = {s["name"]: s for s in uc.sections(data)}

    def read(name, va, length):
        s = secs[name]
        delta = va - s["address"]
        require(0 <= delta <= s["size"] - length, name)
        pos = s["offset"] + delta
        return data[pos:pos + length]

    def registered(shard, start, end):
        path = ROOT / "research/byte-windows" / shard
        row, = [r for r in json.loads(path.read_bytes())["windows"] if r["start"] == start]
        source = row["source"]
        body = read(".text", start, end - start)
        with (ROOT / source["path"]).open("rb") as f:
            f.seek(source["offset"])
            require(f.read(source["length"]) == body, "registered placed body")
        require(row["end"] == end and row["target"] == "node115" and
                digest(body) == source["body_sha256"] == row["target_body_sha256"], "registry")
        return body, row["id"]

    text, ident = registered("fp-bridge.json", START, END)
    personality, pid = registered("dep-rust-std.json", PERSONALITY, 0x5CADD4F)
    require(ident == "node115-i3917-bridge-withdraw-44d83f0" and pid == "node115-std-5cad7b0", "IDs")
    hdr = secs[".eh_frame_hdr"]["address"]
    enc, ptr, count = struct.unpack("<4siI", read(".eh_frame_hdr", hdr, 12))
    require(enc == bytes.fromhex("011b033b") and hdr+4+ptr == secs[".eh_frame"]["address"] and
            81823 < count, "unwind header")
    entry = read(".eh_frame_hdr", hdr + 12 + 81823*8, 8)
    require(struct.unpack("<ii", entry) == (START-hdr, FDE-hdr), "header lookup")
    cie, fde = read(".eh_frame", CIE, 32), read(".eh_frame", FDE, 60)
    require(struct.unpack_from("<IIiIBi", fde) ==
            (56, FDE+4-CIE, START-FDE-8, END-START, 4, LSDA-FDE-17), "FDE fields")
    parsed = uc.parse_cie(cie, 0, 8, len(cie), CIE, 0)
    require(parsed["augmentation"] == "zPLR" and parsed["personality_slot"] == SLOT, "CIE")
    nxt = FDE + len(fde)
    neighbor = read(".eh_frame", nxt, 21)
    require(struct.unpack("<IIiIBi", neighbor) ==
            (80, nxt+4-CIE, 0x44D8A10-nxt-8, 1607, 4, LSDA+40-nxt-17), "next LSDA")
    table = read(".gcc_except_table", LSDA, 40)
    caller = read(".text", 0x2C3F2C6, 6)
    require(caller == b"\xff\x15" + struct.pack("<i", 0x64E7BA8-0x2C3F2CC), "caller")
    slots = {SLOT: PERSONALITY, 0x64E7BA8: START, 0x648C5F8: 0x44E0810,
             0x64DF4C0: 0x1680CAB, 0x64DF6A0: 0x1680C30, 0x64DF770: 0x1680BD0, 0x64DF9F0: 0x5C87D50}
    s = secs[".rela.dyn"]
    relas = [r for r in struct.iter_unpack("<QQq", read(".rela.dyn", s["address"], s["size"]))
             if r[0] in slots or r[1:] == (8, PERSONALITY)]
    require(sorted(relas) == sorted((k, 8, v) for k, v in slots.items()), "RELATIVE witnesses")
    require(read(".data", SLOT, 8) == bytes(8), "personality slot")
    return text, (cie, fde, table), dict(header_entry=entry.hex(), next_fde_prefix=neighbor.hex(),
        caller=caller.hex(), relative_relas=[struct.pack("<QQq", *r).hex() for r in relas],
        registry=[ident, pid], personality_sha256=digest(personality))


def compiled(name, target, redirect=False):
    raw = (WORK / "first" / name).read_bytes()
    require(raw == (WORK / "second" / name).read_bytes(), "two builds " + name)
    obj = uc.Object(raw)
    (_, sec, off, size), = [r for r in obj.functions() if "withdraw" in r[0]]
    text = obj.section(sec)
    require((off, size) == (0, END-START) and text == (B1 / "body.bin").read_bytes(), "compiler body")
    prior = json.loads((B2 / "records.json").read_bytes())
    require(prior["target_sha256"] == SHA and digest(text) == prior["input_sha256"], "prior input")
    rels, placed, calls = obj.relocations(sec), bytearray(text), []
    require(len(rels) == len(prior["placements"]) == 17, "text RELA count")
    for row in prior["placements"]:
        pos, key = row["offset"], row["binding"]
        kind, _, add = rels[pos]
        require((kind, add) == (row["type"], row["addend"]) and text[pos:pos+4] == bytes(4), key)
        dest = int(prior["bindings"][key], 16)
        struct.pack_into("<i", placed, pos, dest + add - START - pos)
        if kind in (4, 9):
            op = b"\xe8" if kind == 4 else b"\xff\x15"
            require(text[pos-len(op):pos] == op and add == -4, "call encoding")
            calls.append((pos-len(op), pos+4, key, hex(dest)))
    require(placed == target and len(calls) == 7, "placed wrapper")

    obj.frame_places()
    i, pos, end, (cie, _), base = obj._sites[sec, off]
    eh, rels = obj.section(i), obj.relocations(i)
    if redirect:
        # Substitute the next FDE's valid PC32 relocation in the parsed object only.
        rels[pos+17] = rels[end+17]
        require(obj.section_name(obj.place(rels[pos+17])[0]) == ".gcc_except_table.withdraw_many",
                "control setup")
    frame = obj.frame(sec, off)
    fde = eh[pos:end]
    require(frame["range"] == size and frame["personality"] == "rust_eh_personality", "frame")
    require([p for p in sorted(rels) if base <= p < end] == [base+19, pos+8, pos+17] and
            obj.place(rels[pos+8]) == (sec, 0), "object FDE references")
    table, at = obj.place(rels[pos+17])
    require(obj.section_name(table) == ".gcc_except_table.withdraw" and at == 0 and
            not obj.relocations(table), "object LSDA")
    ref, off = obj.place(rels[base+19])
    require(off == 0 and obj.section_name(ref) == ".data.DW.ref.rust_eh_personality" and
            obj.section(ref) == bytes(8), "DW.ref")
    (where, (kind, sym, add)), = obj.relocations(ref).items()
    require((where, kind, obj.symbol(sym), add) == (0, 1, "rust_eh_personality", 0), "R_X86_64_64")
    require(struct.unpack_from("<IIiIBi", fde) == (len(fde)-4, pos+4-base, 0, size, 4, 0)
            and cie[19:23] == bytes(4), "unplaced record")
    if name == "probe.o":
        require(end == len(eh), "standalone last FDE")
    else:
        (_, extra, _, _), = [r for r in obj.functions() if "withdraw_many" in r[0]]
        require(obj._sites[extra, 0][:2] == (i, end) and
                any(obj.symbol(s) == "withdraw" for _, s, _ in obj.relocations(extra).values()), "caller FDE")
    return (cie, fde, obj.section(table)), frame, calls, dict(
        cie_offset=base, fde_offset=pos, final_fde=end == len(eh), body_sha256=digest(text),
        frame_relas=[(p, *rels[p]) for p in (base+19, pos+8, pos+17)], dw_ref_rela=[where, kind, sym, add])


def place(records):
    cie, fde, table = records
    c, f = bytearray(cie), bytearray(fde)
    struct.pack_into("<i", c, 19, SLOT-CIE-19)
    struct.pack_into("<Ii", f, 4, FDE+4-CIE, START-FDE-8)
    struct.pack_into("<i", f, 17, LSDA-FDE-17)
    return bytes(c), bytes(f), table


def check(records, target):
    require(place(records) == target, "placed unwind mismatch")


def main():
    text, target, evidence = captured()
    solo, old, calls, base = compiled("probe.o", text)
    current, frame, other, variant = compiled("with_caller.o", text)
    require(calls == other and uc.cause(old, frame) == "padding" and len(solo[1]) == 64
            and solo[1][4:] == current[1][4:] + bytes(4) and solo[::2] == current[::2], "layout control")
    check(current, target)
    try:
        compiled("with_caller.o", text, redirect=True)
    except ValueError as exc:
        require(str(exc) == "object LSDA", "unexpected control failure")
    else:
        raise ValueError("sibling LSDA accepted")
    lsda = uc.parse_lsda(target[2], 0, 40, None)
    require(lsda["raw"] == frame["lsda"] == target[2][:37] and target[2][37:] == bytes(3)
            and lsda["filters"] == {1: (-1,)} and lsda["sites"] == frame["sites"], "action table")
    sites = []
    for start, length, pad, action in lsda["sites"]:
        group = [c for c in calls if start <= c[0] and c[1] <= start+length]
        require(group and (not pad or group[-1][1] == start+length), "protected extent")
        sites.append(dict(span=[hex(START+start), hex(START+start+length)], action=action,
                          landing=hex(START+pad) if pad else None,
                          calls=[[hex(START+a), key, dest, text[a:b].hex()] for a,b,key,dest in group]))
    require([c[0] for s in sites for c in s["calls"]] == [hex(START+a) for a, *_ in calls], "all calls")
    require([(s["calls"][0][1], s["landing"]) for s in sites if s["landing"]] ==
            [("unwrap_failed", "0x44d8568"), ("drop", "0x44d857d")], "landing pads")
    rejected = 0
    for i, blob in enumerate(target):
        for j in range(len(blob)):
            bad = list(target)
            bad[i] = blob[:j] + bytes([blob[j] ^ 1]) + blob[j+1:]
            try:
                check(current, tuple(bad))
            except ValueError:
                rejected += 1
            else:
                raise ValueError(f"accepted mutation {i}:{j}")
    require(rejected == 132, "control count")
    differences = [[i for i, (a, b) in enumerate(zip(x, y, strict=True)) if a != b]
                   for x, y in zip(current, target, strict=True)]
    evidence.update(target_sha256=SHA, text_sha256=digest(text), sites=sites, filters=lsda["filters"],
                    addresses=dict(start=hex(START), end=hex(END), cie=hex(CIE), fde=hex(FDE),
                                   lsda=hex(LSDA), personality_slot=hex(SLOT), personality=hex(PERSONALITY)),
                    raw_difference_offsets=differences, sibling_lsda_rejected=True,
                    standalone=base, with_caller=variant, frame_digest=frame_digest(frame),
                    bytes_by_record=[32, 60, 40], placed_equal_bytes=132, rejected_byte_flips=rejected)
    for key, value in [("node", target), ("standalone", solo), ("with_caller", current)]:
        evidence.setdefault(key, {}).update(cie=value[0].hex(), fde=value[1].hex(), lsda=value[2].hex())
    print(json.dumps(evidence, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
