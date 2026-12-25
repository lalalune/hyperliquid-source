"""Predict FDE, search row and possible LSDA locations from disjoint neighbors."""
import struct

from pair import A, B, N, ROLES, require, sha, witness, word

u = witness.unwind


def frame_at(plan, a, addr):
    pc = plan["fde"]
    tail = bytearray.fromhex(plan["tail"])
    struct.pack_into("<i", tail, 1, addr-pc-17)
    return struct.pack("<IiiI", 12+len(tail), pc+4-plan["cie"], a-pc-8, N[a])+tail


def predict(t, model):
    for a, role in ROLES.items():
        p, obj = t.plans[a], model[role]
        raw = bytes.fromhex(obj["cfa"])
        require(raw[:5] == bytes.fromhex("0400000000"), "FDE augmentation")
        need = t.spans[p["fde"]]-16
        delta = need-len(raw)
        require(abs(delta) <= 4 and delta % 4 == 0, "only final FDE padding")
        tail = raw.ljust(need, b"\0")[:need]
        require(u.trimmed(tail) == u.trimmed(raw), "CFI program changed")
        table = bytes.fromhex(obj["lsda"])
        decoded = u.parse_lsda(table, 0, len(table), None)
        require(len(decoded["sites"]) == (8 if a == A else 9) and not decoded["types"], "call sites")
        if a == A:
            require(decoded["sites"] == list(map(tuple, obj["sites"])), "compiler call sites")
        padded = table+bytes(-len(table) % 4)
        require(padded.hex() == obj.get("lsda_section", padded.hex()), "unlinked table")
        choices = list(range(p["lsda"], p["lsda"]+t.spans[p["lsda"]]-len(padded)+1, 4))
        require(len(choices) == (26 if a == A else 1), "LSDA candidates")
        # Preserve all admissible aligned offsets in the larger gap. The first
        # is motivated by the immediately preceding live Vec<Header> section.
        p.update(tail=tail.hex(), nop_delta=delta, table=padded.hex(), sites=decoded["sites"],
                 candidates=choices, index_record=struct.pack("<ii", a-p["hdr"], p["fde"]-p["hdr"]).hex())
        p["first_frame"] = frame_at(p, a, choices[0]).hex()
        p["cie_record"] = model["from_wire"]["cie"]


def rejects(data, actual):
    require(data == actual and data and data[:-1] != actual and data+b"\0" != actual, "extent")
    for i in range(len(data)):
        b = bytearray(data)
        b[i] ^= 1
        require(actual != b, "undetected flipped byte")
    return len(data)


def compare_frame(t, a):
    p, meta = t.plans[a], t.fdes[a]
    require([meta["start"], meta["end"], meta["fde"], meta["cie"]] ==
            [a, a+N[a], p["fde"], p["cie"]], "indexed extent")
    choices = p["candidates"]
    raw = t.read(p["fde"], t.spans[p["fde"]])
    good = [v for v in choices if frame_at(p, a, v) == raw]
    require(good == [meta["lsda"]], "LSDA possibilities")
    chosen, = good
    table = bytes.fromhex(p["table"])
    cie = bytearray.fromhex(p["cie_record"])
    common = t.read(p["cie"], len(cie))
    slot = p["cie"]+19+word(common, 19)
    require(u.TARGET_NAMES[t.relative[slot]] == "rust_eh_personality", "personality")
    struct.pack_into("<i", cie, 19, slot-p["cie"]-19)
    flips = dict(index=rejects(bytes.fromhex(p["index_record"]), t.read(p["index"], 8)),
                 cie=rejects(cie, common), fde=rejects(frame_at(p, a, chosen), raw),
                 lsda=rejects(table, t.read(chosen, len(table))))
    return dict(p, selected_after_comparison=chosen, unique_by_bounds=len(choices) == 1,
                first_equal=bytes.fromhex(p["first_frame"]) == raw, actual_fde=raw.hex(),
                raw_cie=common.hex(), personality=[slot, t.relative[slot]], rejected_flips=flips)
