#!/usr/bin/env python3
"""MIT. Check the two open signed-amount unwind records from a fresh Rust archive."""
import hashlib
import json
from pathlib import Path
from struct import unpack_from, iter_unpack
import subprocess
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u
from unwind_compare_115 import require

BASE = Path("research/work-items")
OLD = BASE / "RE-004-i3908-a-perp-amounts"
SHARD = Path("research/byte-windows/assets-a-perp-amounts.json")
FOLD, COLLECT, DROP = 0x37bf640, 0x3d6edd0, 0x3d963b0
PERSONALITY, SLOT = 0x5cad7b0, 0x64efa28
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def objects(archive, seeds):
    names = subprocess.check_output(["ar", "t", archive], text=True).splitlines()
    found = {}
    for member in names:
        if ".assets_a_fold_l1." not in member:
            continue
        require(names.count(member) == 1, "duplicate archive member")
        obj = u.Object(subprocess.check_output(["ar", "p", archive, member]))
        for symbols, sec, off, size in obj.functions():
            for seed in seeds:
                if sha(obj.body(sec, off, size)[0]) != seed["compiled_sha256"]:
                    continue
                va = seed["start"]
                require(va not in found and off == 0 and len(symbols) == 1, "ambiguous function")
                require(size == len(obj.section(sec)), "not one complete section")
                found[va] = member, obj, sec, symbols[0]
    require(set(found) == {FOLD, COLLECT, DROP}, "missing compiled bodies")
    return found


def check_frame(obj, sec, target, expected, padded):
    # Object.frame follows the actual FDE PC32 relocations, never a size lookup.
    source = obj.frame(sec, 0)
    require(source is not None and u.cause(source, target) == expected, "frame mismatch")
    eh, pos, end, (cie, _), cp = obj._sites[sec, 0]
    rel = obj.relocations(eh)
    fields = (cp + 19, pos + 8, pos + 17)
    require(sorted(x for x in rel if cp <= x < cp + len(cie) or pos <= x < end) == list(fields),
            "unexpected frame relocations")
    require(all(rel[x][0] == 2 and rel[x][2] == 0 for x in fields), "frame PC32/addend")
    dw, zero = obj.place(rel[cp + 19])
    require(zero == 0 and obj.section_name(dw) == ".data.DW.ref.rust_eh_personality"
            and obj.section(dw) == bytes(8), "DW.ref")
    ((offset, (kind, sym, add)),) = obj.relocations(dw).items()
    require((offset, kind, obj.symbol(sym), add) == (0, 1, "rust_eh_personality", 0), "personality")
    table, start = obj.place(rel[pos + 17])
    require(start == 0 and obj.section_name(table) == ".gcc_except_table." + obj.section_name(sec)[6:]
            and not obj.relocations(table), "LSDA binding")
    require(obj.section(table) == padded, "LSDA or alignment bytes")
    return eh, pos, end, cp, cie, fields, table


def controls(obj, sec, target, expected, padded, locations):
    # Reparse mutated copies of the real object. No archive hash check in this loop.
    counts = {}
    for label, (start, size) in locations.items():
        for bit in range(8 * size):
            data = bytearray(obj.data)
            data[start + bit // 8] ^= 1 << (bit % 8)
            try:
                check_frame(u.Object(bytes(data)), sec, target, expected, padded)
            except ValueError:
                continue
            raise ValueError(f"accepted {label} mutation at bit {bit}")
        counts[label] = 8 * size
    return counts


def main(archive):
    node = u.load_target()
    require(u.SHA256 == SHA, "target identity")
    windows = json.loads(SHARD.read_bytes())["windows"]
    prior = json.loads((OLD / "records.json").read_bytes())
    seeds = prior["functions"]
    require(prior["sha256"] == SHA and [w["start"] for w in windows] == [FOLD, COLLECT], "seeds")
    built = objects(archive, seeds)
    proof = BASE / "RE-002-node115-std-vtable-link"
    linked = json.loads((proof / "linked-comparison.json").read_bytes())
    p, = [r for r in linked["records"] if r["source_symbol"] == "rust_eh_personality"]
    personality = node.body(PERSONALITY, p["length"])
    require(linked["target_sha256"] == SHA and sha(personality) == p["sha256"]
            and personality == (proof / "linked-code.bin").read_bytes()[p["offset"]:][:1439],
            "personality body")
    dyn = node.secs[".rela.dyn"]
    slots = {SLOT, 0x64df830, 0x64df498}
    data = node.data[dyn["offset"]:dyn["offset"] + dyn["size"]]
    rels = [r for r in iter_unpack("<QQq", data) if r[0] in slots]
    require(sorted(rels) == [(0x64df498, 8, 0x141e264), (0x64df830, 8, 0x1680c10),
                             (SLOT, 8, PERSONALITY)], "R_X86_64_RELATIVE")
    caller = node.body(0x42018f5, 5)
    require(node.fdes[0x4201850]["end"] == 0x42019a7 and caller[0] == 0xe8
            and 0x42018fa + unpack_from("<i", caller, 1)[0] == COLLECT, "incoming call")
    result = dict(target_sha256=SHA, registry_sha256=sha(SHARD.read_bytes()),
                  caller_0x42018f5=caller.hex(), personality_sha256=sha(personality),
                  rela_dyn=[[hex(a), k, hex(b)] for a, k, b in rels], windows=[])
    for w, seed in zip(windows, seeds[:2], strict=True):
        va, s = w["start"], w["source"]
        member, obj, sec, name = built[va]
        target = node.frame(va)
        extent = target["range"]
        body, fields = obj.body(sec, 0, extent)
        text = node.body(va, extent)
        require(w["component"] == "assets" and w["target"] == "node115" and w["end"] == va + extent
                and sha(text) == w["target_body_sha256"] and sha(body) == s["body_sha256"]
                and body == Path(s["path"]).read_bytes()[s["offset"]:][:extent]
                and u.same_code(body, fields, text), "registered complete bodies")
        require(w["relocations"]["pointer"] == ["functions", len(result["windows"]), "relocations"]
                and Path(w["relocations"]["path"]) == OLD / "records.json", "registry pointer")
        rel = obj.relocations(sec)
        require([(at, kind, add, 4) for at, (kind, _, add) in sorted(rel.items())] ==
                [(r["offset"], r["kind"], r["addend"], r["width"]) for r in seed["relocations"]],
                "text relocations")
        refs = {}
        for at, dest in zip(sorted(rel), seed["destinations"], strict=True):
            require(va + at + 4 + unpack_from("<i", text, at)[0] == int(dest, 16), "xref")
            refs[at] = [obj.symbol(rel[at][1]), dest]
        if va == COLLECT:
            require(refs[186][0] == built[FOLD][3] and refs[245][0] == built[DROP][3], "callee")
        require(refs[extent - 4] == ["_Unwind_Resume", "0x63f0a50"], "resume")
        protected = []
        for start, length, pad, action in target["sites"]:
            if not pad:
                continue
            field = start + length - 4
            require(field in rel and rel[field][0] in (4, 9), "protected call operand")
            dest = refs[field][1]
            opcode = b"\xe8" if rel[field][0] == 4 else b"\xff\x15"
            call = field - len(opcode)
            require(start <= call and text[call:field] == opcode
                    and action == 0 and pad < extent, "protected call")
            protected.append([hex(va + call), dest, hex(va + pad)])
        require(len(protected) == (2 if va == FOLD else 1), "landing pad count")
        f = node.fdes[va]
        require(all(seed["fde"][k] == v for k, v in f.items())
                and node.cies[f["cie"]]["personality_slot"] == SLOT, "target FDE")
        h = node.secs[".eh_frame_hdr"]
        idx = h["offset"] + 12 + 8 * seed["fde"]["index"]
        require(node.data[h["offset"]:h["offset"] + 4] == bytes.fromhex("011b033b")
                and [h["address"] + x for x in unpack_from("<ii", node.data, idx)] == [va, f["fde"]],
                "unwind header index")
        size = len(target["lsda"])
        loc = node._offset(".gcc_except_table", f["lsda"])
        padded = node.data[loc:loc + ((size + 3) & ~3)]
        require(padded[:size] == target["lsda"] and not any(padded[size:]) and not target["types"],
                "unmasked target LSDA")
        expected = "padding" if va == FOLD else "equal"
        eh, pos, end, cp, cie, pc32, table = check_frame(obj, sec, target, expected, padded)
        raw = obj.section(eh)[pos:end]
        tfde = node._record_bytes(f["fde"])
        require(len(raw) - len(tfde) == (4 if va == FOLD else 0), "padding length")
        changes = {"lsda": (obj.sh[table][4], size), "cfi": (obj.sh[eh][4] + pos + 21, end - pos - 21),
                   "range": (obj.sh[eh][4] + pos + 12, 4), "cie_initial_cfi": (obj.sh[eh][4] + cp + 25, 5)}
        if size < len(padded):
            changes["alignment"] = (obj.sh[table][4] + size, len(padded) - size)
        for at in pc32:
            changes[f"PC32_addend_{at}"] = (obj.rela[eh][4] + list(obj.relocations(eh)).index(at)*24 + 16, 8)
        rejected = controls(obj, sec, target, expected, padded, changes)
        result["windows"].append(dict(
            protected_call_destination_pad=protected,
            id=w["id"], member=member, object_sha256=sha(obj.data), symbol=name,
            source_sha256=sha(body), target_text_sha256=sha(text), text_xrefs=refs,
            raw_text_equal=sum(a == b for a, b in zip(text, body)), header_row=node.data[idx:idx + 8].hex(),
            target={k: hex(v) for k, v in f.items()}, target_cie=node._record_bytes(f["cie"]).hex(),
            target_fde=tfde.hex(), target_lsda_aligned=padded.hex(), object_cie=cie.hex(),
            object_fde=raw.hex(), object_lsda_aligned=obj.section(table).hex(), object_eh_offsets=[cp, pos],
            object_pc32=[[at, obj.symbol(obj.relocations(eh)[at][1]), 0] for at in pc32],
            object_dw_ref="R_X86_64_64 rust_eh_personality + 0", sites=target["sites"],
            lsda_bytes=size, comparison=expected, rejected_single_bit_changes=rejected))
    result["summary"] = dict(windows=len(windows), fde_target_bytes=sum(
        len(bytes.fromhex(r["target_fde"])) for r in result["windows"]),
        equal_lsda_bytes=sum(r["lsda_bytes"] for r in result["windows"]),
        rejected=sum(sum(r["rejected_single_bit_changes"].values()) for r in result["windows"]))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1])
