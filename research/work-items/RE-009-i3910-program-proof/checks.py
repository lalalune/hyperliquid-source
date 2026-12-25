"""Authenticate the placed bytes and retain the earlier raw, control and worker results."""
import copy
import struct

import capstone

import bindings as b
from bindings import PC, OLD, STATIC, blob, document, read, search, sha
from byte_progress import compare
from capture import one, require
import placement as link


def equal(actual, expected):
    require(actual == expected, "byte mismatch")


def reject(counts, label, function, *args):
    try:
        function(*args)
    except ValueError:
        counts[label] += 1
        return
    raise ValueError("control accepted " + label)


def fields(obj):
    return [dict(offset=p, width=4, kind=k, addend=a) for p, k, a, _ in obj["fields"]]


def prior(image, src, variants, result, details, counts):
    """Use earlier records only after the disjoint link has completed."""
    build = document(OLD + "/compiled.json")
    old = one(build["records"])
    obj = src["callback"]
    raw = bytes.fromhex(obj["raw"])
    require(sha(read(OLD + "/probe.rs")) == build["source_sha256"] and read(OLD + "/body.bin") == raw
            and old["source_body_sha256"] == sha(raw), "prior unplaced callback")
    pc, code = result["callback"][".text"]
    require((pc, pc + len(code)) == (old["start"], old["end"]) and sha(code) == old["target_body_sha256"]
            and code.hex() == old["target_hex"], "old callback bytes")
    prior_rels = old["relocations"]
    decisions = [d for d in details["fields"] if d[0] == hex(PC)]
    static = document(STATIC + "/objects.json")["PROGRAM"]
    require(static["callback_sha256"] == sha(raw) and static["callback_size"] == len(raw)
            and static["field"] == src["cell"]["edge"][:3] and static["raw"] == src["cell"]["raw"],
            "earlier cell object")
    require(len(prior_rels) == len(decisions) == len(static["calls"]) == 10, "prior field inventory")
    for r, (_, p, k, a, name, dest, _, _), call in zip(prior_rels, decisions, static["calls"]):
        require((r["offset"], r["kind"], r["addend"], r["width"], r["target_va"]) == (p, k, a, 4, dest)
                and call[:3] == [p, k, a] and call[3] in name and call[3] in r["symbol"], "prior binding")
    require(compare(raw, code, fields(obj)) == old["comparison"], "previous comparison")
    previous = old["unwind"]
    old_fde = bytes.fromhex(previous["object_fde"])
    now = bytes.fromhex(obj["fde"])
    require(len(old_fde) == len(now) + 4 and old_fde[8:] == now[8:] + bytes(4)
            and previous["object_cie"] == obj["cie"] and previous["table"] == obj["lsda"]
            and previous["native_fde"] == result["callback"][link.F][1].hex(), "prior frame difference")
    links = build["links"]
    for address, (encoded, name, operands) in links["caller"].items():
        pos = int(address, 16)
        raw_insn = blob(image, ".text", pos, len(encoded) // 2)
        insn = one(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw_insn, pos))
        require((raw_insn.hex(), insn.mnemonic, insn.op_str) == (encoded, name, operands), "earlier worker")
    worker = links["worker_lsda"]
    start = 0x22ed900
    f = image.frame(start)
    routes = [[start + p, start + p + n, start + pad if pad else 0, act] for p, n, pad, act in f["sites"]]
    require(routes == worker["rows"] and f["lsda"].hex().startswith(worker["raw"])
            and hex(f["fde"]) == worker["frame"] and hex(f["lsda_va"]) == worker["address"]
            and f["range"] == 2125, "worker exception routes")
    sources = {slot: address for _, _, _, kind, slot, address, _ in details["slots"] if kind == 8}
    sources[hex(result["cell"][".data"][0])] = hex(pc)
    require(all(sources[k] == v for k, v in links["relative"].items()), "old RELATIVE role")
    imports = {slot: name for name, _, _, kind, slot, _, _ in details["slots"] if kind != 8}
    require(imports == links["imports"], "old import roles")

    alt = variants["conversion"]["callback"]
    comparison = compare(bytes.fromhex(alt["raw"]), code, fields(alt))
    require(comparison == build["alternate"] and comparison["non_relocation_difference_offsets"] == [173, 176, 177],
            "alternate conversion is no longer the recorded counterexample")
    reject(counts, "alternate_conversion", equal, comparison["relocation_qualified"], True)
    earlier, padding = variants["baseline"], variants["padding"]
    require(earlier["callback"]["raw"] == padding["callback"]["raw"] == obj["raw"]
            and len(bytes.fromhex(earlier["destructor"]["raw"])) == 173
            and padding["destructor"]["raw"] == src["destructor"]["raw"]
            and bytes.fromhex(padding["callback"]["fde"])[8:] == now[8:] + bytes(4),
            "variant records")
    reject(counts, "173_byte_destructor", equal, earlier["destructor"]["raw"], src["destructor"]["raw"])
    reject(counts, "88_byte_frame", equal, padding["callback"]["fde"], obj["fde"])

    # The same-unit 209-byte drop must independently agree with its already
    # registered Wave 20 placement. Multiple copies have identical fixed bytes.
    packet = "RE-002-node115-wave20-alloc-drop-link"
    d, body = result["destructor"][".text"]
    witness = one(r for r in document(packet + "/linked-comparison.json")["records"]
                  if r["sha256"] == sha(body))
    offset = witness["offset"]
    require(witness["id"].endswith(f"-{d:x}") and "std..io..error..Error" in witness["source_symbol"]
            and witness["source_sha256"] == sha(bytes.fromhex(src["destructor"]["raw"]))
            and read(packet + "/linked-code.bin")[offset:offset + len(body)] == body, "independent error glue")
    for path in (STATIC + "/cells.rs", "../../src/node115-base/src/build_mode.rs"):
        read(path)


def metadata(image, source, pieces, frame):
    start, code = pieces[".text"]
    target = image.frame(start)
    fde = bytes.fromhex(source["fde"])
    require(target["range"] == len(code) and target["fde"] == pieces[link.F][0]
            and target["cie_va"] == int(frame["cie"], 16) and target["cie"] == bytes.fromhex(source["cie"])
            and target["personality"] == "rust_eh_personality" and target["cfa"] == fde[16:]
            and target["lsda_va"] == pieces[link.L][0] and target["sites"] == frame["sites"]
            and target["lsda"] == pieces[link.L][1][:frame["semantic"]]
            and not target["filters"] and not target["types"], "linked frame or exception table")
    code_map = {i.address - start: i for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(code, start)}
    require(sum(i.size for i in code_map.values()) == len(code), "short decode")
    for lo, length, pad, action in target["sites"]:
        require(lo in code_map and (lo + length in code_map or lo + length == len(code))
                and (not pad or pad in code_map) and not action, "exception site is not on instruction boundaries")
    return len(code_map)


def validate(image, source, result, details, counts):
    checked, records = [], {}
    for label, pieces in result.items():
        for name, (at, raw) in pieces.items():
            expected = blob(image, name, at, len(raw))
            equal(raw, expected)
            checked.append((label, name, hex(at), len(raw), sha(raw), sha(expected)))
            for i in range(len(raw)):
                mutated = raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:]
                reject(counts, f"{label} {name} byte", equal, mutated, expected)
        if label == "cell":
            continue
        start, body = pieces[".text"]
        obj = source[label]
        raw = bytes.fromhex(obj["raw"])
        old = compare(raw, body, fields(obj))
        n, hits = search(image, raw, [(p, 4) for p, *_ in obj["fields"]])
        require(old["relocation_qualified"] and start in hits, "compiler role")
        frame = one(r for r in details["frames"] if r["artifact"] == label)
        instructions = metadata(image, obj, pieces, frame)
        records[label] = dict(start=start, end=start + len(raw), sha256=sha(body), raw_sha256=sha(raw),
                              instructions=instructions, unplaced=old, placed=compare(body, image.body(start, len(body)), []),
                              equal_length_fdes=n, fixed_hits=list(map(hex, hits)), frame=frame)
    require(records["callback"]["equal_length_fdes"] == 70 and records["callback"]["fixed_hits"] == [hex(PC)]
            and len(records["destructor"]["fixed_hits"]) == 34, "candidate population")
    require(sum(row[3] for row in checked) == 816, "unexpected simultaneous size")
    return records, checked


def cell(image, pieces, counts):
    address, body = pieces[".data"]
    pos, raw = pieces[".rela.dyn"]
    require(len(body) == 32 and raw == struct.pack("<QQq", address, 8, PC), "PROGRAM relation")
    start, buf = b.section(image, ".rela.dyn")
    observed = [(start + 24 * i, slot, info, target) for i, (slot, info, target) in
                enumerate(struct.iter_unpack("<QQq", buf)) if address - 7 <= slot < address + 32]
    require(observed == [(pos, address, 8, PC)], "overlapping cell relocation")
    saved = document(STATIC + "/records.json")
    reg, args = saved[:2]
    require(reg["address"] == address and reg["size"] == len(body) and reg["sha256"] == sha(body)
            and reg["relocations"] == [dict(offset=0, width=8, kind=8, addend=PC)]
            and read(STATIC + "/cells.bin")[:32] == body, "earlier PROGRAM data registration")
    # Identical initial bytes, independently observed different dynamic pointer.
    wrong = one(target for slot, info, target in struct.iter_unpack("<QQq", buf)
                if slot == args["address"] and info == 8)
    require(blob(image, ".data", args["address"], 32) == body and wrong != PC
            and args["relocations"][0]["addend"] == wrong, "missing same-byte decoy")
    reject(counts, "argument callback substituted", equal, struct.pack("<QQq", address, 8, wrong), raw)
    reject(counts, "missing callback relocation", equal, [], observed)
    return dict(address=hex(address), size=len(body), relocation_va=hex(pos), file_sha256=sha(body),
                rela_sha256=sha(raw), callback=hex(PC), decoy=hex(wrong))


def mutations(image, source, variants, result, details, counts):
    targets = {name: int(value, 16) for *_, name, value, _, _ in details["fields"]}
    for label in ("callback", "destructor"):
        pc, code = result[label][".text"]
        obj = source[label]
        for i, (p, kind, add, name) in enumerate(obj["fields"]):
            shifted = copy.deepcopy(obj)
            shifted["fields"][i][2] = add + 1
            reject(counts, "field addend", link.bind, shifted, pc, targets)
            bad = dict(targets)
            bad[name] += 8
            altered, _ = link.bind(obj, pc, bad)
            reject(counts, "field redirection", equal, altered, code)
    helpers, _ = b.symbols(image, source)
    view = copy.copy(image)
    view.data = bytearray(image.data)
    for _, sec, index, kind, _, _, _ in details["slots"]:
        p = view.secs[sec]["offset"] + index * 24
        saved = bytes(view.data[p:p + 24])
        view.data[p:p + 24] = bytes(24)
        reject(counts, "removed dynamic slot", b.dynamic, view, helpers)
        view.data[p:p + 24] = saved
        view.data[p + 16] ^= 1
        reject(counts, "altered dynamic addend", b.dynamic, view, helpers)
        view.data[p:p + 24] = saved
    once = one(int(x[-1], 16) for x in details["slots"] if x[0].endswith("4Once4call"))
    for _, guard, slow, state, call, _, fast, _ in details["consumers"]:
        for addr, off in ((guard, 2), (slow, 3), (state, 3), (call, 2), (fast, 3)):
            p = view._offset(".text", int(addr, 16) + off)
            view.data[p] ^= 1
            reject(counts, "consumer displacement", b.consumers, view, once)
            view.data[p] ^= 1
    for _, field, _, _ in details["caller_sites"]:
        p = view._offset(".text", int(field, 16) + 1)
        view.data[p] ^= 1
        reject(counts, "out-of-scope destructor call", b.diagnostics, view)
        view.data[p] ^= 1
    for n in ("baseline", "padding"):
        reject(counts, "whole variant " + n, link.predict, image, variants[n])
