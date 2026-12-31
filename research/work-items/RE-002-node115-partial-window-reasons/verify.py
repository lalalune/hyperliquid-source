"""Re-derive the written reasons for the seven remaining core/alloc/std partial windows of node #115.

verify.py            recompute every record from the pinned binary, the registry candidates and probes.bin,
                     and require equality with records.json; run the negative controls
verify.py --write    write records.json from the recomputation
Offline and static: the node and the probes are never executed. Needs Python 3 and Capstone.
"""
import hashlib, json, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOWS = {
    "node115-i3929-hse2-144dd50": "finish_grow",
    "node115-i3929-hse-2c8dca0": "chan",
    "node115-i3929-hse-15a9c50": "hyper",
    "node115-i3929-hse-174d9c0": "hyper",
    "node115-i3929-hse-2aa31b0": "hyper",
    "node115-i3929-hse2-22f3160": "order",
    "node115-i3929-hse2-29aef60": "order",
}
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(ok, why):
    if not ok:
        raise SystemExit("FAIL: " + why)


class Node:
    def __init__(self):
        self.d = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        need(hashlib.sha256(self.d).hexdigest() == TARGET_SHA256, "not the pinned node #115 binary")
        self.text = next(s for s in sections(self.d) if s["address"] and s["flags"] & 4 and s["size"] > 1 << 20)

    def at(self, va, n):
        t = self.text; need(t["address"] <= va and va + n <= t["address"] + t["size"], "outside .text: %x" % va)
        return self.d[t["offset"] + va - t["address"]:t["offset"] + va - t["address"] + n]

    def direct_callers(self, dest):
        t = self.text; b = self.d[t["offset"]:t["offset"] + t["size"]]; out = []
        for op in (b"\xe8", b"\xe9"):
            i = b.find(op)
            while i >= 0:
                if i + 5 <= len(b) and t["address"] + i + 5 + struct.unpack_from("<i", b, i + 1)[0] == dest:
                    out.append(t["address"] + i)
                i = b.find(op, i + 1)
        return sorted(out)


def pointer(path, ptr):
    v = json.loads((ROOT / path).read_text())
    for p in ptr:
        v = v[p]
    return v


def candidate(w):
    s = w["source"]; body = (ROOT / s["path"]).read_bytes()[s["offset"]:s["offset"] + s["length"]]
    need(hashlib.sha256(body).hexdigest() == s["body_sha256"], "registered candidate body digest: " + w["id"])
    return body, pointer(w["relocations"]["path"], w["relocations"]["pointer"])


def masks(rels):
    return {o for r in rels for o in range(r["offset"], r["offset"] + r.get("width", 4))}


def insns(body):
    out = [(i.address, i.size) for i in MD.disasm(body, 0)]
    need(sum(n for _, n in out) == len(body), "body does not decode completely")
    return out


def permutation_spans(t, c, mask):
    """Split both bodies at their common instruction boundaries and join adjacent segments that differ outside
    the relocation fields. Every joined span must hold the same instructions in another order (relocation
    bytes zeroed)."""
    ti, ci = insns(t), insns(c)
    common = sorted(({a for a, _ in ti} | {len(t)}) & ({a for a, _ in ci} | {len(c)}))
    z = lambda b, a, n: bytes(0 if a + k in mask else b[a + k] for k in range(n))
    runs = []
    for a, e in zip(common, common[1:]):
        if not any(t[k] != c[k] and k not in mask for k in range(a, e)):
            continue
        if runs and runs[-1][1] == a:
            runs[-1][1] = e
        else:
            runs.append([a, e])
    spans = []
    for a, e in runs:
        ts = sorted(z(t, x, n) for x, n in ti if a <= x < e); cs = sorted(z(c, x, n) for x, n in ci if a <= x < e)
        if ts != cs:
            return None
        spans.append([a, e, len(ts)])
    return spans


def text_of(body, a, e):
    return ["%s %s" % (i.mnemonic, i.op_str) for i in MD.disasm(body[a:e], a)]


def examine(node, reg, probes, pbin):
    records = {}
    probe = {}
    for p in probes:
        probe[p["name"]] = (pbin[p["offset"]:p["offset"] + p["length"]], p["relocations"])
        need(hashlib.sha256(probe[p["name"]][0]).hexdigest() == p["sha256"], "probe digest " + p["name"])
    for wid, kind in WINDOWS.items():
        w = reg[wid]; start, end = int(w["start"]), int(w["end"]); t = node.at(start, end - start)
        need(hashlib.sha256(t).hexdigest() == w["target_body_sha256"], "target digest " + wid)
        c, rels = candidate(w); cmp = compare(c, t, rels)
        need(not cmp["relocation_qualified"], wid + " is no longer partial")
        r = {"start": hex(start), "bytes": end - start, "kind": kind,
             "registered_candidate": {"non_relocation_difference_offsets": cmp["non_relocation_difference_offsets"],
                                      "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"]}}
        if kind == "finish_grow":
            # shl r14, imm (count to bytes) and shr rcx, 64 - imm (overflow test): the element size is 1 << imm.
            need(t[0xb:0xe] == b"\x49\xc1\xe6" and t[0xf:0x12] == b"\x48\xc1\xe9", "finish_grow shift pair")
            r["target_element_bytes"] = 1 << t[0xe]; r["candidate_element_bytes"] = 1 << c[0xe]
            need(t[0xe] + t[0x12] == 64 and c[0xe] + c[0x12] == 64, "shift pair sums")
            need(cmp["non_relocation_difference_offsets"] == [0xe, 0x12], "candidate differs only in the element size")
            callers = node.direct_callers(start)
            g = reg["node115-revm-w18-144dcf0"]; gs, ge = int(g["start"]), int(g["end"])
            need(len(callers) == 1 and gs <= callers[0] < ge, "single direct caller inside grow_one")
            r["direct_callers"] = [hex(x) for x in callers]
            # grow_one keeps the minimum non-zero capacity 4 (cmp rax, 5; mov r14d, 4): elements of 2..1024 bytes.
            gt = node.at(gs, ge - gs); need(gt[0x11:0x15] == b"\x48\x83\xf8\x05" and gt[0x15:0x1b] == b"\x41\xbe\x04\x00\x00\x00", "grow_one min cap")
            pb, pr = probe["grow_one"]; gcmp = compare(pb, gt, pr)
            need(gcmp["relocation_qualified"], "probe grow_one equals 0x144dcf0 outside relocation fields")
            r["probe_grow_one"] = {"compared_with": hex(gs), "raw_equal_bytes": gcmp["raw_equal_bytes"],
                                   "relocation_bytes": gcmp["relocation_bytes"], "relocation_qualified": True}
            pb, pr = probe["finish_grow"]; pcmp = compare(pb, t, pr)
            need(pb[0xe] == t[0xe] and pb[0x12] == t[0x12], "probe element size")
            spans = permutation_spans(t, pb, masks(pr)); need(spans is not None, "finish_grow probe permutation")
            r["probe_finish_grow"] = {"non_relocation_difference_offsets": pcmp["non_relocation_difference_offsets"],
                                      "permuted_spans": spans, "target_order": text_of(t, spans[0][0], spans[0][1]),
                                      "probe_order": text_of(pb, spans[0][0], spans[0][1])}
        elif kind == "chan":
            # list::Rx drop loop: mov r14, [rdi+next]; mov esi, block bytes; a block is 32 slots plus 32 header bytes.
            need(t[0x70:0x73] == b"\x4c\x8b\xb7" and t[0x77] == 0xbe and c[0x77] == 0xbe, "block release pattern")
            tb, cb = struct.unpack_from("<I", t, 0x78)[0], struct.unpack_from("<I", c, 0x78)[0]
            tn, cn = struct.unpack_from("<I", t, 0x73)[0], struct.unpack_from("<I", c, 0x73)[0]
            need((tb - 32) % 32 == 0 and tn == tb - 32 + 8 and cn == cb - 32 + 8, "block layout")
            r["target_slot_bytes"] = (tb - 32) // 32; r["candidate_slot_bytes"] = (cb - 32) // 32
            r["target_frame_bytes"], r["candidate_frame_bytes"] = t[0xd], c[0xd]
            need(t[0xa:0xd] == b"\x48\x83\xec" and t[0xd] == r["target_slot_bytes"], "Option<Read<T>> frame")
            pb, pr = probe["chan_vec_u8_drop"]; pcmp = compare(pb, t, pr)
            need(pcmp["non_relocation_difference_offsets"] == [0x24, 0x55], "probe differs in the niche bound only")
            r["probe_chan"] = equivalence(t, pb)
            r["probe_chan"]["non_relocation_difference_offsets"] = pcmp["non_relocation_difference_offsets"]
        elif kind == "hyper":
            # movzx eax, byte [rdi + disp32]: the state byte of the call future; the bodies differ only in disp32.
            need(t[7:10] == b"\x0f\xb6\x87" and c[7:10] == b"\x0f\xb6\x87", "state byte load")
            need(cmp["non_relocation_difference_offsets"] == [10, 11], "candidate differs only in the state offset")
            r["target_state_offset"] = hex(struct.unpack_from("<I", t, 10)[0])
            r["candidate_state_offset"] = hex(struct.unpack_from("<I", c, 10)[0])
        else:
            spans = permutation_spans(t, c, masks(rels)); need(spans is not None, wid + " permutation")
            r["permuted_spans"] = spans
            r["target_order"] = [text_of(t, a, e) for a, e, _ in spans]
            r["candidate_order"] = [text_of(c, a, e) for a, e, _ in spans]
        records[wid] = r
    return records


def equivalence(t, p):
    """Target: movabs rbp, C; cmp rsi, rbp; jle exit. Probe: movabs rbp, C + 1; cmp; jl exit. For signed 64-bit
    values x <= C is x < C + 1 whenever C + 1 does not overflow, so both leave the loop on the same values."""
    need(t[0x22:0x24] == b"\x48\xbd" and p[0x22:0x24] == b"\x48\xbd", "movabs rbp")
    ct, cp = struct.unpack_from("<q", t, 0x24)[0], struct.unpack_from("<q", p, 0x24)[0]
    need(t[0x52:0x55] == b"\x48\x39\xee" and p[0x52:0x55] == b"\x48\x39\xee", "cmp rsi, rbp")
    jt, jp = t[0x55], p[0x55]
    ok = jt == 0x7e and jp == 0x7c and cp == ct + 1 and ct + 1 <= (1 << 63) - 1
    need(ok, "niche bounds are not equivalent")
    return {"target": "movabs rbp, %s; cmp rsi, rbp; jle" % hex(ct & (1 << 64) - 1),
            "probe": "movabs rbp, %s; cmp rsi, rbp; jl" % hex(cp & (1 << 64) - 1), "equivalent": True}


def controls(node, reg, probes, pbin):
    """Each classification must reject a one-byte change of its evidence."""
    n = 0
    for wid in ("node115-i3929-hse2-22f3160", "node115-i3929-hse2-29aef60"):
        w = reg[wid]; t = node.at(int(w["start"]), int(w["end"]) - int(w["start"])); c, rels = candidate(w)
        for a, e, _ in permutation_spans(t, c, masks(rels)):
            for k in range(a, e):
                bad = bytearray(c); bad[k] ^= 0x01
                try:
                    res = permutation_spans(t, bytes(bad), masks(rels))
                except SystemExit:
                    res = None
                need(res is None, "permutation accepted a changed byte at %s+%d" % (wid, k)); n += 1
    p = {q["name"]: q for q in probes}["chan_vec_u8_drop"]; pb = pbin[p["offset"]:p["offset"] + p["length"]]
    w = reg["node115-i3929-hse-2c8dca0"]; t = node.at(int(w["start"]), int(w["end"]) - int(w["start"]))
    for k, v in ((0x24, 0x03), (0x55, 0x7d), (0x55, 0x7e)):
        bad = bytearray(pb); bad[k] = v
        try:
            equivalence(t, bytes(bad)); accepted = True
        except SystemExit:
            accepted = False
        need(not accepted, "equivalence accepted a changed bound"); n += 1
    return n


def main():
    node = Node()
    reg = {w["id"]: w for w in load_registry(ROOT)["windows"]}
    pj = json.loads((PACKET / "probes.json").read_text()); pbin = (PACKET / pj["bodies"]).read_bytes()
    records = examine(node, reg, pj["functions"], pbin)
    doc = {"target_sha256": TARGET_SHA256, "windows": records}
    if "--write" in sys.argv:
        (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    else:
        need(json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104) == doc, "records.json differs from the recomputation")
    n = controls(node, reg, pj["functions"], pbin)
    for wid, r in records.items():
        print("%-28s %s %4d B %-11s candidate diffs %s" % (wid, r["start"], r["bytes"], r["kind"],
                                                         len(r["registered_candidate"]["non_relocation_difference_offsets"])))
    print("controls: %d one-byte changes rejected" % n)
    print("verify: written reasons hold for %d partial windows" % len(records))


if __name__ == "__main__":
    main()
