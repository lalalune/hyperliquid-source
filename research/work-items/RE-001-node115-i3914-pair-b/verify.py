"""MIT. Static #3914 tracker exception routes. Run replay.sh from the repository root."""
import argparse
import json
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import unwind_compare_115 as uc
from byte_progress import compare, digest, require
from unwind_registry import frame_digest, frame_sizes, validate_unwind_record

HERE = Path(__file__).resolve().parent
WORK = Path("work/i3914-pair-b")
ITEMS = Path("research/work-items")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PROBES = {
    "one": ("signature-tracker-add", "signature_tracker_probe"),
    "pair": ("signature-tracker-pair-add", "signature_pair_probe"),
    "votes": ("l1-shared-quorum-and-get-twins", "libl1_shared_quorum_probe.so"),
}
# Selected incoming E8s, each decoded from the enclosing FDE start.
CASES = {
    0x368fa30: ("one", "3add17h", 0x3c3c260, 0x3c3c767),
    0x368eeb0: ("pair", "3add17h", 0x3f0e460, 0x3f0e48e),
    0x3686fc0: ("votes", "6quorum17h", 0x368eeb0, 0x368f558),
    0x3687710: ("votes", "6quorum17h", 0x368d380, 0x368dd41),
    0x5373810: ("votes", "6quorum17h", 0x537aa60, 0x537b2b0),
    0x53779c0: ("votes", "get_quorum_537", 0x51515f0, 0x5151abb),
    0x5377df0: ("votes", "get_quorum_537", 0x51520f0, 0x51525bb),
}
CONTROL = 0x36874e0


def rel(pc, raw, opcode):
    require(len(raw) == len(opcode) + 4 and raw.startswith(opcode), "instruction")
    return pc + len(raw) + struct.unpack("<i", raw[-4:])[0]


def instructions(path, image, va):
    end = image.fdes[va]["end"]
    out = subprocess.check_output(["objdump", "-dw", f"--start-address={va}",
                                   f"--stop-address={end}", path], text=True)
    rows = {}
    for line in out.splitlines():
        cols = line.split("\t")
        if len(cols) >= 3 and cols[0].endswith(":"):
            rows[int(cols[0][:-1], 16)] = bytes.fromhex(cols[1])
    require(b"".join(rows.values()) == image.body(va, end-va), "disassembly coverage")
    return rows


def rela(im, section, slot, kind):
    s = im.secs[section]
    table = im.data[s["offset"]:s["offset"] + s["size"]]
    row, = (r for r in struct.iter_unpack("<QQq", table) if r[0] == slot)
    _, info, addend = row
    require(info & 0xffffffff == kind, "relocation kind")
    if kind == 7:
        sym = list(im._symtab(".dynsym", ".dynstr"))[info >> 32][0]
        require(sym == "_Unwind_Resume" and addend == 0, "resume import")
    else:
        require(info == 8, "relative slot")
        sym = hex(addend)
    return [hex(slot), struct.pack("<QQq", *row).hex(), sym]


def routes(im, path, frame):
    start, end = frame["start"], frame["start"] + frame["range"]
    ins = instructions(path, im, start)
    pads = []
    for off, size, pad, act in frame["sites"]:
        require(start+off in ins and (start+off+size in ins or start+off+size == end)
                and start+pad in ins, "call-site boundary")
        if act:
            pc = start + pad
            slot = rel(pc, ins[pc], b"\xff\x15")
            require(im.slots[slot].endswith("panic_in_cleanup"), "cleanup slot")
            calls = [p for p in ins if start+off <= p < start+off+size and ins[p][:1] == b"\xe8"]
            require(len(calls) > 0, "protected cleanup call")
            pads.append(dict(pad=hex(pc), raw=ins[pc].hex(), slot=rela(im, ".rela.dyn", slot, 8),
                             protected_calls=[[hex(p), ins[p].hex(), hex(rel(p, ins[p], b"\xe8"))]
                                              for p in calls]))
    # In this family the last two calls are resume and the terminal cleanup panic.
    require(pads and int(pads[-1]["pad"], 16) == end-6, "terminal action")
    pc = end - 11
    plt = rel(pc, ins[pc], b"\xe8")
    pos = im._offset(".plt", plt)
    jump = im.data[pos:pos+6]
    slot = rel(plt, jump, b"\xff\x25")
    return dict(actions=pads, resume=[hex(pc), ins[pc].hex(), hex(plt), jump.hex(),
                                      rela(im, ".rela.plt", slot, 7)])


def capture(im, path, f):
    raw = f["lsda"]
    # These short tables use one-byte lengths, one action, no type pointers.
    action = 5 + raw[4]
    base = 3 + raw[2]
    require(raw[:2] == b"\xff\x9b" and raw[3] == 1 and f["filters"] == {1: (-1,)}
            and not f["types"] and raw[action:action+2] == b"\x7f\0"
            and action+2 <= base == len(raw)-1 and not any(raw[action+2:]), "LSDA tail")
    slot = im.cies[f["cie_va"]]["personality_slot"]
    require(f["personality"] == "rust_eh_personality", "personality")
    blobs = {}
    for key, va, section, data in (
        ("cie", f["cie_va"], ".eh_frame", im._record_bytes(f["cie_va"])),
        ("fde", f["fde"], ".eh_frame", im._record_bytes(f["fde"])),
        ("lsda", f["lsda_va"], ".gcc_except_table", raw)):
        pos = im._offset(section, va)
        require(data == im.data[pos:pos+len(data)], "raw data")
        blobs[key] = [hex(va), hex(pos), data.hex()]
    return dict(start=hex(f["start"]), end=hex(f["start"] + f["range"]),
                blobs=blobs, personality=rela(im, ".rela.dyn", slot, 8),
                action_offset=action, spec_offset=base, **routes(im, path, f))


def bind(w, target, compiled):
    src = w["source"]
    ref = Path(src["path"]).read_bytes()[src["offset"]:][:src["length"]]
    require(w["target"] == "node115" and w["component"] == "l1-shared"
            and digest(target) == w["target_body_sha256"] and digest(ref) == src["body_sha256"],
            "registry binding")
    data = json.loads(Path(w["relocations"]["path"]).read_text())
    require(data["target_sha256"] == SHA, "field provenance")
    for key in w["relocations"]["pointer"]:
        data = data[key]
    stats = compare(compiled, target, data)
    require(stats["relocation_qualified"] and compare(compiled, ref, data)["relocation_qualified"],
            "body outside fields")
    return dict(window=w["id"], target=digest(target), registered=digest(ref), build=digest(compiled),
                fields=[[r["offset"], r["type"]] for r in data], **stats)


def placements(node, va, probe, b):
    """Generate candidates without the node FDE or its LSDA field, then test whole records."""
    # Lookup by the registry start using .eh_frame_hdr (data-relative sdata4).
    h = node.secs[".eh_frame_hdr"]
    base, pos = h["address"], h["offset"]
    enc, delta, count = struct.unpack_from("<4siI", node.data, pos)
    require(enc == bytes.fromhex("011b033b") and h["size"] == 12+8*count
            and base+4+delta == node.secs[".eh_frame"]["address"], "unwind index")
    lo, hi = 0, count
    while lo < hi:
        mid = (lo + hi) // 2
        key = struct.unpack_from("<i", node.data, pos+12+8*mid)[0]
        if base+key < va:
            lo = mid + 1
        else:
            hi = mid
    at = pos+12+8*lo
    pc, record = struct.unpack_from("<ii", node.data, at)
    require(lo < count and base+pc == va, "indexed start")
    fde = base+record

    # The shared CIE and personality slot are prior anchors from the section audit.
    cie = 0x103d604
    common = bytearray(probe._record_bytes(b["cie_va"]))
    struct.pack_into("<i", common, 19, 0x64efa28-(cie+19))
    require(common == node._record_bytes(cie), "placed CIE")
    tab = node.secs[".gcc_except_table"]
    data = node.data[tab["offset"]:tab["offset"]+tab["size"]]
    candidates, i = [], -1
    while (i := data.find(b["lsda"], i+1)) >= 0:
        candidates.append(tab["address"]+i)
    require(bool(candidates), "no compiled payload in node")
    frame = bytearray(probe._record_bytes(b["fde"]))
    struct.pack_into("<Ii", frame, 4, fde+4-cie, va-(fde+8))
    predicted = {}
    for lsda in candidates:
        struct.pack_into("<i", frame, 17, lsda-(fde+17))
        predicted[lsda] = bytes(frame)
    actual = node._record_bytes(fde)
    winner, = (addr for addr, body in predicted.items() if body == actual)
    require((fde, winner) == (node.fdes[va]["fde"], node.fdes[va]["lsda"]), "record binding")
    return dict(index_va=hex(base+at-pos), index_raw=node.data[at:at+8].hex(),
                candidates=list(map(hex, candidates)), selected=hex(winner),
                placed_sha256=digest(predicted[winner]))


def same(a, b):
    require(not uc.differences(a, b), "frame mismatch")
    require(a["lsda"] == b["lsda"] and not a["types"], "raw LSDA")


def corruptions(a, b):
    def reject(test):
        try:
            test()
        except ValueError:
            return
        raise ValueError("missed negative control")
    raw = a["lsda"]
    k = 5 + raw[4]
    changed = raw[:k] + b"\0" + raw[k+1:]
    parsed = uc.parse_lsda(changed, 0, len(changed), None)
    require(parsed["sites"] == a["sites"] and parsed["filters"] == {1: (0,)}, "action control")
    reject(lambda: same(dict(a, lsda=changed), b))
    reject(lambda: uc.parse_lsda(raw, 0, len(raw)-1, None))
    reject(lambda: same(dict(a, cfa=a["cfa"][:-1] + b"\x01"), b))
    reject(lambda: same(dict(a, personality="other"), b))
    return 4


EXPECTED_VALIDATION_EXACT = ['RE-001-node115-i3914-pair-b / Linux x86-64 node #115', 'bash research/work-items/RE-001-node115-i3914-pair-b/replay.sh', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', 'Python 3.14.10', 'GNU objdump (GNU Binutils) 2.47', 'one two identical ELFs a5a89e3c196c27b7483d110ebb7a6c1d5623dbf594182785f13d1b0e0baacc8f', 'pair two identical ELFs a5153bf094f2e2bda834b6a07a5ef1c0792a88093e7972ddeb50820ce9308865', 'votes two identical ELFs 809473aafa18dfc4023d40b9a3f27dd0cea250f6d91c6df0d37f2f2d879f8efc', "0x368fa30 0x3a4b0 FDE 0x11eee14 84 B LSDA 0x2ba43c 65 B equal f1a03559f5e5a571 candidates ['0x2ba43c']", "0x368eeb0 0x379c0 FDE 0x11eedc0 84 B LSDA 0x2ba3f8 65 B equal 087e4629df0a9f31 candidates ['0x2ba3f8']", "0x3686fc0 0x1cd50 FDE 0x11ee88c 84 B LSDA 0x2b9ecc 49 B equal 862d67fe8a362b6f candidates ['0x2b9ecc']", "0x3687710 0x1d2f0 FDE 0x11ee968 84 B LSDA 0x2b9f50 49 B equal c68bc880e229436f candidates ['0x2b9f50']", "0x5373810 0x1d050 FDE 0x134769c 84 B LSDA 0x3a4560 49 B equal fa6d523437c04906 candidates ['0x23fd28', '0x3a4560']", "0x53779c0 0x1c600 FDE 0x134793c 84 B LSDA 0x3a4868 45 B equal f288b941ae4f4b81 candidates ['0x240064', '0x240094', '0x3a4868', '0x3a4898']", "0x5377df0 0x1c600 FDE 0x1347990 84 B LSDA 0x3a4898 45 B equal f288b941ae4f4b81 candidates ['0x240064', '0x240094', '0x3a4868', '0x3a4898']", 'one in-build quorum 0x3a280 -> 0x36874e0 lengths 548/548 differences []', "pair in-build quorum 0x37790 -> 0x3686fc0 lengths 560/766 differences ['range', 'cfa', 'lsda']", '{"action_sites": 9, "cie_placed_equal": 32, "controls": 28, "fde_bytes": 588, "fde_placed_equal": 588, "fde_raw_equal": 520, "lsda_bytes": 367, "lsda_raw_equal": 367, "shared_cie_bytes": 32, "shared_cie_raw_equal": 28, "sites": 51, "text_bytes": 10047, "text_non_relocation_bytes": 9583, "text_raw_equal_bytes": 9622, "unique_lsda_placements": 4, "unique_symbols": 6, "windows": 7, "wrong_placements_rejected": 7}', 'PASS complete frames, action/specification bytes, cleanup slots, resume imports, 7 validated unwind records and controls']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_exact_mismatch(open(_exact_dir / 'validation.log').read().splitlines()):
        raise AssertionError('validation.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    opt = parser.parse_args()
    binary = NODE.read_bytes()
    require(digest(binary) == SHA == uc.SHA256, "node digest")
    target = uc.Image(binary, {0x5cad7b0: "rust_eh_personality", 0x1680cab: "panic_in_cleanup"})
    shard = Path("research/byte-windows/fp-l1-shared.json")
    windows = {w["start"]: w for w in json.loads(shard.read_text())["windows"]}
    probes, builds, rows = {}, {}, []
    for label, (name, elf) in PROBES.items():
        probe = ITEMS / ("RE-010-node115-" + name) / "probe"
        first, second = [WORK / folder / name / "release" / elf for folder in ("try", "check")]
        blob = first.read_bytes()
        require(blob == second.read_bytes(), "ELF drift")
        probes[label] = (first, uc.Image(blob))
        inputs = {str(p): digest(p.read_bytes()) for p in sorted(probe.rglob("*"))
                  if p.suffix in {".rs", ".toml", ".lock"} and "target" not in p.parts}
        builds[label] = dict(elf=elf, sha256=digest(blob), inputs=inputs)
        print(f"{label} two identical ELFs {digest(blob)}")
    controls = 0
    for va, (label, sym, owner, call) in CASES.items():
        path, im = probes[label]
        ins = instructions(NODE, target, owner)[call]
        require(rel(call, ins, b"\xe8") == va, "incoming call")
        w = windows[va]
        a = target.frame(va)
        size = w["end"] - va
        require(a["range"] == size, "FDE and window")
        (name, addr), = ((n, p) for n, p in im.symbols.items()
                         if sym in n and p in im.fdes and im.frame(p)["range"] == size)
        b = im.frame(addr)
        code = bind(w, target.body(va, size), im.body(addr, size))
        placement = placements(target, va, im, b)
        same(a, b)
        controls += corruptions(a, b)
        nf, nl = frame_sizes(b)
        verdict = dict(result="equal", record=frame_digest(b), fde_bytes=nf, lsda_bytes=nl,
                       evidence=str((HERE / "records.json").relative_to(Path.cwd())),
                       harness=builds[label]["elf"], symbol=name)
        validate_unwind_record(verdict, va, target)
        entry = dict(probe=label, unwind=verdict, placement=placement, caller=[hex(owner), hex(call), ins.hex()],
                     code=code, target=capture(target, NODE, a), compiled=capture(im, path, b),
                     sites=a["sites"], filters=a["filters"])
        for key, fields in (("fde", (4, 8, 17)), ("cie", (19,)), ("lsda", ())):
            t, c = [bytes.fromhex(entry[side]["blobs"][key][2]) for side in ("target", "compiled")]
            diff = [i for i, (x, y) in enumerate(zip(t, c)) if x != y]
            require(len(t) == len(c) and all(any(o <= i < o+4 for o in fields) for i in diff),
                    "difference outside link fields")
            entry[key+"_diff"] = diff
        rows.append(entry)
        print(f"{va:#x} {addr:#x} FDE {a['fde']:#x} {16+len(a['cfa'])} B "
              f"LSDA {a['lsda_va']:#x} {len(a['lsda'])} B equal {frame_digest(b)} "
              f"candidates {placement['candidates']}")

    # Preserve the actual callee from each add build. One is an existing positive
    # control. The other has an equal-sized table with a different cleanup range.
    joins = []
    for label, caller, callee, offsets in (("one", 0x368fa30, CONTROL, (0x63c, 0x695)),
                                          ("pair", 0x368eeb0, 0x3686fc0, (0x6a8, 0x73a))):
        path, im = probes[label]
        top = next(im.symbols[r["unwind"]["symbol"]] for r in rows if r["probe"] == label)
        calls = []
        for pic, src, pc in ((target, NODE, caller), (im, path, top)):
            ins = instructions(src, pic, pc)
            calls.append([[hex(pc+o), ins[pc+o].hex(), hex(rel(pc+o, ins[pc+o], b"\xe8"))]
                          for o in offsets])
        dest = int(calls[1][0][2], 16)
        require(all(int(r[2], 16) == dst for group, dst in zip(calls, (callee, dest)) for r in group),
                "quorum xrefs")
        require("6quorum17h" in im.names[dest], "quorum symbol")
        a, b = target.frame(callee), im.frame(dest)
        diff = uc.differences(a, b)
        if label == "one":
            same(a, b)
            require(frame_digest(b) == "05bbc6def5d23274", "known bulk result")
            bind(windows[callee], target.body(callee, a["range"]), im.body(dest, b["range"]))
        else:
            require(diff == ["range", "cfa", "lsda"] and len(b["lsda"]) == len(a["lsda"]) == 49,
                    "same-length near miss")
        joins.append(dict(probe=label, calls=calls, differences=diff, symbol=im.names[dest],
                          compiled=capture(im, path, b), target=capture(target, NODE, a),
                          compiled_sites=b["sites"], target_sites=a["sites"]))
        print(f"{label} in-build quorum {dest:#x} -> {callee:#x} lengths {b['range']}/{a['range']} "
              f"differences {diff}")
    metrics = dict(windows=len(rows), unique_symbols=len({r["unwind"]["symbol"] for r in rows}),
                   sites=sum(len(r["sites"]) for r in rows),
                   action_sites=sum(len(r["target"]["actions"]) for r in rows),
                   controls=controls, shared_cie_bytes=32, shared_cie_raw_equal=32-len(rows[0]["cie_diff"]))
    for key in ("fde", "lsda"):
        metrics[key+"_bytes"] = sum(len(r["target"]["blobs"][key][2])//2 for r in rows)
        metrics[key+"_raw_equal"] = metrics[key+"_bytes"] - sum(len(r[key+"_diff"]) for r in rows)
    for key in ("bytes", "raw_equal_bytes", "non_relocation_bytes"):
        metrics["text_"+key] = sum(r["code"][key] for r in rows)
    counts = [len(r["placement"]["candidates"]) for r in rows]
    metrics.update(unique_lsda_placements=counts.count(1), wrong_placements_rejected=sum(counts)-len(rows),
                   fde_placed_equal=metrics["fde_bytes"], cie_placed_equal=32)
    print(json.dumps(metrics, sort_keys=True))
    packet = dict(target_sha256=SHA, builds=builds, metrics=metrics, windows=rows, joins=joins)
    data = json.dumps(packet, indent=1) + "\n"
    path = HERE / "records.json"
    if opt.write:
        path.write_text(data)
    require(path.read_text() == data, "record drift")
    print("PASS complete frames, action/specification bytes, cleanup slots, resume imports, 7 validated unwind records and controls")


if __name__ == "__main__":
    main()
