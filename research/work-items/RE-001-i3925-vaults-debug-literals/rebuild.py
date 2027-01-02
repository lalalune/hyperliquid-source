"""RE-001 #3925: place literal relocations in the two node #115 vaults Debug::fmt windows.

Windows: 0x44dbab0 (vaults_mod::UserState Debug, debug_struct_field4_finish) and
0x44e5c60 (Ownership Debug, DebugStruct finish inlined).

Bindings are frozen before any vaults .text displacement is read:
  * source_slots.json (from --recompile): the clean-room object relocation at each slot of
    0x44dbab0 names the literal bytes it references; a literal is bound only when it occurs
    exactly once in target .rodata.
  * 0x44e5c60 slots followed by `mov edx, 2` / `mov edx, 1` in the source body are the
    DebugStruct finish literals " }" / "}"; their VAs come from held-out non-vaults raw-equal
    windows (relocations null) that load " }" (len 2) and "}" (len 1) into rsi. Every such
    witness must agree on a single (" }", "}") VA pair.
Then each displacement is encoded and checked with tools/byte_progress.compare.
"""
import argparse, copy, hashlib, json, struct, subprocess, sys, tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import vaults_registry_i3925 as vreg

REL = "research/work-items/RE-001-i3925-vaults-debug-literals"
BINARY = ROOT / "artifacts/node/115/hl-node"
TEXT_DELTA = 0x1000
RODATA = (0x430400, 0x430400 + 0x76E640)
USER_STATE = "node115-fp-w5-vaults-44dbab0"
OWNERSHIP = "node115-fp-w5-vaults-44e5c60"
SRC_MAIN = ROOT / "research/work-items/RE-007-node115-stream-e2-debug-byte-matches/main.rs"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def unwrap(w):
    while w.get("evidence", "").startswith(REL + "/") and w.get("prior_candidate"):
        w = w["prior_candidate"]
    return copy.deepcopy(w)


def relocs(w):
    r = w.get("relocations")
    if isinstance(r, dict):
        d = json.loads((ROOT / r["path"]).read_text())
        for p in r["pointer"]:
            d = d[p]
        r = d
    return copy.deepcopy(r or [])


def source_bytes(w):
    s = w["source"]
    body = (ROOT / s["path"]).read_bytes()[s["offset"]:s["offset"] + w["end"] - w["start"]]
    if not (sha(body) == s["body_sha256"]):
        raise AssertionError(w["id"])
    return body


def finish_witnesses(blob, reg):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    pairs = {}
    # Some formatters have only the spaced suffix. They must agree on
    # its address but cannot witness the bare closing brace.
    spaced = set()
    for w in reg["windows"]:
        if w.get("component") == "vaults" or w.get("relocations") is not None:
            continue
        # The sysroot's prebuilt rustc_demangle keeps literals of its own.
        if w["label"].startswith("rustc_demangle ("):
            continue
        ins = list(md.disasm(blob[w["start"] - TEXT_DELTA:w["end"] - TEXT_DELTA], w["start"]))
        found = {}
        for a, nx in zip(ins, ins[1:]):
            if a.mnemonic != "lea" or not a.op_str.startswith("rsi, [rip"):
                continue
            d = a.address + a.size + a.operands[1].mem.disp
            for n, lit in ((2, b" }"), (1, b"}")):
                if nx.mnemonic == "mov" and nx.op_str == f"edx, {n}" and blob[d:d + n] == lit:
                    found.setdefault(lit, set()).add(d)
        if b" }" in found:
            spaced.update(found[b" }"])
            if b"}" not in found:
                continue
            key = (tuple(sorted(found[b" }"])), tuple(sorted(found[b"}"])))
            pairs.setdefault(key, []).append(w["id"])
    if not (len(pairs) == 1):
        raise AssertionError(pairs)
    (sp,), (cb,) = next(iter(pairs))
    if not (spaced == {sp}):
        raise AssertionError(spaced)
    return {" }": sp, "}": cb}, sorted(next(iter(pairs.values())))


def recompile(prior_body):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    flags = ["+1.95.0", "--edition=2021", "--crate-name", "stream_e2_dbg", "-C", "opt-level=3",
             "-C", "overflow-checks=yes", "-C", "lto=thin", "-C", "save-temps", "--emit=obj"]
    with tempfile.TemporaryDirectory() as td:
        subprocess.run(["rustc", *flags, "-o", f"{td}/dbg.o", str(SRC_MAIN)], cwd=td, check=True,
                       capture_output=True)
        for obj in sorted(Path(td).glob("*.o")):
            data = obj.read_bytes()
            at = data.find(prior_body)
            if at < 0:
                continue
            e = ELFFile(open(obj, "rb"))
            secs = list(e.iter_sections())
            idx = next(i for i, s in enumerate(secs) if s["sh_type"] == "SHT_PROGBITS"
                       and s["sh_offset"] == at and s["sh_size"] == len(prior_body))
            symtab = e.get_section_by_name(".symtab")
            refs, rows = {}, []
            for rs in secs:
                if not isinstance(rs, RelocationSection):
                    continue
                for r in rs.iter_relocations():
                    sy = symtab.get_symbol(r["r_info_sym"])
                    sh = sy["st_shndx"]
                    if not isinstance(sh, int) or secs[sh]["sh_type"] != "SHT_PROGBITS" \
                            or secs[sh]["sh_flags"] & 5:
                        continue
                    off = sy["st_value"] + r["r_addend"] + 4
                    refs.setdefault(sh, set()).add(off)
                    if rs["sh_info"] == idx:
                        rows.append((r["r_offset"], r["r_info_type"], sh, off))
            out = []
            for slot, kind, sh, off in sorted(rows):
                data_s = secs[sh].data()
                end = min([o for o in refs[sh] if o > off] + [len(data_s)])
                out.append({"offset": slot, "kind": kind, "literal": data_s[off:end].decode()})
            return {"compiler": "rustc +1.95.0 " + " ".join(flags[1:]), "source": str(SRC_MAIN.relative_to(ROOT)),
                    "source_sha256": sha(SRC_MAIN.read_bytes()), "body_sha256": sha(prior_body), "slots": out}
    raise SystemExit("prior body not found in any recompiled object")


def predict(blob, reg, windows, slots):
    ro = blob[RODATA[0]:RODATA[1]]
    preds = {USER_STATE: [], OWNERSHIP: []}
    for row in slots["slots"]:
        lit = row["literal"].encode()
        if ro.count(lit) == 1:
            preds[USER_STATE].append((row["offset"], RODATA[0] + ro.find(lit), "rodata_unique:" + row["literal"]))
    finish, witnesses = finish_witnesses(blob, reg)
    body = source_bytes(windows[OWNERSHIP])
    for r in relocs(windows[OWNERSHIP]):
        after = body[r["offset"] + 4:r["offset"] + 9]
        for n, lit in ((2, " }"), (1, "}")):
            if r["kind"] == 2 and after == b"\xba" + struct.pack("<I", n):
                preds[OWNERSHIP].append((r["offset"], finish[lit], f"debug_finish_witness:{lit}"))
    return preds, finish, witnesses


def encode(body, start, slots_):
    out = bytearray(body)
    for off, dst, _ in slots_:
        out[off:off + 4] = struct.pack("<i", dst - (start + off + 4))
    return bytes(out)


def run(reg_path):
    blob = BINARY.read_bytes()
    reg = vreg.load(reg_path)
    by_id = {w["id"]: w for w in reg["windows"]}
    windows = {i: unwrap(by_id[i]) for i in (USER_STATE, OWNERSHIP)}
    slots = json.loads((PACKET_DIR / "source_slots.json").read_text())
    root = windows[USER_STATE]
    while root.get("prior_candidate"):
        root = root["prior_candidate"]
    if not (slots["body_sha256"] == root["source"]["body_sha256"]):
        raise AssertionError()
    preds, finish, witnesses = predict(blob, reg, windows, slots)
    if not (len(witnesses) >= 28):
        raise AssertionError(len(witnesses))
    placed, records, delta = bytearray(), [], []
    for wid in (USER_STATE, OWNERSHIP):
        w = windows[wid]
        s, e = w["start"], w["end"]
        body, rels = source_bytes(w), relocs(w)
        target = blob[s - TEXT_DELTA:e - TEXT_DELTA]
        if not (sha(target) == w["target_body_sha256"]):
            raise AssertionError()
        p = sorted(preds[wid])
        rel_offs = {r["offset"] for r in rels}
        if not (all(off in rel_offs for off, _, _ in p)):
            raise AssertionError()
        cand = encode(body, s, p)
        left = [r for r in rels if r["offset"] not in {o for o, _, _ in p}]
        before, after = bp.compare(body, target, rels), bp.compare(cand, target, left)
        if not (after["relocation_qualified"]):
            raise AssertionError(wid)
        if not (all(cand[o:o + 4] == target[o:o + 4] for o, _, _ in p)):
            raise AssertionError(wid)
        if not (encode(cand, s, [(o, s + o + 4, r) for o, _, r in p]) == body):
            raise AssertionError()
        for o, d, _ in p:
            if not (bp.compare(encode(body, s, [(o, d + 8, "")]), target, left)["relocation_qualified"] is False):
                raise AssertionError()
        flip = bytearray(cand)
        flip[p[0][0]] ^= 1
        if not (bp.compare(bytes(flip), target, left)["relocation_qualified"] is False):
            raise AssertionError()
        offset = len(placed)
        placed += cand
        records.append({"id": wid, "start": s, "end": e, "bytes": e - s, "source_offset": offset,
                        "source_body_sha256": sha(cand),
                        "placed": [{"offset": o, "destination": hex(d), "rule": r} for o, d, r in p],
                        "raw_equal_bytes_before": before["raw_equal_bytes"],
                        "raw_equal_bytes_after": after["raw_equal_bytes"],
                        "relocations": left})
        nw = copy.deepcopy(w)
        nw["source"] = {"path": f"{REL}/placed.bin", "encoding": "binary", "offset": offset,
                        "body_sha256": sha(cand)}
        nw["evidence"] = f"{REL}/comparison.json"
        nw["relocations"] = {"path": f"{REL}/comparison.json", "pointer": ["records", len(records) - 1, "relocations"]} if left else None
        nw["prior_candidate"] = w
        delta.append(nw)
    comp = {"packet": REL.split("/")[-1], "issue": 3925, "component": "vaults",
            "target_sha256": sha(blob), "finish_literals": {k: hex(v) for k, v in finish.items()},
            "finish_witness_rule": "all non-vaults raw-equal windows loading the two literals agree; at least 28 required", "source_slots_sha256": sha((PACKET_DIR / "source_slots.json").read_bytes()),
            "records": records}
    return bytes(placed), (json.dumps(comp, indent=2) + "\n").encode(), delta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recompile", action="store_true", help="rebuild source_slots.json with rustc +1.95.0")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--apply", action="store_true", help="rewrite the two research/byte-windows.json entries")
    a = ap.parse_args()
    reg_path = ROOT / "research/byte-windows.json"
    if a.recompile:
        reg = vreg.load(reg_path)
        w = unwrap(next(x for x in reg["windows"] if x["id"] == USER_STATE))
        first = w
        while first.get("prior_candidate"):
            first = first["prior_candidate"]
        slots = recompile(source_bytes(first))
        blob = json.dumps(slots, indent=2) + "\n"
        if a.check:
            if not ((PACKET_DIR / "source_slots.json").read_text() == blob):
                raise AssertionError("source_slots.json drift")
        else:
            (PACKET_DIR / "source_slots.json").write_text(blob)
    placed, comp, delta = run(reg_path)
    if a.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "comparison.json").write_bytes(comp)
    if a.check:
        if not ((PACKET_DIR / "placed.bin").read_bytes() == placed):
            raise AssertionError("placed.bin drift")
        if not ((PACKET_DIR / "comparison.json").read_bytes() == comp):
            raise AssertionError("comparison.json drift")
    if a.apply:
        ev = dict((f"{REL}/{f}", sha((PACKET_DIR / f).read_bytes())) for f in ("comparison.json", "placed.bin"))
        vreg.replace_windows(delta, ev)
    c = json.loads(comp)
    print("debug literals:", ", ".join("%s %d placed %d->%d/%d B, %d left" % (r["id"][-7:], len(r["placed"]), r["raw_equal_bytes_before"], r["raw_equal_bytes_after"], r["bytes"], len(r["relocations"])) for r in c["records"]))
    print("CHECK PASS" if a.check else "OK")


if __name__ == "__main__":
    main()
