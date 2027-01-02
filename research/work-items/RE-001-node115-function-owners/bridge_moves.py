"""bridge-lead owner moves (issue 3917): check the caller evidence for each bridge row of moved-windows.tsv this script covers.

Run from the repository root: python3 research/work-items/RE-001-node115-function-owners/bridge_moves.py
Static analysis only; artifacts/node/115/hl-node is read as data. For each moved window it finds every direct
call/jmp rel32 to the window start in .text and the complete FDE that holds it. The move holds when every such FDE is
a registered window of the new component, or a function whose own direct callers all lie in such windows
(a serde SeqAccess::next_element wrapper, for example). It also prints the serde name arrays the window loads.
TRACKER_MOVES must have one caller FDE, TRACKER_CALLER, which is no bridge window, loads TRACKER_TEXT and calls all of
them; at least one of them calls TRACKER_ADD, a registered l1-shared window.
TYPE_MOVES are expecting bodies: each must load the text of one type (lea of .rodata, length in edx), and
type-owners.tsv must give that type to the new component.
SERDE_MOVES are derive(Serialize) bodies of bridge state types (Bridge2 fields), rebuilt by RE-001-node115-unit-sweep
from a harness whose bridge module defines the type: the window label must name the Serialize impl for that bridge type,
the type must be a field type of Bridge2 in that harness source, and where keys are given the body must load exactly
those serde field keys (lea of .rodata, then the length as an immediate), in order. FinishedDeposit and EthEventId must
also be bridge types in type-owners.tsv (DepositStats has no serde expecting text, so it is not in that table).
DECODER_MOVES are rmp-serde decoder bodies of bridge types from RE-008-alt-global-votes, moved out of the dependency shard
into fp-bridge.json (the EthEventId any_inner bodies are rmp-serde functions and keep the vendored-crates
dependency tag; the BridgeEvent visit_enum bodies are serde-derive code of the bridge type): each EthEventId any_inner body must load the keys t, e, i, h that sit just before the expecting text
"struct EthEventId with 5 elements" and call a registered bridge window (the derive visitors); each BridgeEvent visit_enum body must have one rmp unit-variant
marker check (cmp sil, 0xdf) per variant of BridgeEvent in the RE-008 harness source.
"""
import bisect
import capstone
import csv
import gzip
import io
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
MOVES = [0x29209a0]
TRACKER_MOVES = [0x3f0e380, 0x3f0e460]  # RawSignatureTracker constructor / accept wrapper, bridge -> l1-shared
TRACKER_CALLER, TRACKER_TEXT, TRACKER_ADD = 0x3691520, b"l1_vote_tracker", 0x368eeb0
TYPE_MOVES = dict([(0x292dd50, "VoteEthDepositAction"), (0x4692c80, "VoteEthDepositAction"), (0x5942670, "VoteEthDepositAction")])
SERDE_HARNESS = "research/work-items/RE-004-i3908-p02g-order-core-pretty/harness/l/src/bridge.rs"
SERDE_MOVES = dict([
    (0x44d4c50, ("FinishedDeposit", ["u", "s", "t"])), (0x44d4e00, ("FinishedDeposit", None)),
    (0x5afda20, ("FinishedDeposit", ["u", "s", "t"])), (0x44d54a0, ("DepositStats", None)),
    (0x44d5af0, ("DepositStats", ["ms", "nv", "ne"])), (0x5afe610, ("DepositStats", ["ms", "nv", "ne"])),
    (0x5afc930, ("EthEventId", ["b", "t", "e", "i"])), (0x5afca70, ("EthEventId", ["b", "t", "e", "i"]))])
DECODER_HARNESS = "research/work-items/RE-008-alt-global-votes/harness/l/src/bridge.rs"
DECODER_MOVES = dict([(0x1b18ec0, "EthEventId"), (0x31e8440, "EthEventId"), (0x48fc5f0, "EthEventId"),
                      (0x2860910, "BridgeEvent"), (0x443f030, "BridgeEvent"), (0x5ae1a80, "BridgeEvent")])
CALL = re.compile(rb"[\xe8\xe9]", re.S)
IDENT = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")


def main():
    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    base, off, size = text["sh_addr"], text["sh_offset"], text["sh_size"]
    rel = dict()
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8:
            rel[r["r_offset"]] = r["r_addend"]
    sections = list(elf.iter_sections())

    def read(va, n):
        for s in sections:
            a = s["sh_addr"]
            if a and a <= va < a + s["sh_size"] and s["sh_type"] != "SHT_NOBITS":
                o = s["sh_offset"] + va - a
                return data[o:o + n]
        return None

    fdes = []
    for line in gzip.open(HERE / "owners.tsv.gz", "rt"):
        p = line.split("\t")
        if p[0].startswith("0x"):
            fdes.append((int(p[0], 16), int(p[1], 16)))
    fdes.sort()
    starts = [f[0] for f in fdes]

    def fde(va):
        k = bisect.bisect_right(starts, va) - 1
        return fdes[k] if k >= 0 and fdes[k][0] <= va < fdes[k][1] else None

    blob = data[off:off + size]
    callers = dict()
    for m in CALL.finditer(blob):
        i = m.start()
        if i + 5 > len(blob):
            continue
        dest = base + i + 5 + struct.unpack_from("<i", blob, i + 1)[0]
        callers.setdefault(dest, []).append(base + i)
    windows = dict()
    for w in byte_progress.load_registry(ROOT)["windows"]:
        if w.get("target") == "node115":
            windows[w["start"]] = w

    def comp(va):
        w = windows.get(va)
        return None if w is None else w["component"] + ("/" + w["dependency"] if w.get("dependency") else "")

    with (HERE / "moved-windows.tsv").open() as fh:
        moved = dict((int(r["start_va"], 16), r) for r in csv.DictReader(fh, delimiter="\t"))

    def sites(va):
        out = []
        for c in callers.get(va, []):
            f = fde(c)
            if f and f[0] != va:
                out.append((c, f))
        return out

    for start in MOVES:
        row = moved[start]
        new = row["new_component"]
        w = windows[start]
        if not (w["component"] == new and w.get("dependency", "") == row["new_dependency"]):
            raise AssertionError(hex(start))
        ok = True
        found = sites(start)
        if not (found):
            raise AssertionError(hex(start))
        for c, f in found:
            if comp(f[0]) == new:
                print("%#x: call at %#x in %#x..%#x registered %s" % (start, c, f[0], f[1], new))
                continue
            outer = sites(f[0])
            good = bool(outer) and all(comp(g[0]) == new for _, g in outer)
            ok = ok and good
            print("%#x: call at %#x in %#x..%#x registered %s; its callers: %s" % (
                start, c, f[0], f[1], comp(f[0]), "; ".join("%#x in %#x (%s)" % (x, g[0], comp(g[0])) for x, g in outer)))
        body = read(start, w["end"] - start)
        for i in range(len(body) - 7):
            if body[i] in (0x48, 0x4C) and body[i + 1] == 0x8D and body[i + 2] & 0xC7 == 0x05:
                va = start + i + 7 + struct.unpack_from("<i", body, i + 3)[0]
                names = []
                while rel.get(va + 16 * len(names)) and len(names) < 8:
                    n = struct.unpack("<Q", read(va + 16 * len(names) + 8, 8))[0]
                    t = read(rel[va + 16 * len(names)], n) if n < 64 else None
                    if not t or not IDENT.fullmatch(t):
                        break
                    names.append(t.decode())
                if names:
                    print("%#x: lea at %#x of %#x, identifier pairs from there: %s" % (start, start + i, va, names))
        print("%#x %s->%s: callers support the move: %s" % (start, row["old_component"], new, ok))
        if not (ok):
            raise AssertionError()

    tracker_found = False
    cf = fde(TRACKER_CALLER)
    cbody = read(cf[0], cf[1] - cf[0])
    texts = []
    for i in range(len(cbody) - 7):
        if cbody[i] in (0x48, 0x4C) and cbody[i + 1] == 0x8D and cbody[i + 2] & 0xC7 == 0x05:
            va = cf[0] + i + 7 + struct.unpack_from("<i", cbody, i + 3)[0]
            if read(va, len(TRACKER_TEXT)) == TRACKER_TEXT:
                texts.append(cf[0] + i)
    if not (texts and comp(cf[0]) in (None, "l1-shared") and not (comp(cf[0]) or "").startswith("bridge")):
        raise AssertionError()
    print("%#x..%#x (registered %s) loads %r at %s" % (cf[0], cf[1], comp(cf[0]), TRACKER_TEXT.decode(), ", ".join(map(hex, texts))))
    if not (comp(TRACKER_ADD) == "l1-shared"):
        raise AssertionError(comp(TRACKER_ADD))
    for start in TRACKER_MOVES:
        row = moved[start]
        w = windows[start]
        if not (w["component"] == row["new_component"] == "l1-shared" and w.get("dependency", "") == row["new_dependency"]):
            raise AssertionError(hex(start))
        found = sites(start)
        if not (found and all(f == cf for _, f in found)):
            raise AssertionError(hex(start))
        calls = sorted(set(d for d, src in callers.items() if d == TRACKER_ADD for c in src if w["start"] <= c < w["end"]))
        tracker_found = tracker_found or bool(calls)
        print("%#x %s->%s: callers %s, all in %#x; calls l1-shared add %#x: %s" % (
            start, row["old_component"], row["new_component"], ", ".join(hex(c) for c, _ in found), cf[0], TRACKER_ADD, bool(calls)))
    if not (tracker_found):
        raise AssertionError()

    with (HERE / "type-owners.tsv").open() as fh:
        types = dict((r["type"], r) for r in csv.DictReader(fh, delimiter="\t"))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for start, typ in sorted(TYPE_MOVES.items()):
        row = moved[start]
        new = row["new_component"]
        w = windows[start]
        if not (w["component"] == new and w.get("dependency", "") == row["new_dependency"]):
            raise AssertionError(hex(start))
        target, length = None, None
        for i in md.disasm(read(start, w["end"] - start), start):
            if i.mnemonic == "lea" and "rip" in i.op_str:
                target = i.address + i.size + i.disp
            if i.mnemonic == "mov" and re.fullmatch(r"edx, (0x[0-9a-f]+|[0-9]+)", i.op_str):
                length = int(i.op_str.split(", ")[1], 0)
        text = read(target, length).decode() if target and length else None
        owner = types[typ]["owner"]
        ok = text is not None and text.split()[-1] == typ and owner == "component:" + new
        print("%#x %s->%s: expecting text %r; type-owners %s %s (%s): %s" % (
            start, row["old_component"], new, text, typ, owner, types[typ]["basis"], ok))
        if not (ok):
            raise AssertionError()

    source = (ROOT / SERDE_HARNESS).read_text()
    bridge2 = source[source.index("pub struct Bridge2 {"):]
    bridge2 = bridge2[:bridge2.index("\n}")]
    for start, (typ, keys) in sorted(SERDE_MOVES.items()):
        row = moved[start]
        w = windows[start]
        if not (w["component"] == row["new_component"] == "bridge" and w.get("dependency", "") == row["new_dependency"] == ""):
            raise AssertionError(hex(start))
        if not (("Serialize for trading_state_encoders::bridge::%s>::serialize" % typ) in w["label"]):
            raise AssertionError(hex(start))
        if not (re.search(r"pub struct %s \{" % typ, source) and re.search(r"\b%s\b" % typ, bridge2)):
            raise AssertionError(typ)
        found, last = [], None
        for i in md.disasm(read(start, w["end"] - start), start):
            if i.mnemonic == "lea" and "rip" in i.op_str:
                last = i.address + i.size + i.disp
                continue
            m = re.fullmatch(r"[a-z0-9]+, (0x[0-9a-f]+|[0-9]+)", i.op_str) if i.mnemonic == "mov" else None
            if last and m and 0 < int(m.group(1), 0) < 40:
                t = read(last, int(m.group(1), 0))
                if t and IDENT.fullmatch(t):
                    found.append(t.decode())
                last = None
        ok = keys is None or found == keys
        tok = types.get(typ, dict()).get("owner")
        if not (typ == "DepositStats" or tok == "component:bridge"):
            raise AssertionError((typ, tok))
        print("%#x %s/%s to bridge: Serialize for %s, a Bridge2 field type in %s; type-owners %s; keys loaded %s (expected %s): %s" % (
            start, row["old_component"], row["old_dependency"], typ, SERDE_HARNESS.split("/")[2], tok, found, keys, ok))
        if not (ok):
            raise AssertionError()

    source = (ROOT / DECODER_HARNESS).read_text()
    variants = re.search(r"pub enum BridgeEvent \{([^}]*)\}", source).group(1).split(",")
    variants = [v.strip() for v in variants if v.strip()]
    for start, typ in sorted(DECODER_MOVES.items()):
        row = moved[start]
        w = windows[start]
        dep = "vendored-crates" if typ == "EthEventId" else ""
        if not (w["component"] == row["new_component"] == "bridge" and w.get("dependency", "") == row["new_dependency"] == dep):
            raise AssertionError(hex(start))
        if not (row["old_component"] == "foundation" and row["old_dependency"] == "vendored-crates"):
            raise AssertionError(hex(start))
        insns = list(md.disasm(read(start, w["end"] - start), start))
        if typ == "EthEventId":
            if not (">::any_inner::<<" in w["label"] and "bridge::EthEventId as serde_core::de::Deserialize>::deserialize" in w["label"]):
                raise AssertionError(hex(start))
            texts = [i.address + i.size + i.disp for i in insns if i.mnemonic == "lea" and "rip" in i.op_str]
            # The field keys t, e, i, h are single bytes stored just before the expecting text; the body loads each key.
            text = [t for t in sorted(set(texts)) if read(t, 37) == b"teihstruct EthEventId with 5 elements"
                    and all(t + k in texts for k in range(4))]
            calls = sorted(set(int(i.op_str, 16) for i in insns if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x")))
            own = [c for c in calls if comp(c) == "bridge"]
            tok = types[typ]["owner"]
            ok = bool(text) and bool(own) and tok == "component:bridge"
            print("%#x foundation/vendored-crates to bridge: EthEventId any_inner; loads keys t e i h at %s (the expecting text follows); calls bridge %s; type-owners %s: %s" % (
                start, ", ".join(map(hex, text)), ", ".join(map(hex, own)), tok, ok))
        else:
            if not ("bridge::BridgeEvent as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>::visit_enum" in w["label"]):
                raise AssertionError(hex(start))
            checks = sum(1 for i in insns if i.mnemonic == "cmp" and i.op_str == "sil, 0xdf")
            ok = checks == len(variants) == 6
            print("%#x foundation/vendored-crates to bridge: BridgeEvent visit_enum; %d unit-variant marker checks, %d variants in %s: %s" % (
                start, checks, len(variants), DECODER_HARNESS.split("/")[2], ok))
        if not (ok):
            raise AssertionError()


if __name__ == "__main__":
    main()
