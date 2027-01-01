#!/usr/bin/env python3
"""Rebuilt body, references and unwind record of node #115 0x51eb190..0x51eb7e9.

  verify.py                 recheck the committed files against the target (no compiler)
  verify.py --self-test     the same, then the corruption controls
  verify.py --build DIR     also require that the build.sh output DIR gives the committed files, and that
                            the source controls in DIR do not match
  verify.py --write DIR     write rebuilt.bin, placed.bin, records.json, unwind.json and
                            registry-proposal.json from DIR

rebuilt.bin is the function as compiled, unlinked. placed.bin is the same body with every relocation field
computed from the address its symbol has in the table REFS, the .plt or the one .got slot that holds that
address; no field is copied from the target. The target is only parsed. MIT.
"""
import argparse, copy, glob, importlib.util, io, json, os, re, struct, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
REL = "research/work-items/" + os.path.basename(HERE)
spec = importlib.util.spec_from_file_location(
    "table_delete_match", os.path.join(HERE, "../RE-009-node115-db-table-delete/match.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
sys.path.insert(0, os.path.join(HERE, "../RE-006-node115-transport-unwind-closure-dec24"))
import closure  # noqa: E402
from byte_progress import compare  # noqa: E402

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



START, END, SHA = 0x51EB190, 0x51EB7E9, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = "5entry22Entry$LT$K$C$V$C$A$GT$14or_insert_with17h"
SOURCE_CONTROLS = ["ctl_threshold", "ctl_little", "ctl_seek", "ctl_direct", "ctl_one_step"]
SAME_CODE = ["ctl_order"]  # assignment order of first and last: not visible in this instance
# symbol fragment -> (address, id of the registered window that starts there; None if there is none)
REFS = {
    "Timespec3now": (0x5C842E0, "node115-std-5c842e0"),
    "Timespec12sub_timespec": (0x5C84210, "node115-std-5c84210"),
    "futexNtB5_4Once4call": (0x5C87D50, "node115-std-5c87d50"),
    "option13unwrap_failed": (0x1680C10, "node115-std-1680c10"),
    "panicking16panic_in_cleanup": (0x1680CAB, "node115-std-1680cab"),
    "panicking5panic": (0x1680E60, "node115-std-1680e60"),
    "handle_alloc_error": (0x141E251, "node115-reserve-failure-141e251"),
    "_rjem_malloc": (None, "node115-native-w3-tls-0315"),
    "_rjem_sdallocx": (None, "node115-native-w3-tls-0320"),
    "rocksdb_create_iterator": (0x5D34520, "node115-vendor-5d34520"),
    "rocksdb_iter_destroy": (0x5D347E0, "node115-rocksdb-link-5d347e0"),
    "rocksdb_iter_valid": (0x5D34810, "node115-rocksdb-link-5d34810"),
    "rocksdb_iter_seek": (0x5D34840, "node115-vendor-5d34840"),
    "rocksdb_iter_next": (0x5D348E0, "node115-rocksdb-link-5d348e0"),
    "rocksdb_iter_key": (0x5D34900, "node115-rocksdb-link-5d34900"),
    "rocksdb_readoptions_create": (0x5D34C90, "node115-vendor-5d34c90"),
    "rocksdb_readoptions_destroy": (0x5D34D20, "node115-vendor-5d34d20"),
    "7row_key": (0x57C48F0, "node115-fp-i3910-storage-prefix-u64-be-57c48f0"),
    "10row_prefix": (0x57C4620, "node115-fp-storage-prefix-key-57c4620"),
    "16insert_recursing": (0x4C3B250, "node115-rsc-4c3b250"),
    "DBRawIteratorWithThreadMode": (0x51B9AF0, "node115-upper-twin-51b9af0"),
    "db_options..ReadOptions": (0x4E50F70, "node115-upper-twin-4e50f70"),
    "table7STARTUP": (0x64F01C0, None),
    # constants, named by constant() from their content
    "text assertion failed: idx < CAPACITY": (0x4585C0, "node115-i11363-dobj-w1-4585c0"),
    "location alloc/src/collections/btree/node.rs:670:9": (0x649A4B0, "node115-i11363-dobj-w1-649a4b0"),
    "location std/src/sync/once.rs:219:20": (0x63FE278, "node115-storage-relro-63fe278"),
    "location rocksdb/src/db_iterator.rs:109:51": (0x649E8D0, None),
    "vtable of the startup initialiser": (0x63FE250, "node115-storage-relro-63fe250"),
}
LOCAL = ["7row_key", "10row_prefix", "16insert_recursing", "DBRawIteratorWithThreadMode", "db_options..ReadOptions"]


def need(ok, message):
    if not ok:
        raise ValueError(message)


def location(path, line, column):
    path = re.sub(r"^.*/(library|rocksdb)[^/]*/", lambda m: "" if m[1] == "library" else "rocksdb/", path)
    return "location %s:%d:%d" % (path, line, column)


def constant(elf, symtab, sym):
    """Name of an anonymous constant from its bytes and pointers, plus the bytes outside pointers."""
    sec = elf.get_section(sym["st_shndx"])
    lo, size = sym["st_value"], sym["st_size"]
    body, rs = sec.data()[lo:lo + size], elf.get_section_by_name(".rela" + sec.name)
    ptr = [(r["r_offset"] - lo, symtab.get_symbol(r["r_info_sym"])) for r in (rs.iter_relocations() if rs else [])
           if lo <= r["r_offset"] < lo + size]
    if not ptr:
        return "text " + body.decode(), body.hex(), []
    if size == 24 and [p[0] for p in ptr] == [0]:
        text = elf.get_section(ptr[0][1]["st_shndx"]).data()[ptr[0][1]["st_value"]:]
        n, line, column = struct.unpack_from("<QII", body, 8)
        return location(text[:n].decode(), line, column), body.hex(), [0]
    need(size == 40 and [p[0] for p in ptr] == [24, 32] and "4once4Once15call_once_force" in ptr[1][1].name,
         "unknown constant " + sym.name)
    return "vtable of the startup initialiser", body.hex(), [24, 32]


def functions(folder):
    """(section, body, relocations) of every function section in the probe objects."""
    from elftools.elf.elffile import ELFFile
    elfs, defined = [], {}
    for path in sorted(glob.glob(os.path.join(folder, "*.rcgu.o"))):
        elf = ELFFile(io.BytesIO(open(path, "rb").read()))
        symtab = elf.get_section_by_name(".symtab")
        elfs.append((elf, symtab))
        for sym in symtab.iter_symbols():
            if sym.name.startswith("anon.") and isinstance(sym["st_shndx"], int):
                defined[sym.name] = (elf, symtab, sym)
    for elf, symtab in elfs:
        for sec in elf.iter_sections():
            if not sec.name.startswith(".text."):
                continue
            rels, rs = [], elf.get_section_by_name(".rela" + sec.name)
            for r in (rs.iter_relocations() if rs else []):
                sym = symtab.get_symbol(r["r_info_sym"])
                full = sym.name or elf.get_section(sym["st_shndx"]).name
                rec = {"offset": r["r_offset"], "type": r["r_info_type"], "addend": r["r_addend"],
                       "symbol": base.stable(full), "full": full.removeprefix(".text.")}
                if sym.name in defined and ENTRY in sec.name:
                    rec["symbol"], rec["data_hex"], rec["pointers"] = constant(*defined[sym.name])
                rels.append(rec)
            yield sec.name, sec.data(), sorted(rels, key=lambda r: r["offset"])


def target(data, start=START, end=END):
    text = next(s for s in base.sections(data) if s["name"] == ".text")
    at = text["offset"] + start - text["address"]
    return data[at:at + end - start]


def windows():
    out = {}
    for index in ("research/byte-windows.json", "research/data-windows.json"):
        reg = json.load(open(os.path.join(base.ROOT, index)), object_pairs_hook=_strict_object_pairs_263_2304)
        for doc in [reg] + [json.load(open(os.path.join(base.ROOT, p)), object_pairs_hook=_strict_object_pairs_263_2304) for p in reg["shards"]]:
            for w in doc.get("windows", []) + doc.get("data_windows", []):
                if w.get("target") == "node115":
                    out[w["id"]] = w.get("start", w.get("address"))
    return out


class Image:
    def __init__(self):
        self.data = open(base.TARGET, "rb").read()
        need(base.sha(self.data) == SHA, "target digest")
        self.secs, self.dyn, self.stubs = base.target_maps(self.data)
        self.windows, got = windows(), self.secs[".got"]
        self.slots = {}
        for slot, value in self.dyn.items():
            if got["address"] <= slot < got["address"] + got["size"]:
                self.slots.setdefault(value, []).append(slot)

    def one(self, found, what):
        need(len(found) == 1, "%s: %d candidates" % (what, len(found)))
        return found[0]

    def address(self, r):
        """(address of the symbol or of its .got slot, how it was found)."""
        name, got = r["symbol"], r["type"] == 9
        if got and ("sym", name) in self.slots:
            return self.one(self.slots["sym", name], name), ".got GLOB_DAT import"
        if r["type"] == 4 and name in self.stubs.values():
            return self.one([a for a, n in self.stubs.items() if n == name], name), ".plt import"
        key = self.one([k for k in REFS if k in name], name)
        at, window = REFS[key]
        if window:
            need(window in self.windows, "window %s is not registered" % window)
            need(at in (None, self.windows[window]), "%s does not start at %s" % (window, at and hex(at)))
            at = self.windows[window]
        how = "window " + window if window else "address input, no registered window"
        if got:
            return self.one(self.slots["rel", at], name), ".got RELATIVE to " + how
        return at, how

    def check_constant(self, r, at):
        """Bytes outside pointers, and the decoded content of a panic location."""
        want = bytes.fromhex(r["data_hex"])
        have, skip = base.vread(self.data, self.secs, at, len(want)), {p + i for p in r["pointers"] for i in range(8)}
        if not r["symbol"].startswith("location "):
            need(all(a == b for i, (a, b) in enumerate(zip(want, have)) if i not in skip), r["symbol"] + ": bytes")
            return "equal"
        kind, ptr = self.dyn[at]
        n, line, column = struct.unpack_from("<QII", have, 8)
        path = base.vread(self.data, self.secs, ptr, n).decode()
        need(kind == "rel" and location(path, line, column) == r["symbol"], r["symbol"] + ": location")
        return "equal" if want[8:16] == have[8:16] else "line, column and crate path equal; path prefix differs"


def place(img, body, rels):
    out, rows = bytearray(body), []
    for r in rels:
        at, how = img.address(r)
        struct.pack_into("<i", out, r["offset"], at + r["addend"] - (START + r["offset"]))
        row = dict(r, destination=hex(at), resolution=how)
        if "data_hex" in r:
            row["content"] = img.check_constant(r, at)
        rows.append(row)
    return bytes(out), rows


def select(folder, tgt):
    hits = [f for f in functions(folder) if ENTRY in f[0] and base.unmasked_equal(f[1], tgt, f[2])]
    need(len(hits) == 1, "%s: %d matching functions" % (folder, len(hits)))
    return hits[0]


def local_callees(img, folder, rels):
    """Compare the bodies that the probe itself holds for the first-party callees with the target."""
    names, out = {r["full"] for r in rels}, {}
    for sec, body, rs in functions(folder):
        for key in LOCAL:
            if key in sec and sec.removeprefix(".text.") in names:
                at = REFS[key][0]
                same = base.unmasked_equal(body, target(img.data, at, at + len(body)), rs)
                out["%s %#x %d B" % (key, at, len(body))] = same
    return dict(sorted(out.items()))


def callers(img):
    """Direct calls and jumps to START in .text, and pointers to it in .rela.dyn."""
    import numpy as np
    text = img.secs[".text"]
    raw = np.frombuffer(img.data, np.uint8, text["size"], text["offset"])
    out = []
    for shift in range(4):
        rel = np.frombuffer(raw[shift:shift + (len(raw) - shift) // 4 * 4].tobytes(), "<i4").astype(np.int64)
        at = np.arange(len(rel), dtype=np.int64) * 4 + shift
        for x in at[rel + at + 4 + text["address"] == START]:
            if x and raw[x - 1] in (0xE8, 0xE9):
                out.append(int(x) - 1 + text["address"])
    return sorted(out), sum(v == ("rel", START) for v in img.dyn.values())


def generate(img, folder):
    tgt = target(img.data)
    _, body, rels = select(os.path.join(folder, "hub"), tgt)
    callees = local_callees(img, os.path.join(folder, "hub"), rels)
    for r in rels:
        del r["full"]  # symbol hashes depend on the checkout
    placed, rows = place(img, body, rels)
    calls, pointers = callers(img)
    records = {"target_sha256": SHA, "records": [{
        "name": "row tracker entry initialiser, eight-byte suffix", "start": START, "end": END,
        "bytes": len(body), "source_offset": 0, "source_body_sha256": base.sha(body),
        "placed_body_sha256": base.sha(placed), "target_body_sha256": base.sha(tgt),
        "direct_callers": [hex(c) for c in calls], "pointers": pointers,
        "local_callees_equal_outside_fields": callees,
        "relocations": rows}]}
    uc = closure.uc.load_target()
    found = closure.candidates([os.path.join(folder, "hub")], uc, [START])[START]
    need(len(found) == 1, "unwind candidates")
    unwind = [dict(found[0], harness="hub")]
    unwind[0]["symbol"] = base.stable(unwind[0]["symbol"])
    return body, placed, records, unwind


def proposal(rec):
    window = {"id": "node115-storage-tracker-entry-51eb190", "label": "Row tracker entry initialiser, eight-byte suffix",
              "component": "storage", "target": "node115", "start": START, "end": END,
              "target_body_sha256": rec["target_body_sha256"]}
    source = lambda name, digest: {"path": REL + "/" + name, "encoding": "binary", "offset": 0,
                                   "length": END - START, "body_sha256": digest}
    basis = "Complete ELF FDE"
    prior = dict(window, source=source("rebuilt.bin", rec["source_body_sha256"]),
                 source_kind="first-party clean-room rebuild", boundary_basis=basis, evidence=REL + "/records.json",
                 relocations={"path": REL + "/records.json", "pointer": ["records", 0, "relocations"]})
    return dict(window, source=source("placed.bin", rec["placed_body_sha256"]),
                source_kind="clean-room rebuild with relocation fields computed from named addresses",
                boundary_basis=basis, evidence=REL + "/records.json", relocations=None, prior_candidate=prior)


def read(name):
    return open(os.path.join(HERE, name), "rb").read()


def check(img, body, placed, records, unwind):
    """Raise unless the given files hold for the target. Returns the two registry comparisons."""
    rec, tgt = records["records"][0], target(img.data)
    need((rec["start"], rec["end"]) == (START, END) and records["target_sha256"] == SHA, "record extent")
    need(base.sha(tgt) == rec["target_body_sha256"], "target body digest")
    need(base.sha(body) == rec["source_body_sha256"] and base.sha(placed) == rec["placed_body_sha256"], "body digest")
    need(base.unmasked_equal(body, tgt, rec["relocations"]), "bytes outside relocation fields")
    drop = ("destination", "resolution", "content")
    again, rows = place(img, body, [{k: v for k, v in r.items() if k not in drop} for r in rec["relocations"]])
    need(rows == rec["relocations"], "relocation records")
    need(again == placed, "placed body")
    need(placed == tgt, "placed body differs from the target")
    uc = closure.uc.load_target()
    header = closure.header_entry(uc)
    closure.verdict(uc, header, unwind[0], {START: "hub"})
    return compare(body, tgt, rec["relocations"]), compare(placed, tgt, []), uc, header


def self_test(img, files, uc, header):
    def bit(raw, at):
        raw = bytearray(raw)
        raw[at] ^= 1
        return bytes(raw)
    body, placed, records, unwind = files
    rels = records["records"][0]["relocations"]
    fields = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
    free = [i for i in range(len(body)) if i not in fields]

    def reject(name, body=body, placed=placed, edit=None):
        recs = copy.deepcopy(records)
        rec = recs["records"][0]
        rec["source_body_sha256"], rec["placed_body_sha256"] = base.sha(body), base.sha(placed)
        if edit:
            edit(rec["relocations"])
        try:
            check(img, body, placed, recs, unwind)
        except (ValueError, KeyError) as error:
            return str(error)
        raise SystemExit("control accepted: " + name)
    tgt = target(img.data)
    rejected = sum(not base.unmasked_equal(bit(body, i), tgt, rels) for i in free)
    need(rejected == len(free), "one-bit body controls")
    print("control rejected: one flipped bit at each of %d bytes outside fields" % rejected)
    swap = next(i for i, r in enumerate(rels) if "7row_key" in r["symbol"])

    def wrong_callee(rs):
        rs[swap]["symbol"] = next(r["symbol"] for r in rs if "10row_prefix" in r["symbol"])

    def shifted(rs):
        rs[0]["offset"] += 1

    def line(rs):
        r = next(r for r in rs if r["symbol"].startswith("location rocksdb"))
        r["symbol"] = r["symbol"].replace(":109:", ":110:")
    for name, kw in (("body bit", dict(body=bit(body, free[0]))), ("placed field bit", dict(placed=bit(placed, rels[0]["offset"]))),
                     ("callee swapped", dict(edit=wrong_callee)), ("field shifted by one", dict(edit=shifted)),
                     ("panic line changed", dict(edit=line))):
        print("control rejected: %s (%s)" % (name, reject(name, **kw)))
    closure.controls(uc, header, unwind, {START: "hub"})


def source_controls(img, folder):
    tgt = target(img.data)
    for name in SOURCE_CONTROLS + SAME_CODE:
        sizes, best = [], None
        for sec, body, rels in functions(os.path.join(folder, name)):
            # the instance of the block table is the one whose leaf node is 0x170 bytes with a 32-byte value
            if ENTRY in sec and any("7row_key" in r["symbol"] for r in rels) and b"\x48\xc1\xe1\x05\x49\x03\x4d\x08" in body[:64] \
                    or ENTRY in sec and b"\x48\xc1\xe1\x05\x49\x03\x4f\x08" in body[:64]:
                sizes.append(len(body))
                if len(body) == len(tgt):
                    masked = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
                    best = [i for i in range(len(body)) if i not in masked and body[i] != tgt[i]]
        need(len(sizes) == 1, "%s: %d block table instances" % (name, len(sizes)))
        need((best == []) == (name in SAME_CODE), "source control %s: unexpected result" % name)
        print("source %s: %d B%s" % (name, sizes[0], "" if best is None else
              ", same code outside fields" if best == [] else ", %d bytes differ, first at +%#x" % (len(best), best[0])))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--build")
    ap.add_argument("--write")
    a = ap.parse_args()
    img, folder = Image(), a.write or a.build
    if folder:
        made = generate(img, folder)
        texts = [json.dumps(x, indent=1) + "\n" for x in (made[2], made[3], proposal(made[2]["records"][0]))]
        names = ("records.json", "unwind.json", "registry-proposal.json")
        if a.write:
            for name, raw in zip(("rebuilt.bin", "placed.bin") + names, list(made[:2]) + [t.encode() for t in texts]):
                open(os.path.join(HERE, name), "wb").write(raw)
        need(made[0] == read("rebuilt.bin") and made[1] == read("placed.bin"), "fresh build: other body")
        need(all(t.encode() == read(n) for t, n in zip(texts, names)), "fresh build: other records")
        print("build equals rebuilt.bin, placed.bin, records.json, unwind.json and registry-proposal.json")
    files = read("rebuilt.bin"), read("placed.bin"), json.loads(read("records.json"), object_pairs_hook=_strict_object_pairs_263_2304), json.loads(read("unwind.json"), object_pairs_hook=_strict_object_pairs_263_2304)
    masked, raw, uc, header = check(img, *files)
    rec = files[2]["records"][0]
    need(json.loads(read("registry-proposal.json"), object_pairs_hook=_strict_object_pairs_263_2304) == proposal(rec), "registry-proposal.json")
    print("%#x..%#x %d B: as compiled %d/%d bytes equal outside %d relocation fields; raw %d" % (
        START, END, masked["bytes"], masked["equal_non_relocation_bytes"], masked["non_relocation_bytes"],
        len(rec["relocations"]), masked["raw_equal_bytes"]))
    print("placed from named addresses: %d/%d bytes raw equal" % (raw["raw_equal_bytes"], raw["bytes"]))
    ways = {}
    for r in rec["relocations"]:
        way = "imports" if "import" in r["resolution"] else "no registered window" if "no reg" in r["resolution"] \
            else "registered windows"
        ways.setdefault(way, []).append(r["symbol"])
    print("references: " + "; ".join("%d %s" % (len(v), k) for k, v in sorted(ways.items())))
    for r in rec["relocations"]:
        if "content" in r:
            print("constant %s %s: %s" % (r["destination"], r["symbol"], r["content"]))
    for k, v in rec["local_callees_equal_outside_fields"].items():
        print("callee body in the probe, %s: %s" % (k, "equal outside fields" if v else "DIFFERS"))
    print("direct callers in .text: %s; pointers in .rela.dyn: %d" % (", ".join(rec["direct_callers"]), rec["pointers"]))
    print("unwind: range, CFA program, CIE, personality, LSDA, type entries and .eh_frame_hdr entry equal")
    if a.self_test:
        self_test(img, files, uc, header)
    if folder:
        source_controls(img, folder)


if __name__ == "__main__":
    main()
