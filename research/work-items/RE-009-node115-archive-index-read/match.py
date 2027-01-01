#!/usr/bin/env python3
"""Relocation-qualified byte match of the rebuilt Table::read::<EvmTxLookup> with #115 0x2698760..0x2698b16.

--generate DEPS  read the rebuilt object (build.sh output), write read-rebuilt.bin and match.json.
--object DEPS    check that a fresh build object equals read-rebuilt.bin and the match.json relocations.
--verify         recheck match.json and read-rebuilt.bin against the target without any build.

Bytes outside relocation fields must equal the target. Each relocation is then checked against the
target: direct calls must land on the registered window named in DIRECT, GOT loads must use a slot
whose .rela.dyn entry is GLOB_DAT of the same symbol or RELATIVE to the registered window in GOT,
_Unwind_Resume must reach the .plt stub of its JUMP_SLOT, and the .rodata reference must hold the
same bytes as the rebuilt object. Relocations without a registered destination are reported as
unbound. No placed body is written. Static analysis only. MIT.
"""
import argparse, glob, hashlib, json, os, struct, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from byte_progress import load_registry  # noqa: E402
from elf_index import sections, unwind_index  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(ROOT, "artifacts/node/115/hl-node")
START = 0x2698760
PAT = "5index5table5Table4read17h"
BIN = os.path.join(HERE, "read-rebuilt.bin")
OUT = os.path.join(HERE, "match.json")
DIRECT = {
    "_ZN61_$LT$$u5b$V$u5d$$u20$as$u20$alloc..slice..Concat$LT$T$GT$$GT$6concat": "node115-sysroot-storage-block-231fef0",
    "_ZN7rocksdb2db21DBCommon$LT$T$C$D$GT$10get_pinned": "node115-vendored-crates-storage-pin-2a0d810",
    ".text._ZN21node115_archive_block5index5table13encoded_input": "node115-vendored-crates-storage-errors-26e2a80",
    ".text._RNvXsq_NtCslNYArtu3iFV_5alloc6stringNtB5_6StringNtNtCsgEmfK2I1SDS_4core3fmt7Display3fmt": "node115-rust-core-storage-errors-262da70",
    ".text._ZN4core3ptr42drop_in_place$LT$std..io..error..Error$GT$": "node115-w20-unattributed-a-26ae520",
    ".text._ZN4core3ptr45drop_in_place$LT$rmp_serde..decode..Error$GT$": "node115-rust-core-storage-errors-26ae850",
    ".text._ZN4core3ptr67drop_in_place$LT$$u5b$alloc..vec..Vec$LT$u8$GT$$u3b$$u20$2$u5d$$GT$": "node115-sysroot-storage-block-26a9b50",
}
GOT = {
    "rocksdb_pinnableslice_value": "node115-rocksdb-link-5d35050",
    "rocksdb_pinnableslice_destroy": "node115-vendor-5d35010",
    "_rjem_sdallocx": "node115-native-w3-tls-0320",
    "_rjem_malloc": "node115-native-w3-tls-0315",
    "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error": "node115-std-141e264",
    "_ZN63_$LT$rmp_serde..decode..Error$u20$as$u20$core..fmt..Display$GT$3fmt17h45acf2c127b43c64E": "node115-vendored-crates-storage-errors-5c3ee30",
    "_RNvNvNtCslNYArtu3iFV_5alloc3fmt6format12format_inner": "node115-thinlto-141e3a0",
    "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup": "node115-std-1680cab",
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def object_body(deps):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    hits = []
    for path in sorted(glob.glob(os.path.join(deps, "*.rcgu.o"))):
        with open(path, "rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
            f.seek(0)
            elf = ELFFile(f)
            symtab = elf.get_section_by_name(".symtab")
            for i, sec in enumerate(elf.iter_sections()):
                if not (sec.name.startswith(".text.") and PAT in sec.name):
                    continue
                rels = []
                for rs in elf.iter_sections():
                    if isinstance(rs, RelocationSection) and rs["sh_info"] == i:
                        for r in rs.iter_relocations():
                            sym = symtab.get_symbol(r["r_info_sym"])
                            name = sym.name or elf.get_section(sym["st_shndx"]).name
                            rec = {"offset": r["r_offset"], "type": r["r_info_type"],
                                   "addend": r["r_addend"], "symbol": name}
                            if name.startswith(".Lanon"):
                                ds = elf.get_section(sym["st_shndx"])
                                rec["rodata_hex"] = ds.data()[sym["st_value"]:sym["st_value"] + (sym["st_size"] or len(ds.data()) - sym["st_value"])].hex()
                            rels.append(rec)
                hits.append((sec.name, sec.data(), sorted(rels, key=lambda r: r["offset"])))
    hits = [h for h in hits if len(h[1]) == 950 and any(r["symbol"].startswith("_ZN9rmp_serde") for r in h[2])]
    if len(hits) != 1:
        raise SystemExit("read sections found: %d" % len(hits))
    return hits[0]


def target_maps(data):
    secs = {s["name"]: s for s in sections(data)}
    got = {}
    rd, ds, st = secs[".rela.dyn"], secs[".dynsym"], secs[".dynstr"]
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        o, info, add = struct.unpack_from("<QQq", data, pos)
        kind, idx = info & 0xFFFFFFFF, info >> 32
        if kind == 8:
            got[o] = ("rel", add)
        elif kind == 6:
            n = struct.unpack_from("<I", data, ds["offset"] + idx * 24)[0]
            got[o] = ("sym", data[st["offset"] + n:].split(b"\0", 1)[0].decode())
    plt = {}
    rp = secs[".rela.plt"]
    for pos in range(rp["offset"], rp["offset"] + rp["size"], 24):
        o, info, add = struct.unpack_from("<QQq", data, pos)
        n = struct.unpack_from("<I", data, ds["offset"] + (info >> 32) * 24)[0]
        plt[data[st["offset"] + n:].split(b"\0", 1)[0].decode()] = o
    p = secs[".plt"]
    stubs = {}
    for a in range(p["address"], p["address"] + p["size"], 16):
        off = p["offset"] + a - p["address"]
        if data[off:off + 2] == b"\xff\x25":
            stubs[a + 6 + struct.unpack_from("<i", data, off + 2)[0]] = a
    return secs, got, plt, stubs


def vread(data, secs, addr, n):
    for s in secs.values():
        if s["address"] and s["address"] <= addr < s["address"] + s["size"]:
            o = s["offset"] + addr - s["address"]
            return data[o:o + n]
    return None


def fde_end(data):
    usecs, entries = unwind_index(data)
    row = next(e for e in entries if e["start"] == START)
    eh = next(s for s in usecs if s["name"] == ".eh_frame")
    off = eh["offset"] + row["fde"] - eh["address"]
    begin = row["fde"] + 8 + struct.unpack_from("<i", data, off + 8)[0]
    if begin != START:
        raise SystemExit("FDE begin %#x" % begin)
    return begin + struct.unpack_from("<I", data, off + 12)[0]


def bind(data, tgt, rels):
    windows = {w["id"]: w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"}
    secs, got, plt, stubs = target_maps(data)
    out = []
    for r in rels:
        sym = r["symbol"]
        dest = START + r["offset"] + 4 + struct.unpack_from("<i", tgt, r["offset"])[0] + (r["addend"] + 4)
        wid = next((v for k, v in DIRECT.items() if sym.startswith(k)), None)
        ok, how = False, "unbound: no registered window for this symbol"
        if r["type"] == 4 and sym == "_Unwind_Resume":
            ok, how = stubs.get(plt[sym]) == dest, ".rela.plt JUMP_SLOT %#x, .plt stub" % plt[sym]
        elif r["type"] == 9 and sym in GOT:
            ok = got.get(dest) == ("rel", windows[GOT[sym]]["start"])
            how = ".rela.dyn RELATIVE to registered window " + GOT[sym]
        elif r["type"] == 9:
            ok, how = got.get(dest) == ("sym", sym), ".rela.dyn GLOB_DAT " + sym
        elif "rodata_hex" in r:
            want = bytes.fromhex(r["rodata_hex"])
            ok = vread(data, secs, dest, len(want)) == want
            how = "rodata bytes equal to the rebuilt object (%d B)" % len(want)
        elif wid:
            ok, how = windows[wid]["start"] == dest, "registered window " + wid
        out.append(dict(r, destination=hex(dest), bound=ok, resolution=how))
    return out


def check(body, rels, data):
    text = next(s for s in sections(data) if s["name"] == ".text")
    end = fde_end(data)
    tgt = data[text["offset"] + START - text["address"]:text["offset"] + end - text["address"]]
    masked = set()
    for r in rels:
        masked.update(range(r["offset"], r["offset"] + 4))
    raw_equal = sum(1 for a, c in zip(body, tgt) if a == c)
    unmasked_equal = len(body) == len(tgt) and all(body[i] == tgt[i] for i in range(len(tgt)) if i not in masked)
    bound = bind(data, tgt, rels)
    return {
        "start": START, "end": end, "bytes": end - START, "rebuilt_bytes": len(body),
        "raw_equal_bytes": raw_equal, "masked_bytes": len(masked), "unmasked_equal": unmasked_equal,
        "relocations_bound": sum(1 for r in bound if r["bound"]), "relocations": bound,
        "target_body_sha256": sha(tgt), "rebuilt_sha256": sha(body),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate")
    ap.add_argument("--object")
    ap.add_argument("--verify", action="store_true")
    a = ap.parse_args()
    data = open(TARGET, "rb").read()
    if a.generate:
        name, body, rels = object_body(a.generate)
        rec = check(body, rels, data)
        rec["section"] = name.split("17h")[0]
        open(BIN, "wb").write(body)
        with open(OUT, "w") as f:
            json.dump(rec, f, indent=1, sort_keys=True)
            f.write("\n")
    rec = json.load(open(OUT))
    body = open(BIN, "rb").read()
    keys = ("offset", "type", "addend", "symbol")
    if a.object:
        name, obody, orels = object_body(a.object)
        same = obody == body and [{k: r[k] for k in keys} for r in rec["relocations"]] == \
            [{k: r[k] for k in keys} for r in orels]
        print("object %s: %d B, sha256 %s, equals read-rebuilt.bin and relocations: %s"
              % (name.split("17h")[0], len(obody), sha(obody), same))
        if not same:
            return 1
    rels = [{k: v for k, v in r.items() if k not in ("destination", "bound", "resolution")}
            for r in rec["relocations"]]
    again = check(body, rels, data)
    again["section"] = rec["section"]
    print("read %#x..%#x: %d B, rebuilt %d B, raw equal %d, masked %d, unmasked equal %s, relocations bound %d/%d"
          % (rec["start"], rec["end"], rec["bytes"], rec["rebuilt_bytes"], rec["raw_equal_bytes"],
             rec["masked_bytes"], rec["unmasked_equal"], rec["relocations_bound"], len(rec["relocations"])))
    print("target sha256 %s" % rec["target_body_sha256"])
    for r in rec["relocations"]:
        print("  +%#05x type %d %s -> %s %s (%s)" % (r["offset"], r["type"], r["symbol"][:64], r["destination"],
                                                     "ok" if r["bound"] else "UNBOUND", r["resolution"]))
    print("match.json reproduces:", again == rec)
    return 0 if again == rec and rec["unmasked_equal"] else 1


if __name__ == "__main__":
    sys.exit(main())
