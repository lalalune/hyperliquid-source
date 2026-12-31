"""RE-010 (issue 3924): gossip priority bid validator, 3 x 343 B, rebuilt by a real link and compared.

main.rs (this directory) is linked as an executable (rustc 1.95.0, opt-level 3, overflow checks, 16 CGUs,
thin LTO, so core Ipv4Addr::from_str is inlined at link time as in node 115). --emit-relocs keeps the
linker relocations, which must be exactly the two call fields of each instance. Each rebuilt call
displacement is the linker value: it resolves to core Parser::read_ipv4_addr and to that instance own
bid::<N> continuation. Target displacements are decoded only to name the destinations; they are
never written into a rebuilt body. All other bytes must be equal.
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 343
READ_IPV4 = 0x167CCB0
COPIES = [
    dict(n=0, start=0x285D2E0, callee=0x2C32660, callers=[0x2BDBCD9, 0x2C16327], tag="a"),
    dict(n=1, start=0x5344330, callee=0x5575080, callers=[0x5549FE7, 0x55F9BD5], tag="b"),
    dict(n=2, start=0x5344490, callee=0x5575380, callers=[0x5534F17, 0x55FACA5], tag="c"),
]
CALLS = [0xB6, 0xE3]
FLAGS = ["--target", "x86_64-unknown-linux-gnu", "-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
         "-Ccodegen-units=16", "-Clto=thin", "-Csymbol-mangling-version=v0", "--crate-type=bin", "--crate-name=gbv",
         "-Awarnings", "-Clink-arg=-Wl,--emit-relocs"]
LEN_CHECK = "a.ip.len().min(16) == 16"
NEGATIVES = ["a.ip.len() > 15", "a.ip.len() >= 16", "!(a.ip.len() < 16)"]


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)


def read_va(elf, va, n):
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + n <= seg["p_vaddr"] + seg["p_filesz"]:
            seg.stream.seek(seg["p_offset"] + va - seg["p_vaddr"])
            return seg.stream.read(n)
    raise SystemExit("FAIL: unmapped %#x" % va)


def call_dest(body, base, off):
    require(body[off - 1] == 0xE8, "direct call opcode at +%#x" % off)
    return base + off + 4 + struct.unpack_from("<i", body, off)[0]


def fdes():
    text = subprocess.run(["readelf", "-wf", str(NODE)], capture_output=True, text=True, check=True).stdout
    return {(int(a, 16), int(b, 16)) for a, b in re.findall(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", text)}


def build(source):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        folder = Path(temp)
        (folder / "main.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "-o", "gbv", "main.rs"], check=True, cwd=folder)
        with open(folder / "gbv", "rb") as handle:
            elf = ELFFile(handle)
            syms = {s.name: s for s in elf.get_section_by_name(".symtab").iter_symbols()
                    if s["st_info"]["type"] == "STT_FUNC"}
            byaddr = {s["st_value"]: n for n, s in syms.items() if s["st_value"]}
            symtab = elf.get_section_by_name(".symtab")
            rela = {r["r_offset"]: (r["r_info_type"], symtab.get_symbol(r["r_info_sym"])["st_value"] + r["r_addend"])
                    for r in elf.get_section_by_name(".rela.text").iter_relocations()}
            out = {}
            for c in COPIES:
                names = [n for n in syms if "8validateKj%d_" % c["n"] in n]
                require(len(names) == 1, "one rebuilt validate::<%d>" % c["n"])
                s = syms[names[0]]
                require(s["st_size"] == SIZE, "rebuilt size %d for N=%d" % (s["st_size"], c["n"]))
                body = read_va(elf, s["st_value"], SIZE)
                fields = sorted(r - s["st_value"] for r in rela if s["st_value"] <= r < s["st_value"] + SIZE)
                require(fields == CALLS, "linker relocation fields %s" % fields)
                dest = [byaddr.get(call_dest(body, s["st_value"], o), "?") for o in CALLS]
                kinds = []
                for o in CALLS:
                    kind, place = rela[s["st_value"] + o]
                    require(place == call_dest(body, s["st_value"], o) - 4, "relocation S+A resolves to the call")
                    kinds.append((kind, -4))
                out[c["n"]] = dict(symbol=names[0], body=body, dests=dest, kinds=kinds)
        return out


def compare(rebuilt, target):
    mask = {o + i for o in CALLS for i in range(4)}
    raw = sum(1 for i in range(SIZE) if rebuilt[i] == target[i])
    outside = [i for i in range(SIZE) if i not in mask and rebuilt[i] != target[i]]
    return raw, outside


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--negative", action="store_true")
    args = ap.parse_args(argv)
    require(hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA, "node 115 sha256")
    with open(NODE, "rb") as handle:
        node = ELFFile(handle)
        targets = {c["n"]: read_va(node, c["start"], SIZE) for c in COPIES}
        callers = {s: read_va(node, s, 5) for c in COPIES for s in c["callers"]}
    source = (HERE / "main.rs").read_text()
    require(source.count(LEN_CHECK) == 1, "length check spelling")
    if args.negative:
        for alt in NEGATIVES:
            try:
                got = build(source.replace(LEN_CHECK, alt))
            except SystemExit as error:
                print("negative %r: rebuilt layout differs (%s)" % (alt, error))
                continue
            for c in COPIES:
                raw, outside = compare(got[c["n"]]["body"], targets[c["n"]])
                require(outside, "negative control %r must differ" % alt)
                print("negative %r %#x: %d bytes outside the call fields differ, first at +%#x" % (
                    alt, c["start"], len(outside), outside[0]))
        return
    extents = fdes()
    got = build(source)
    copies = []
    for c in COPIES:
        target = targets[c["n"]]
        require((c["start"], c["start"] + SIZE) in extents, "native FDE %#x" % c["start"])
        dests = [call_dest(target, c["start"], o) for o in CALLS]
        require(dests == [READ_IPV4, c["callee"]], "target call destinations %s" % [hex(x) for x in dests])
        for site in c["callers"]:
            ins = callers[site]
            require(ins[0] == 0xE8 and site + 5 + struct.unpack_from("<i", ins, 1)[0] == c["start"], "caller %#x" % site)
        r = got[c["n"]]
        require("14read_ipv4_addr" in r["dests"][0] and ("3bidKj%d_" % c["n"]) in r["dests"][1],
                "rebuilt destinations %s" % r["dests"])
        raw, outside = compare(r["body"], target)
        require(not outside, "bytes outside the two call fields differ at %s" % [hex(c["start"] + i) for i in outside])
        print("%#x..%#x: %d/%d raw equal, %d/%d equal outside the 2 call fields; target calls %s, %s; rebuilt calls %s" % (
            c["start"], c["start"] + SIZE, raw, SIZE, SIZE - 8, SIZE - 8, hex(dests[0]), hex(dests[1]), r["dests"]))
        hexname = "rebuilt-%s.hex" % c["tag"]
        copies.append(dict(start=c["start"], end=c["start"] + SIZE, callers=[hex(x) for x in c["callers"]],
                           target_sha256=hashlib.sha256(target).hexdigest(),
                           rebuilt_sha256=hashlib.sha256(r["body"]).hexdigest(),
                           raw_equal_bytes=raw, relocation_bytes=8, rebuilt=hexname,
                           relocations=[dict(offset=o, width=4, kind=k, addend=a, destination=hex(d), rebuilt_symbol=n)
                                        for o, d, (k, a), n in zip(CALLS, dests, r["kinds"], r["dests"])]))
        if args.write:
            (HERE / hexname).write_text(r["body"].hex() + "\n")
        else:
            require((HERE / hexname).read_text().strip() == r["body"].hex(), "committed " + hexname)
    rec = dict(issue=3924, component="action-dispatch", node_sha256=SHA, rustc="1.95.0", flags=FLAGS,
               source="main.rs", source_sha256=hashlib.sha256((HERE / "main.rs").read_bytes()).hexdigest(),
               read_ipv4_addr=hex(READ_IPV4), copies=copies)
    if args.write:
        (HERE / "records.json").write_text(json.dumps(rec, indent=1) + "\n")
    else:
        require(json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304) == rec, "committed records.json")
    print("OK: 3 instances, %d/%d bytes outside relocation fields equal" % (3 * (SIZE - 8), 3 * (SIZE - 8)))


if __name__ == "__main__":
    main()
