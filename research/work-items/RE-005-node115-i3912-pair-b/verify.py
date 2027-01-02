"""RE-005 #3912. Run from root after building the locked payload probe. Static only."""
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, "tools")
import unwind_compare_115 as uw
from unwind_compare_115 import require

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Callee -> (Action::clone, slot, LSDA VA). Fixed placements also distinguish
# redirects to another copy of a byte-identical SetGlobal table.
CASES = {0x3d1e300: (0x3d17fc0, 25, 0x3042bc), 0x51fece0: (0x51f5970, 25, 0x3970f8),
         0x5b4aa60: (0x5b3ea20, 14, 0x3f5a50), 0x5b55cf0: (0x5b3ea20, 25, 0x3f7044)}
CIE, SLOT, PERSONALITY = 0x103d604, 0x64efa28, 0x5cad7b0
HDR = 0xb9ea40
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(data, at):
    return struct.unpack_from("<i", data, at)[0]


def text(va, size):
    # readelf -SW on this digest: .text VA - file offset = 0x1000.
    # The four read-only sections before .text have VA = file offset.
    if isinstance(size, bool) or isinstance(va, bool):
        raise ValueError("text va/size must be int, not bool")
    require(0x1419300 <= va <= va + size <= 0x63f0a00, "text bounds")
    return node[va - 0x1000:va - 0x1000 + size]


def frame(va):
    require(node[HDR:HDR+4] == bytes.fromhex("011b033b") and
            HDR + 4 + i32(node, HDR+4) == 0xca6ed8, "header encoding")
    lo, hi = 0, i32(node, HDR+8)
    while lo < hi:
        mid = (lo + hi) // 2
        if HDR + i32(node, HDR+12+8*mid) < va:
            lo = mid + 1
        else:
            hi = mid
    row = HDR + 12 + 8*lo
    a = HDR + i32(node, row+4)
    require(HDR+i32(node, row) == va and 0xca6ed8 <= a < 0x1418254, "header row")
    raw = node[a:a+4+i32(node, a)]
    require(a+8+i32(raw, 8) == va and i32(raw, 12) > 0, "FDE PC")
    return row, a, raw


def caller(va, owner, slot):
    _, fde, raw = frame(owner)
    dispatch = text(owner+13, 37)
    require(dispatch[:24].hex() == "488b06482d86000000b914000000480f43c84889fb488d05"
            and dispatch[28:].hex() == "48630c884801c1ffe1", "tag selector")
    table = owner+41+i32(dispatch, 24)
    entry = table + 4*slot
    arm = table + i32(node, entry)
    code = text(arm, 12)
    require(owner <= arm and arm+12 <= owner+i32(raw, 12) and
            code[:8].hex() == "4883c6084889e7e8" and arm+12+i32(code, 8) == va, "arm call")
    return dict(owner=hex(owner), fde=hex(fde), selector=dispatch.hex(), table=hex(table),
                slot=slot, cell=node[entry:entry+4].hex(), arm=hex(arm), call=hex(arm+7), raw=code.hex())


def trailing(row):
    # Ancillary recheck using the registered candidate, no new build or mask credit.
    va = 0x46d4190
    _, a, raw = frame(va)
    body = Path(row["source"]["path"]).read_bytes()
    ref = text(va, i32(raw, 12))
    prior = json.loads(Path(row["evidence"]).read_bytes())
    require(len(body) == len(ref) == row["end"]-va and sha(ref) == row["target_body_sha256"]
            and sha(body) == row["source"]["body_sha256"] and prior["target_sha256"] == SHA,
            "trailingStop binding")
    diff = [i for i, (x, y) in enumerate(zip(body, ref)) if x != y]
    rel = prior["object_relocations"]
    fields = {r["offset"]+j for r in rel for j in range(r["width"])}
    outside = sorted(set(diff)-fields)
    require(diff == prior["raw_difference_offsets"] and len(outside) == 900, "trailingStop delta")
    return dict(start=hex(va), fde=hex(a), bytes=len(ref), raw_equal=len(ref)-len(diff),
                fields=len(rel), field_bytes=len(fields), unequal_outside=len(outside),
                first_outside=outside[0], first_va=hex(va+outside[0]))


def functions(directory):
    found = {}
    for path in sorted(directory.glob("payload_clones_probe-*.payload_clones*.rcgu.o")):
        blob = path.read_bytes()
        if b"payload_clones..action.." not in blob:
            continue
        obj = uw.Object(blob)
        for names, sec, off, size in obj.functions():
            for name in names:
                for kind in ("SetGlobalAction", "OrderAction"):
                    if f"payload_clones..action..{kind}$u20$as$u20$core..clone..Clone$GT$5clone" in name:
                        require(off == 0 and size == len(obj.section(sec)), "complete STT_FUNC")
                        found.setdefault(kind, []).append((name, obj, sec))
    # Prefer the exported definition over an LLVM-local duplicate.
    return {k: min(v, key=lambda t: (".llvm." in t[0], t[0])) for k, v in found.items()}


def bind(row, obj, sec):
    va, src = row["start"], row["source"]
    body = obj.section(sec)
    target = text(va, row["end"]-va)
    stored = Path(src["path"]).read_bytes()[src["offset"]:src["offset"]+src["length"]]
    require(row["component"] == "action-wire" and row["target"] == "node115" and
            "dependency" not in row and len(body) == len(target) and body == stored and
            sha(body) == src["body_sha256"] and sha(target) == row["target_body_sha256"], "registry")
    ptr = row["relocations"]
    prior = json.loads(Path(ptr["path"]).read_bytes())
    require(prior["target_sha256"] == SHA, "prior digest")
    for key in ptr["pointer"]:
        prior = prior[key]
    rels = obj.relocations(sec)
    require([dict(offset=o, kind=k, addend=a) for o, (k, _, a) in sorted(rels.items())] == prior,
            "registry RELA")
    fields, edges = set(), []
    for at, (kind, sym, add) in sorted(rels.items()):
        require(kind in (2, 4, 9) and add == -4 and body[at:at+4] == bytes(4), "relocation")
        fields.update(range(at, at+4))
        dest = va+at+4+i32(target, at)
        edges.append([at, kind, obj.symbol(sym), hex(dest)])
    # Tighten the exceptional edges beyond the code registry's displacement masks.
    critical = {543: ("_rjem_sdallocx", 0x64df4a0), 275: ("handle_error", 0x64df498)} if len(body) == 555 else {
        424: ("unwrap_failed", 0x64df830), 440: ("handle_error", 0x64df498),
        456: ("handle_error", 0x64df498), 488: ("_rjem_sdallocx", 0x64df4a0),
        509: ("panic_in_cleanup", 0x64df4c0)}
    for at, (suffix, dest) in critical.items():
        require(target[at-2:at] == b"\xff\x15" and obj.symbol(rels[at][1]).endswith(suffix)
                and va+at+4+i32(target, at) == dest, "cleanup slot")
    diff = [i for i, (x, y) in enumerate(zip(body, target)) if x != y]
    require(set(diff) <= fields, "non-relocation code difference")
    return dict(id=row["id"], bytes=len(body), raw_equal=len(body)-len(diff), differences=diff,
                fixed_equal=len(body)-len(fields), source_sha256=sha(body), target_sha256=sha(target),
                edges=edges)


def routes(va, body, table):
    decoded = uw.parse_lsda(table, 0, len(table), lambda *_: None)
    require(not decoded["types"] and table.startswith(decoded["raw"]) and
            table[len(decoded["raw"]):] == bytes(3), "LSDA extent")
    ins = {i.address: i for i in MD.disasm(body, 0)}
    require(sum(i.size for i in ins.values()) == len(body), "instruction coverage")
    calls = {at for at, i in ins.items() if i.mnemonic == "call"}
    rows, covered = [], set()
    for start, length, pad, action in decoded["sites"]:
        end = start+length
        require(start in ins and (end in ins or end == len(body)) and pad in ins, "LSDA boundaries")
        sites = sorted(at for at in calls if start <= at and at+ins[at].size <= end)
        require(bool(sites) and covered.isdisjoint(sites), "call coverage")
        covered.update(sites)
        rows.append([start, length, pad, action, sites])
    omitted = sorted(calls-covered)
    require(omitted == ([486] if len(body) == 534 else []), "omitted calls")
    return dict(rows=rows, omitted=omitted, filters=decoded["filters"], payload_bytes=len(decoded["raw"]),
                calls=len(calls), landing_pads={hex(va+p): body[p:p+12].hex()
                                               for _, _, p, _ in decoded["sites"] if p})


def unwind(obj, sec, va, lsda):
    # Use the repository ELF reader's index to retain unmodified object bytes.
    hdr, addr, target = frame(va)
    require((sec, 0) in obj.frame_places(), "object FDE")
    eh, pos, end, (cie, info), cp = obj._sites[sec, 0]
    rels = obj.relocations(eh)
    raw = obj.section(eh)[pos:end]
    require(info["augmentation"] == "zPLR" and raw[16] == 4 and
            i32(raw, 12) == len(obj.section(sec)) and obj.place(rels[pos+8]) == (sec, 0),
            "FDE binding")
    require({a-pos for a in rels if pos <= a < end} == {8, 17} and
            {a-cp for a in rels if cp <= a < cp+len(cie)} == {19}, "frame relocations")
    tab, offset = obj.place(rels[pos+17])
    require(offset == 0 and obj.section_name(tab).startswith(".gcc_except_table.") and
            not obj.relocations(tab), "LSDA relocation")
    table = obj.section(tab)
    ref, at = obj.place(rels[cp+19])
    require(at == 0 and obj.section(ref) == bytes(8) and list(obj.relocations(ref)) == [0],
            "personality reference")
    kind, sym, add = obj.relocations(ref)[0]
    require((kind, add, uw.plain(obj.symbol(sym))) == (1, 0, "rust_eh_personality"),
            "personality symbol")

    placed, common = bytearray(raw), bytearray(cie)
    struct.pack_into("<i", common, 19, SLOT-(CIE+19))
    struct.pack_into("<i", placed, 4, addr+4-CIE)
    struct.pack_into("<i", placed, 8, va-(addr+8))
    struct.pack_into("<i", placed, 17, lsda-(addr+17))
    require(common == node[CIE:CIE+32], "placed CIE")
    # Keep end-of-object padding separate from equality after placement.
    padded = (end == len(obj.section(eh)) and len(placed) == len(target)+4
              and placed[-4:] == bytes(4) and i32(placed, 0) == i32(target, 0)+4
              and placed[4:-4] == target[4:])
    require(placed == target or padded, "placed FDE")
    require(table == node[lsda:lsda+len(table)], "exception bytes")
    route = routes(va, text(va, len(obj.section(sec))), table)
    links = [[at, *rels[at], obj.symbol(rels[at][1])] for at in (cp+19, pos+8, pos+17)]
    data = dict(object_eh_frame_offsets=[cp, pos], object_rela=links,
                header_va=hex(hdr), header=node[hdr:hdr+8].hex(), fde_va=hex(addr),
                object_fde=raw.hex(), placed_fde=placed.hex(), target_fde=target.hex(),
                verdict="padding" if padded else "equal", cie_va=hex(CIE),
                object_cie=cie.hex(), target_cie=common.hex(), personality=obj.symbol(sym),
                lsda_va=hex(lsda), section=obj.section_name(tab), lsda=table.hex(),
                target_lsda=node[lsda:lsda+len(table)].hex(), **route)
    # Object file offsets for independent one-bit mutations.
    tests = [(obj.sh[eh][4]+cp+27, "placed CIE"), (obj.sh[eh][4]+pos+23, "placed FDE"),
             (obj.sh[tab][4]+(12 if len(table) == 24 else 11), "exception bytes")]
    return data, tests


def controls(obj, sec, va, lsda, tests):
    # Deliberately assign another copy's LSDA. Equal payloads must not hide
    # a wrong FDE displacement. Order gets the different SetGlobal table.
    other = next(t for _, slot, t in CASES.values() if slot == 25 and t != lsda)
    tests.append((None, "placed FDE"))
    for at, expected in tests:
        bad = bytearray(obj.data)
        if at is not None:
            bad[at] ^= 1
        try:
            unwind(uw.Object(bytes(bad)), sec, va, other if at is None else lsda)
        except ValueError as exc:
            require(str(exc) == expected, "unexpected mutation failure")
        else:
            raise ValueError("corruption accepted")


def verify(directory):
    rows = {w["start"]: w for w in json.loads(Path("research/byte-windows/fp-action-wire.json")
                                              .read_bytes())["windows"] if w["start"] in (*CASES, 0x46d4190)}
    slots = {SLOT: PERSONALITY, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264,
             0x64df830: 0x1680c10, 0x64df4c0: 0x1680cab}
    dyn = [node[p:p+24] for p in range(0x6be8, 0x16a8b0, 24)
           if struct.unpack_from("<Q", node, p)[0] in slots]
    require(sorted(dyn) == sorted(struct.pack("<QQq", k, 8, v) for k, v in slots.items()),
            "target RELATIVE slots")
    compiled = functions(directory)
    records = {}
    for va, (owner, slot, lsda) in CASES.items():
        name, obj, sec = compiled["OrderAction" if slot == 14 else "SetGlobalAction"]
        code = bind(rows[va], obj, sec)
        data, tests = unwind(obj, sec, va, lsda)
        controls(obj, sec, va, lsda, tests)
        records[hex(va)] = dict(symbol=name, caller=caller(va, owner, slot), code=code, unwind=data)
        print(f'{va:#x} {code["raw_equal"]}/{code["bytes"]} raw, {code["fixed_equal"]} fixed, '
              f'FDE {data["fde_va"]} {data["verdict"]} LSDA {data["lsda_va"]} {len(data["lsda"])//2} B '
              f'{len(data["rows"])} rows, omitted calls {data["omitted"]}, {len(tests)} controls rejected')
    totals = dict(functions=len(records), shared_cie_bytes=32)
    totals["exact_fdes_after_placement"] = sum(r["unwind"]["verdict"] == "equal" for r in records.values())
    for key in ("bytes", "raw_equal", "fixed_equal"):
        totals["code_"+key] = sum(r["code"][key] for r in records.values())
    for key in ("target_fde", "lsda"):
        totals[key+"_bytes"] = sum(len(r["unwind"][key])//2 for r in records.values())
    for key in ("payload_bytes", "calls"):
        totals[key] = sum(r["unwind"][key] for r in records.values())
    baseline = trailing(rows[0x46d4190])
    print("trailingStop", baseline)
    print("paired clones", totals)
    return dict(target_sha256=SHA, relative_rela=[x.hex() for x in dyn], totals=totals,
                records=records, trailing_stop=baseline)


if __name__ == "__main__":
    print(HERE.name, "node #115", SHA)
    with open(uw.TARGET, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as node:
        require(sha(node) == SHA, "target digest")
        result = verify(Path(sys.argv[1]))
        if len(sys.argv) == 4:
            print("Single codegen unit extent controls")
            single = functions(Path(sys.argv[2]))
            for key, length in (("OrderAction", 454), ("SetGlobalAction", 2998)):
                _, obj, sec = single[key]
                body = obj.section(sec)
                require(len(body) == length and length not in (534, 555), "extent control")
                print(key, length, sha(body), "rejected")
            print("v0 symbol mangling, same locked dependencies")
            repeat = verify(Path(sys.argv[3]))
            for va, record in result["records"].items():
                for field in ("object_cie", "object_fde", "lsda", "verdict"):
                    require(record["unwind"][field] == repeat["records"][va]["unwind"][field],
                            "repeat object " + field)
        output = json.dumps(result, indent=2) + "\n"
    path = HERE / "records.json"
    if sys.argv[2:] == ["--record"]:
        path.write_text(output)
    else:
        require(output == path.read_text(), "record replay")
    print("PASS", sha(output.encode()), path.name)
