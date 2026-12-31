"""RE-010. Two independent #115 comparisons for the typed signer call graph."""
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.with_name("RE-010-node115-action-signer-entry")
sys.path.insert(0, str(PRIOR))
import entries
from entries import SHA, model, require, AGENT_HASH, SEND_HASH, INNER
from compare_entries import definitions, relocations, edge, EDGES, dispatch
from linked import Object, bind, read, reject, resume, sha, symbol, portable
from foundation_lsda_call_site import decode_lsda
import byte_progress

BUILD = entries.BUILD.parent/"struct-proof"
FIELD = 0x169f9c0
TABLES = {0x464524, 0x4668c4, 0x7bdfb4, 0x7b90ec, 0x47b798, 0x47bd84}
WRITERS = {0x6476b78: {0: 0x3d09a70, 24: 0x3b82dc0, 32: 0x3b82cb0, 40: 0x44dcd70},
           0x64780d8: {24: 0x3b82ae0}}
EXTERNAL = {**EDGES, 0x3bca050: "9type_hash", 0x169e350: "encoder6encode",
            0x16a1440: "48drop_in_place", 0x16a0590: "71drop_in_place",
            0x16a1f90: "InPlaceDrop", 0x1680e60: "9panicking5panic",
            0x3d106d0: "71drop_in_place", FIELD: "18encode_eip712_type"}
EXPECTED = {
    "standard": {SEND_HASH: None, 0x14c5020: "rust-core", 0x1538a50: "rust-core",
                 0x3d0c170: "rust-core", 0x3d8fae0: "rust-core", 0x14c5390: "rust-core",
                 0x3d09a70: "rust-core", 0x3b82cb0: "rust-alloc", 0x3b82ae0: "rust-core"},
    "field": {FIELD: "vendored-crates", 0x16a2020: "rust-alloc", 0x16a1df0: "rust-core",
              0x16a21e0: "rust-alloc", 0x16a1d40: "rust-core"},
}


def extern_data(directory):
    # The four chain strings and the primitive-types bounds check are imported.
    result = {}
    for pattern in ("signing.network.*rcgu.o", "signing.primitive_types-*.rcgu.o"):
        for file in directory.glob(pattern):
            obj = Object(file)
            strings = obj.bytes(".strtab")
            for off, _, _, idx, value, size in obj.symbols:
                if not size or not idx:
                    continue
                name = strings[off:].split(b"\0", 1)[0].decode()
                if name.startswith("anon."):
                    sec = obj.secs[idx]["name"]
                    result.setdefault(name, []).append((obj, sec, value, size))
    return result


def imported(items, name):
    (obj, sec, pos, size), = items[name]
    require(pos == 0 and len(obj.bytes(sec)) == size, "imported data extent")
    return obj, sec


def data(image, obj, parent, va, size, ref, items, add):
    addr, name = ref["destination"], ref["section"]
    if not name:
        obj, name = imported(items, ref["symbol"])
    raw = obj.bytes(name)
    links = relocations(obj, name)
    if addr in TABLES:
        require(raw == bytes(36) and len(links) == 9, "jump table extent")
        actual = read(image, addr, 36)
        args = addr, va, parent, links, size
        offsets = dispatch(actual, *args)
        for i in range(9):
            bad = bytearray(actual)
            bad[4*i] ^= 1
            reject(dispatch, bad, *args)
        return dict(target_hex=actual.hex(), offsets=offsets, relocations=links)
    if addr in (0x6476ba8, 0x64bd670):
        link, = links
        length, line, col = struct.unpack_from("<QII", raw, 8)
        require((link["kind"], link["offset"], link["value"], len(raw)) == (1, 0, 0, 24),
                "Location extent")
        path = obj.bytes(link["section"])[link["addend"]:][:length].decode()
        target, row, column = image.location(addr, image.relative())
        source_suffix, target_suffix, pos = (
            ("library/alloc/src/string.rs", "library/alloc/src/string.rs", (2916, 14))
            if addr == 0x6476ba8 else
            ("primitive-types-0.12.2/src/lib.rs", "primitive-types/src/lib.rs", (38, 1)))
        require(path.endswith(source_suffix) and target.endswith(target_suffix)
                and (line, col) == (row, column) == pos, "Location mapping")
        if addr == 0x6476ba8:
            require(raw == read(image, addr, 24) and
                    read(image, image.relative()[addr], length) == path.encode(), "alloc path")
        return dict(source_suffix=source_suffix, target_suffix=target_suffix, line=line, column=col,
                    target_record=read(image, addr, 24).hex(), matched_full_path=addr == 0x6476ba8)
    require(raw and raw == read(image, addr, len(raw)), ("static bytes", hex(addr)))
    if addr == 0x6479890:
        require(raw == bytes(32) and [x["offset"] for x in links] == [0, 8, 16, 24], "selectors")
        for i, (link, expected) in enumerate(zip(links, (b"Local", b"Sandbox", b"Testnet", b"Mainnet"),
                                                strict=True)):
            require((link["kind"], link["addend"], link["value"]) == (1, 0, 0), "chain pointer")
            owner, sec = imported(items, link["symbol"])
            dest = image.relative()[addr+8*i]
            n, = struct.unpack("<Q", read(image, 0x458700+8*i, 8))
            require(n == len(expected) and owner.bytes(sec) == expected == read(image, dest, n),
                    "chain label")
            link.update(address=dest, text=expected.decode())
    elif addr in WRITERS:
        require([link["offset"] for link in links] == list(WRITERS[addr]), "vtable offsets")
        for link in links:
            dest = image.relative()[addr+link["offset"]]
            require((link["kind"], link["addend"], link["value"], dest) ==
                    (1, 0, 0, WRITERS[addr][link["offset"]]), "vtable destination")
            link["target"] = edge(image, dest)
            if dest in EXPECTED["standard"]:
                add(dest, symbol(link), obj if link["section"] else None)
            else:
                require({0x3b82dc0: "write_str", 0x44dcd70: "write_fmt"}[dest] in symbol(link),
                        "writer symbol")
    else:
        require(not links and addr in (0x9400af, 0x7bc416, 0x7b9743, 0x458700), "literal set")
    return dict(bytes_hex=raw.hex(), pointers=links)


def destination(target, va, offset):
    return va+offset+4+struct.unpack_from("<i", target, offset)[0]


def agent_cleanup(image, obj, name, fde, add):
    # Preserve both complete, unequal bodies. Only use the observed
    # drop calls to identify candidates for independent checks.
    target = read(image, AGENT_HASH, 1068)
    source = obj.bytes(name)
    fields = relocations(obj, name)
    result = byte_progress.compare(source, target, fields)
    diffs = result["non_relocation_difference_offsets"]
    require(len(diffs) == 53 and diffs[0] == 934 and not result["relocation_qualified"], "Agent")
    edges = []
    for pos, dest in [(0x362, 0x1538a50), (0x3c5, 0x14c5390), (0x3d4, 0x14c5020),
                      (0x3de, 0x14c5020), (0x41d, 0x1538a50)]:
        site = pos + (6 if pos in (0x3d4, 0x3de) else 0)
        ref, = [r for r in fields if r["offset"] == pos]
        require(ref["kind"] == 4 and ref["addend"] == -4 and
                target[site-1] == source[pos-1] == 0xe8 and
                destination(target, AGENT_HASH, site) == dest, "Agent drop call")
        add(dest, symbol(ref))
        edges.append(dict(source_offset=pos-1, target_site=AGENT_HASH+site-1, callee=dest))
    require(target[0x3c9:0x3cd] == target[0x3fd:0x401] == bytes.fromhex("4c89f7e8")
            and destination(target, AGENT_HASH, 0x3cd) == destination(target, AGENT_HASH, 0x401)
            == 0x63f0a50, "target duplicate resume")
    resume(image)
    require(source[0x3c9:0x3cb] == b"\xeb\x2c" and source[0x3f7:0x3fb] == bytes.fromhex("4c89f7e8")
            and [r["offset"] for r in fields if symbol(r) == "_Unwind_Resume"] == [0x3fb],
            "source shared resume")
    ptr = fde["lsda"]
    src = obj.bytes(".gcc_except_table."+name[6:])
    # In this LSDA the type table encoding is followed by a one-byte ULEB offset.
    prefix = read(image, ptr, 3)
    require(prefix == bytes.fromhex("ff9b65"), "Agent LSDA")
    tgt = read(image, ptr, 3+prefix[2])
    ss, ts = [decode_lsda(blob, ptr, ptr)["call_sites"] for blob in (src, tgt)]
    require((len(ss), len(ts)) == (15, 17), "call-site table sizes")
    return dict(start=AGENT_HASH, source_hex=source.hex(), target_hex=target.hex(), comparison=result,
                relocations=fields, drop_calls=edges, source_lsda=src.hex(), target_lsda=tgt.hex(),
                lsda_address=ptr, source_sites=ss, target_sites=ts)

def extract(image, directory, profile, fdes):
    funcs, _ = definitions(directory)
    items = extern_data(directory)
    ext = model.glob_dat_names(image)
    expected = EXPECTED[profile]
    chosen = {}
    rows, rejected = {}, {}

    def add(va, sym, owner=None):
        require(va in expected, ("unexpected function", hex(va)))
        if va in chosen:
            require(chosen[va][1][6:] == sym, "callee identity")
            return
        op, = [(obj, sec, n) for obj, sec, n in funcs[sym] if not owner or obj is owner]
        chosen[va] = op

    def find(pattern):
        sym, = [s for s in funcs if re.search(pattern, s)]
        (obj, name, n), = funcs[sym]
        return obj, name, n

    if profile == "standard":
        obj, name, n = find("typed..Agent.*11struct_hash")
        require(image.exact_fde(AGENT_HASH) == (AGENT_HASH, AGENT_HASH+n), "Agent FDE")
        rejected["agent"] = agent_cleanup(image, obj, name, fdes[AGENT_HASH], add)
        add(SEND_HASH, find("typed..Send.*11struct_hash")[1][6:])
        obj, name, n = find("18encode_eip712_type17h")
        failed = FIELD
        require(n == 2505, "original field encoder")
    else:
        add(FIELD, find("18encode_eip712_type17h")[1][6:])
        obj, name, n = find("7signing7recover17h")
        failed = INNER
        require(n == 1288, "alternate inner signer")
    _, end = image.exact_fde(failed)
    rejected["extent"] = dict(start=failed, end=end, source_hex=obj.bytes(name).hex(),
                              target_hex=read(image, failed, end-failed).hex(),
                              relocations=relocations(obj, name))

    while len(rows) < len(chosen):
        va = next(key for key in chosen if key not in rows)
        obj, name, n = chosen[va]
        body = obj.bytes(name)
        _, end = image.exact_fde(va)
        require(n == end-va == len(body), "STT_FUNC extent")
        target = read(image, va, n)
        fields = relocations(obj, name)
        for r in fields:
            pos, k = r["offset"], r["kind"]
            require(k in (2, 4, 9) and (r["value"], r["addend"]) == (0, -4), "object field")
            dest = r["destination"] = destination(target, va, pos)
            if k == 2:
                r["data"] = data(image, obj, name, va, n, r, items, add)
            elif dest == 0x63f0a50:
                require(k == 4 and symbol(r) == "_Unwind_Resume", "PLT")
                r["slot"] = resume(image)
            elif dest in ext:
                require(k == 9 and ext[dest] == symbol(r) == "memcpy", "memcpy")
            else:
                addr = image.relative()[dest] if k == 9 else dest
                if addr in expected:
                    add(addr, symbol(r))
                else:
                    require(EXTERNAL[addr] in symbol(r), (hex(addr), symbol(r)))
                r["callee"] = edge(image, addr)
        bind(body, target, va, fields)
        comparison = byte_progress.compare(body, target, fields)
        require(comparison["relocation_qualified"], "non-relocation difference")
        reject(bind, bytes([body[0] ^ 1])+body[1:], target, va, fields)
        for r in fields:
            r["destination"] += 1
            reject(bind, body, target, va, fields)
            r["destination"] -= 1
        ptr = fdes[va]["lsda"]
        table = ".gcc_except_table."+name[6:]
        require((table in obj.names) == (ptr is not None), "LSDA presence")
        raw = obj.bytes(table) if ptr is not None else b""
        require(not raw or raw == read(image, ptr, len(raw)), ("LSDA", hex(va)))
        rows[va] = dict(start=va, end=end, profile=profile, symbol=name[6:], dependency=expected[va],
                        target_hex=target.hex(), target_body_sha256=sha(target),
                        source_hex=body.hex(), source_body_sha256=sha(body), relocations=fields,
                        comparison=comparison, lsda=ptr, lsda_hex=raw.hex())
    require(rows.keys() == expected.keys(), ("incomplete reachability", expected.keys()-rows.keys()))
    return [rows[a] for a in expected], rejected


def main():
    image = model.load_image(expected=SHA)
    _, fdes = model.eh_frame_records(image.blob, image.sections)
    index = {r["start"]: r for r in fdes}
    records, rejected, source = [], {}, bytearray()
    print(HERE.name, SHA)
    for profile, path in (("standard", "."), ("field", "field")):
        first, second = [extract(image, BUILD/str(i)/path, profile, index) for i in (1, 2)]
        require(first == second, "different links")
        rows, rejected[profile] = first
        for row in rows:
            row["source_offset"] = len(source)
            source.extend(bytes.fromhex(row.pop("source_hex")))
            c = row["comparison"]
            print(profile, hex(row["start"]), c["raw_equal_bytes"], "/", c["bytes"], "raw,",
                  c["equal_non_relocation_bytes"], "/", c["non_relocation_bytes"], "unmasked,",
                  len(row["relocations"]), "fields,", len(row["lsda_hex"])//2, "LSDA bytes")
        records.extend(rows)
    require({r["destination"] for row in records for r in row["relocations"]
             if "offsets" in r.get("data", {})} == TABLES, "jump tables")
    output = {"rebuilt.hex": source.hex()+"\n",
              "records.json": json.dumps(dict(target_sha256=SHA, records=records), indent=2, sort_keys=True)+"\n",
              "negative.json": json.dumps(dict(target_sha256=SHA, **rejected), indent=2, sort_keys=True)+"\n"}
    anonymous = lambda s: portable(re.sub(r"\banon\.[a-f0-9]{32}\.", "anon.", s))
    for name, raw in output.items():
        path = HERE/name
        if sys.argv[1:] == ["--write"]:
            path.write_text(raw)
        require(anonymous(path.read_text()) == anonymous(raw), "stale "+name)
        print(name, sha(path.read_bytes()))
    print("Rejected", len(records), "opcode changes,", sum(len(r["relocations"]) for r in records),
          "binding shifts and", 9*len(TABLES), "jump entry changes per pair of profiles")
    print("Agent retains 53 non-relocation differences and 15 vs 17 LSDA call-site rows")
    print("Standard field encoder 2505 vs 2467, alternate inner signer 1288 vs 1300")


if __name__ == "__main__":
    main()
