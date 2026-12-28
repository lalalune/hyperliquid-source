"""RE-001 #3906. Public address choices, caller handoff and cleanup on Linux node #115."""
import argparse
from collections import Counter
from hashlib import sha256
import ipaddress
import json
import lzma
from pathlib import Path
import runpy
import struct


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
HOST = HERE.with_name("RE-014-host-ip-gates-115")
prior = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-entries")/"replay.py"))
lib, uc, require = (prior[k] for k in ("lib", "uc", "require"))
LOOKUP, TEXT, IPV4, DISPLAY, DEBUG = 0x1562670, 0x1502320, 0x167CCB0, 0x14CE760, 0x14CE8E0
MARKERS = {LOOKUP: "14address_lookup9addresses17", TEXT: "9file_read19read_file_to_string17",
           IPV4: "14read_ipv4_addr"}
# The two formatter symbols have identical size, but implement different traits.
MARKERS[DISPLAY] = "93_$LT$node115_base..limited_display..LimitedDisplay"
MARKERS[DEBUG] = "91_$LT$node115_base..limited_display..LimitedDisplay"
SIZES = {LOOKUP: 5100, TEXT: 252, IPV4: 978, DISPLAY: 120, DEBUG: 120}
ENDPOINTS = ("ifconfig.me", "api.ipify.org", "icanhazip.com")
FIELDS = {
    TEXT: [(33,9,0x64E09C0),(64,4,0x150CAF0),(83,9,0x64DF498),(99,9,0x64DF480),
           (122,9,0x64DF508),(160,9,0x64DF4A0),(199,4,0x1502420),(240,9,0x64DF4A0),(248,4,0x63F0A50)],
    IPV4: [],
    DISPLAY: [(26,9,0x64E0120),(38,2,0x63FA498),(45,2,0x43B857),(61,9,0x64DF6F0),(103,2,0x464CAB)],
    DEBUG: [(26,2,0x1500860),(38,2,0x63FA498),(45,2,0x43B857),(61,9,0x64DF6F0),(103,2,0x464CAB)],
}
SLOTS = {
    0x64E0B48: LOOKUP, 0x64E0960: 0x1536720, 0x64E0918: 0x64F06C0, 0x64E09D8: TEXT,
    0x64E0ED8: 0x1535F10, 0x64E0B18: 0x150B310, 0x64DF4B8: 0x5C9B900, 0x64E0AE8: 0x5C9B830,
    0x64DF6C8: 0x1689420, 0x64DFC28: 0x1457050, 0x64E09C0: 0x5CA4940, 0x64DF498: 0x141E264,
    0x64DF480: 0x6355830, 0x64DF4A0: 0x635DE30, 0x64E0120: 0x1688720, 0x64DF6F0: 0x1680500,
    0x64DF700: 0x1689750, 0x63FA4B0: 0x14CD3B0, 0x63FA4B8: 0x14C3E40, 0x63FA4C0: 0x14C3F60,
}
LOCATIONS = {0x63FE480:(457,21), 0x63FE528:(507,13), 0x63FE540:(507,41),
             0x63FE4E0:(512,15), 0x63FE4F8:(515,17), 0x63FE510:(518,17)}
LITERALS = {
    0x46777A: b"hostname -I | awk '{print $1}'",
    0x4388A2: b"\xc0\x1b/override_public_ip_address\0",
    0x4388C0: b'\x22using override public ip address: \xc0\0',
    0x46785A: b"%Y-%m-%dT%H:%M:%S%.3fZ",
    0x43460D: b"\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x02\n\n\0",
    0x44D4D1: b"\x1dunable to query ip endpoint: \xc0\x01\n\0",
    0x43EC65: b"\x14invalid ip address: \xc0\x01\n\0",
    0x4399FA: b"\x3dmultiple equivalence sets detected for public ip n_endpoints=\xc0\x11 ip_to_endpoints=\xc0\x01\n\0",
    0x4336F2: b"\x3bunable to query enough endpoints for public ip n_endpoints=\xc0\x11 ip_to_endpoints=\xc0\x01\n\0",
    0x441F6A: b"\xc0\x1a/last_known_public_ip.json\0",
    0x4677BD: b"falling back to last known public ip",
    0x448BA2: b"\xc0\x09 @@ [ip: \xc0\x01]\0",
    0x442EC5: b"\x25unable to load last known public ip: \xc0\0",
    0x46787B: b"called `Result::unwrap()` on an `Err` value",
    0x442E9E: b"base/src/u.rs", 0x43B857: b"\xc0\0", 0x464CAB: b"[...]",
}


def rebuild(root):
    matches = {a: [] for a in MARKERS}
    for f in sorted((root/"objects").glob("probe.*.rcgu.o")):
        data = f.read_bytes()
        if not any(marker.encode() in data for marker in MARKERS.values()):
            continue
        obj = uc.Object(data)
        for names, sec, off, n in obj.functions():
            for name in names:
                for a, marker in MARKERS.items():
                    if marker in name and (a == LOOKUP or n == SIZES[a]):
                        matches[a].append((obj, sec, off, n, name, list(names)))
    rows = [{**lib["record"](a, MARKERS[a], matches[a]), "packet": HERE.name} for a in MARKERS]
    return dict(target_sha256=uc.SHA256, rows=rows)


def comparison(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target")
    require([row["start"] for row in doc["rows"]] == list(MARKERS), "compiler rows")
    out = {}
    caller_names = doc["rows"][0]["names"]
    for row in doc["rows"]:
        a = row["start"]
        require(MARKERS[a] in row["symbol"] and row["symbol"] in row["aliases"], "symbol")
        raw = bytearray.fromhex(row["body"])
        target = image.body(a, SIZES[a])
        frame = image.frame(a)
        require(frame["range"] == SIZES[a] and row["frame"]["range"] == len(raw), "range")
        compiled = dict(row["frame"])
        if isinstance(compiled["types"], list):
            compiled["types"] = tuple(compiled["types"])
        for k in ("cfa", "cie", "lsda"):
            if compiled[k] is not None:
                compiled[k] = bytes.fromhex(compiled[k])
        diff = uc.differences(compiled, frame)
        fields = lib["references"](lib["decoder"](), target, a)
        item = dict(source_size=len(raw), target_size=len(target), source_sha256=sha256(raw).hexdigest(),
                    target_sha256=sha256(target).hexdigest(), unwind_differences=diff,
                    compiler_fields=len(row["relocations"]), target_references=len(fields))
        if a == LOOKUP:
            require(len(raw) != len(target) and "range" in diff, "unmatched caller")
            item["placed"] = False
        else:
            require(list(fields.items()) == [(p, dest) for p, _, dest in FIELDS[a]], "helper operands")
            require(row["relocations"] == [[p, k] for p, k, _ in FIELDS[a]]
                    and row["addends"] == [-4]*len(fields), "helper fields")
            for p, dest in fields.items():
                struct.pack_into("<i", raw, p, dest-a-p-4)
            require(raw == target, f"placed body {a:#x}")
            require(lib["label"](row["symbol"]) in caller_names, f"helper used by probe {a:#x}")
            if a == DISPLAY:
                require(diff == ["cfa"] and uc.trimmed(bytes.fromhex(row["frame"]["cfa"]))
                        == uc.trimmed(frame["cfa"]), "formatter padding")
            else:
                require(not diff, "unwind")
            item["placed"] = True
        out[hex(a)] = item
    return out


def decode(image, a):
    md = lib["decoder"]()
    data = image.body(a, image.frame(a)["range"])
    return {i.address: i for i in md.disasm(data, a)}


def operand(i):
    require("[rip" in i.op_str, f"RIP operand {i.address:#x}")
    return i.address+i.size+i.disp


def evidence(image):
    ops = decode(image, LOOKUP)
    require(len(ops) == 928, "instruction coverage")
    require([operand(ops[pc]) for pc in (0x1562899,0x15628B4,0x15628CF)] ==
            [0x467798,0x4677A3,0x4677B0], "endpoint order")
    for i, (pc, size_pc) in enumerate(((0x1562899,0x15628A8),(0x15628B4,0x15628C3),(0x15628CF,0x15628DE))):
        offset = image._offset(".rodata", operand(ops[pc]))
        n = ops[size_pc].operands[-1].imm
        require(image.data[offset:offset+n] == ENDPOINTS[i].encode(), "endpoint text")
    for slot, dest in SLOTS.items():
        require(image.slots[slot] == hex(dest), f"slot {slot:#x}")
    for addr, literal in LITERALS.items():
        off = image._offset(".rodata", addr)
        require(image.data[off:off+len(literal)] == literal, f"literal {addr:#x}")
    for addr, (line, column) in LOCATIONS.items():
        off = image._offset(".data.rel.ro", addr)
        require(image.slots[addr] == "0x442e9e" and struct.unpack_from("<QII", image.data, off+8)
                == (13, line, column), "call location")
    prior["imports"](image)
    # Bind the new interpretation to the whole earlier independent decode.
    rows = (HOST/"owners.capstone.tsv").read_text().splitlines()[:928]
    for i, line in zip(ops.values(), rows, strict=True):
        require(line.rstrip() == f"{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}".rstrip(),
                f"caller instruction {i.address:#x}")
    require(sha256(image.body(LOOKUP, 5100)).hexdigest() == json.loads((HOST/"owner.json").read_bytes())["sha256"],
            "owner digest")
    callsites = {}
    for pc in (0x15626EA,0x15627E2,0x1562A2D,0x1562B3A,0x1562B84,0x1562BB5,0x1562C17,
               0x1562D54,0x156307D,0x15630DB,0x15633D1,0x1563458,0x1563508,0x1563617):
        i = ops[pc]
        dest = int(image.slots[operand(i)], 16) if "[rip" in i.op_str else i.operands[0].imm
        require(i.mnemonic == "call" and dest in image.fdes, "call boundary")
        callsites[hex(pc)] = hex(dest)
    return callsites


def handoff(image):
    reader = prior["instructions"](image, TEXT)
    require(reader[0x150235F] == ("call", "0x150caf0")
            and reader[0x1502379] == ("je", "0x15023a0")
            and reader[0x15023A0] == ("mov", "r13d, 1")
            and reader[0x15023A6] == ("mov", "qword ptr [r15], r12")
            and reader[0x15023A9] == ("mov", "qword ptr [r15 + 8], r13")
            and reader[0x15023AD] == ("mov", "qword ptr [r15 + 0x10], r12"), "empty success")
    require(reader[0x1502355] == ("jo", "0x15023d6")
            and reader[0x15023D6] == ("movabs", "r14, 0x8000000000000000")
            and reader[0x15023EB] == ("mov", "qword ptr [r15 + 8], rax")
            and reader[0x15023EF] == ("mov", "qword ptr [r15], r14"), "reader error")
    ins = prior["instructions"](image, LOOKUP)
    require(ins[0x15627D2] == ("lea", "rdi, [rsp + 0x218]")
            and ins[0x15627F2] == ("cmp", "qword ptr [rsp + 0x218], r12")
            and ins[0x15627FA] == ("jne", "0x1562903")
            and ins[0x1562810] == ("mov", "qword ptr [rsp + 0x188], rax")
            and ins[0x1562A6F] == ("jmp", "0x1563690"), "override dispatch")
    require(ins[0x1563683] == ins[0x15639E7] == ("mov", "rdi, qword ptr [rsp + 0x188]")
            and ins[0x156368E] == ins[0x15639F2] == ("call", "qword ptr [rax]")
            and ins[0x15638F8] == ("mov", "rsi, qword ptr [rsp + 0x50]")
            and ins[0x1563900] == ("je", "0x15639f4")
            and ins[0x1563913] == ("jmp", "0x15639f4"), "override cleanup")
    # The cache write unwrap failure drops its error and joins the cache
    # cleanup. The two fallback messages have distinct value cleanups.
    sites = image.frame(LOOKUP)["sites"]
    cleanups = {}
    for pc, expected in ((0x15627E2,0x1563934), (0x1562A2D,0x15638D3), (0x1562B84,0x1563965),
                         (0x15633D1,0x15638B6), (0x1563458,0x1563918), (0x1563508,0x156387E),
                         (0x1563617,0x1563893), (0x15637DE,0x1563990), (0x156368E,0x1563934)):
        site, = [s for s in sites if s[0] <= pc-LOOKUP < s[0]+s[1]]
        require(site[2:] == (expected-LOOKUP, 0), f"cleanup {pc:#x}")
        cleanups[hex(pc)] = hex(expected)
    for caller, pc in ((0x150AD00,0x150B084), (0x26D4570,0x26D4583)):
        call = decode(image, caller)[pc]
        require(call.mnemonic == "call" and operand(call) == 0x64E0B48, "lookup caller")
    use = prior["instructions"](image, 0x26D4570)
    require(use[0x26D457E] == ("lea", "rdi, [rsp + 8]")
            and use[0x26D4593] == ("mov", "r14, qword ptr [rsp + 0x28]")
            and use[0x26D4598] == ("mov", "r12, qword ptr [rsp + 0x30]")
            and use[0x26D45C6] == ("call", hex(IPV4)), "returned public string")
    require(operand(decode(image, 0x1500860)[0x150086E]) == 0x64DF700, "cached string Debug")
    return cleanups


def decisions(image):
    ops = decode(image, LOOKUP)
    # Read the actual immediate operands and conditional transfers from
    # the owner. These counts deliberately measure different things.
    def threshold(pc, branch, condition, dest):
        cmp, jump = ops[pc], ops[branch]
        require(cmp.mnemonic == "cmp" and pc+cmp.size == branch and jump.mnemonic == condition
                and jump.operands[0].imm == dest, f"comparison {pc:#x}")
        return cmp.operands[1].imm

    gates = dict(
        queries=threshold(0x1562AE3,0x1562AE7,"je",0x156301E),
        maximum=threshold(0x1562BF5,0x1562BF9,"ja",0x1562D31),
        enough=threshold(0x1563083,0x156308C,"jae",0x15630E1),
        leaf=threshold(0x156319E,0x15631A7,"ja",0x156335A),
        internal=threshold(0x156334B,0x1563354,"jbe",0x15631AD),
    )
    require(ops[0x156301E].op_str == "qword ptr [rsp + 0x128], 1"
            and ops[0x156302E].mnemonic == "je" and ops[0x156302E].operands[0].imm == 0x1563083,
            "map cardinality")
    gates["groups"] = ops[0x156301E].operands[1].imm
    require(gates == dict(queries=3, maximum=15, enough=2, leaf=1, internal=1, groups=1), "thresholds")
    require(ops[0x1562C17].op_str == hex(IPV4) and ops[0x1562C1C].op_str == "qword ptr [rsp + 0x18], 0"
            and ops[0x1562C22].mnemonic == "sete" and ops[0x1562C25].op_str == "cl, al"
            and ops[0x1562C27].op_str == "0x1562d31", "parser exhaustion")
    require(ops[0x1562AA8].op_str == "rax, qword ptr [rsp + 0xf8]"
            and ops[0x1562AB0].mnemonic == "inc" and ops[0x1562ABA].mnemonic == "cmove"
            and ops[0x1562ABE].op_str == "qword ptr [rsp + 0xf8], rax", "success count")
    return gates


def matrix(trace, gates):
    rows = iter(trace.decode().splitlines())
    replies = [None, "192.0.2.10", "192.0.2.1", "255.255.255.255", "192.0.2.1x",
               "01.2.3.4", "255.255.255.2550", "::1"]
    stats = Counter()
    for local in (False, True):
        for over, text in enumerate((None, "", "literal", "::1")):
            for case in range(1 if over else 3*len(replies)**gates["queries"]):
                events = ["local", "override root//override_public_ip_address"]
                if over:
                    public = text
                    events.append(f"warning using override public ip address: {text}")
                    stats["override"] += 1
                else:
                    votes = {}
                    for j, endpoint in enumerate(ENDPOINTS):
                        events.append("query "+endpoint)
                        ip = replies[case//3//len(replies)**j % len(replies)]
                        if ip is None:
                            events.append("diagnostic unable to query ip endpoint: unavailable\n")
                            continue
                        try:
                            valid = len(ip) <= gates["maximum"] and str(ipaddress.IPv4Address(ip)) == ip
                        except ipaddress.AddressValueError:
                            valid = False
                        if not valid:
                            events.append(f"diagnostic invalid ip address: {ip}\n")
                            continue
                        votes.setdefault(ip, []).append(endpoint)
                    n = sum(map(len, votes.values()))
                    detail = f" for public ip n_endpoints={n} ip_to_endpoints={json.dumps(votes, sort_keys=True)}\n"
                    if len(votes) != gates["groups"]:
                        events.append("diagnostic multiple equivalence sets detected"+detail)
                    if n < gates["enough"]:
                        events.append("diagnostic unable to query enough endpoints"+detail)
                    winners = [ip for ip, group in votes.items() if len(group) > gates["leaf"]]
                    if winners:
                        public, = winners
                        events.append("store root//last_known_public_ip.json "+public)
                        stats["store"] += 1
                    else:
                        events.append("load root//last_known_public_ip.json")
                        public = ["N/A", "", "old\naddress"][case%3]
                        if case%3:
                            events.append(f"critical falling back to last known public ip @@ [ip: {json.dumps(public)}]")
                            stats["fallback"] += 1
                        else:
                            events.append("critical unable to load last known public ip: unreadable")
                            stats["miss"] += 1
                expected = [local, over, case, "local text" if local else "N/A", public, events]
                require(json.loads(next(rows, "null")) == expected, f"case {local}/{over}/{case}")
    require(next(rows, None) is None, "trailing cases")
    return dict(rows=sum(stats.values()), outcomes=dict(stats), sha256=sha256(trace).hexdigest())


def compare(doc, image, trace):
    gates = decisions(image)
    return dict(target_sha256=uc.SHA256, calls=evidence(image), cleanup=handoff(image), gates=gates,
                compiler=comparison(doc, image), matrix=matrix(trace, gates))


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.objects:
        parser.error("--write needs --objects")
    path = HERE/"records.json"
    packed = HERE/"trace.jsonl.xz"
    doc = rebuild(args.objects) if args.objects else json.loads(path.read_bytes())
    trace = (args.objects/"trace.jsonl").read_bytes() if args.objects else lzma.decompress(packed.read_bytes())
    result = compare(doc, uc.load_target(), trace)
    for file, item in [(path, doc), (HERE/"observed.json", result)]:
        text = json.dumps(item, indent=2)+"\n"
        if args.write:
            file.write_text(text)
        else:
            require(file.read_text() == text, "replay differs "+file.name)
    if args.write:
        packed.write_bytes(lzma.compress(trace))
    require(lzma.decompress(packed.read_bytes()) == trace, "matrix trace")
    print("node #115", uc.SHA256)
    print("caller instructions", 928, "cleanups", len(result["cleanup"]), "matrix", result["matrix"])
    for address, row in result["compiler"].items():
        print(address, row["source_size"], "vs", row["target_size"], "placed", row["placed"],
              "unwind differences", row["unwind_differences"])


if __name__ == "__main__":
    main()
