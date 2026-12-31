"""RE-008 #3928. Pretty CStaking writer and all twenty-six member paths."""
import io
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = runpy.run_path("research/work-items/RE-008-staking-row208-3bcbc80/census.py")
fields, cfi, Node, check, sha, NODE, eh_frame_records, place, follow = (
    base[k] for k in "fields cfi Node check sha NODE eh_frame_records place follow".split())
ROOT, END, PARENT, SITE = 0x3c38550, 0x3c389ff, 0x3d2c590, 0x3d2c5ea
SLOTS = {0x64e0b08: 0x5c54800, 0x64df730: 0x1680e60, 0x64df520: 0x1681da0}
# Source member, offset, key VA, writer, key in root (otherwise outlined).
MEMBERS = [
    ("stakes", 0, 0x7b9fc3, 0x420af50, True),
    ("allowed_validators", 0x2d8, 0x7b9fc9, 0x464abb0, True),
    ("allow_all_validators", 0x35c, 0x7b9fdb, 0x4649840, True),
    ("broadcasters", 0x2f0, 0x7b9fef, 0x464b1f0, True),
    ("validator_to_profile", 0xd0, 0x7b9ffb, 0x3d2b970, False),
    ("delegations", 0xf0, 0x7ba00f, 0x3d2bf80, False),
    ("proposals", 0x130, 0x7ba01a, 0x3d2c090, False),
    ("stakes_decay_bucket_guard", 0x2a8, 0x7ba023, 0x4662d60, True),
    ("jailed_signers", 0x150, 0x7ba03c, 0x3d2da50, False),
    ("jvt", 0x98, 0x7ba04a, 0x3d2beb0, False),
    ("jail_until", 0x1a8, 0x7ba04d, 0x3d2cae0, True),
    ("signer_to_last_manual_unjail_time", 0x1c8, 0x7ba057, 0x3d2cae0, True),
    ("retired_signers", 0x1e8, 0x7ba078, 0x3d2c550, False),
    ("native_token_reserve", 0x88, 0x7ba087, 0x464f2e0, True),
    ("stage_reward_bucket_guard", 0x2b8, 0x7ba09b, 0x4662d60, True),
    ("validator_to_staged_rewards", 0x208, 0x7ba0b4, 0x3d2bc90, False),
    ("distribute_reward_bucket_guard", 0x2c8, 0x7ba0cf, 0x3d2d010, False),
    ("user_states", 0x228, 0x7b9caf, 0x3d2c0d0, False),
    ("pending_withdrawals", 0x248, 0x7ba0ed, 0x3d2b860, False),
    ("self_delegation_requirement", 0x308, 0x7ba100, 0x46505b0, True),
    ("disabled_validators", 0x310, 0x7ba11b, 0x464abb0, True),
    ("disabled_node_ips", 0x328, 0x7ba12e, 0x3d2d5a0, False),
    ("validator_to_state", 0x288, 0x7ba13f, 0x3d2c2a0, False),
    ("lsc", 0x350, 0x7ba151, 0x4658bf0, True),
    ("gms", 0x340, 0x7ba154, 0x4643ed0, True),
    ("vms", 0x348, 0x7ba157, 0x4643ed0, True),
]
WINDOW_PREFIX = "node115-staking-state-json-3c38550"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check(r["start"] == ROOT and r["end"] == END and r["source_body_sha256"] == bodies_sha
          and r["placed_sha256"] == r["target_sha256"], "window")
    path = "research/work-items/" + HERE.name
    doc, body = path + "/census.json", path + "/bodies.bin"
    row = dict(id=WINDOW_PREFIX, component="staking", target="node115",
               label="CStaking pretty JSON writer, all 26 fields (0x3c38550)",
               start=ROOT, end=END, target_body_sha256=r["target_sha256"], evidence=doc,
               source_kind="Rust 1.95.0 ThinLTO, serde_json 1.0.154 and trading state encoders",
               source=dict(path=body, offset=0, encoding="binary", length=END-ROOT, body_sha256=bodies_sha),
               boundary_basis="FDE, STT_FUNC, CFI and c_staking field caller 0x3d2c590",
               relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={doc:census_sha, body:bodies_sha})


def read(root):
    fs = {}
    for path in sorted(root.glob("p.p.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        tab = obj.get_section_by_name(".symtab")
        for sym in tab.iter_symbols():
            if sym["st_info"].type == "STT_FUNC" and sym["st_size"]:
                fs.setdefault(sym.name, []).append((obj, tab, sym, obj.get_section(sym["st_shndx"])))
    return fs


def data(fs, fn, name):
    if name.startswith("."):
        sec = fn[0].get_section_by_name(name)
        if sec:
            return sec.data()
    for group in fs.values():
        for obj, tab, _, _ in group:
            for sym in tab.get_symbol_by_name(name) or []:
                if sym["st_shndx"] != "SHN_UNDEF":
                    return obj.get_section(sym["st_shndx"]).data()[
                        sym["st_value"]:sym["st_value"]+sym["st_size"]]
    raise ValueError(name)


def compare_children(node, frames, fs, fn, rows):
    children = {}
    for r in rows:
        dst = int(r["destination"], 16)
        if r["kind"] != 4 or hex(dst) in children:
            continue
        child = follow(fs, fn, r)
        raw = child[3].data()
        linked = node.read(dst, frames[dst]["end"]-dst)
        sub = fields(child)
        mask = {i for x in sub for i in range(x["offset"], x["offset"]+4)}
        diff = [i for i, (x,y) in enumerate(zip(raw, linked)) if x != y and i not in mask]
        item = dict(symbol=child[2].name, raw=raw.hex(), target=linked.hex(),
                    relocations=sub, differences=len(diff), matched=False)
        if not diff and len(raw) == len(linked):
            for x in sub:
                i = x["offset"]
                x["observed"] = hex(dst+i+4+struct.unpack_from("<i", linked, i)[0])
            item.update(matched=True, unwind=cfi(node, frames[dst], child))
        children[hex(dst)] = item
    return children


def check_members(node, fs, fn, rows, helpers):
    previous = 0
    for name, offset, key, dst, direct in MEMBERS:
        literal = name.encode()
        check(node.read(key, len(literal)) == literal, name)
        call = next(x for x in rows if x["offset"] > previous and x["destination"] == hex(dst))
        p = call["offset"]
        code = fn[3].data()[previous:p]
        if offset == 0:
            check(b"\x48\x89\xdf" in code, name)
        else:
            op = b"\x48\x81\xc3" if name == "vms" else b"\x48\x8d" + (b"\x8b" if direct else b"\xb3")
            check(op+struct.pack("<I", offset) in code, name)
        if direct:
            key_row, = [r for r in rows if previous <= r["offset"] < p and r["destination"] == hex(key)]
            check(data(fs, fn, key_row["symbol"]) == literal, name)
        else:
            helper = helpers[hex(dst)]
            check(helper["matched"], name)
            rel, = [r for r in helper["relocations"] if r["observed"] == hex(key)]
            check(data(fs, follow(fs, fn, call), rel["symbol"]) == literal, name)
            code = bytes.fromhex(helper["raw"])
        check(b"\xba"+struct.pack("<I", len(literal)) in code, name+" length")
        previous = p+4


def main():
    node = Node()
    check(sha(node.data) == NODE, "node #115")
    frames = {f["start"]:f for f in eh_frame_records(node.data)[1]}
    check(frames[ROOT]["end"] == END and frames[PARENT]["end"] == PARENT+201, "extent")
    caller = node.read(PARENT, 201)
    check(caller[20:32] == b"\x48\x8d\x35"+struct.pack("<i", 0x7ba37f-PARENT-27)+
          b"\xba\x09\0\0\0" and node.read(0x7ba37f,9) == b"c_staking", "parent key")
    check(node.read(SITE,5) == b"\xe8"+struct.pack("<i",ROOT-SITE-5), "parent call")
    for slot, dst in SLOTS.items():
        check(node.relative(slot) == dst, "slot")
    build = Path(sys.argv[1])
    fs = read(build/"shared")
    fn, = fs["state"]
    raw, rows = fn[3].data(), fields(fn)
    check(fn[2]["st_size"] == len(raw) == END-ROOT and fn[2]["st_value"] == 0, "symbol")
    plan = []
    for name, _, key, dst, direct in MEMBERS:
        if direct:
            plan.append((key, "anon."))
        if name == "stakes":
            plan.append((0x4713ba0, "serialize_key"))
            symbol = "9serialize"
        elif dst == 0x3d2cae0:
            symbol = "5times"
        else:
            symbol = "serialize_entry" if direct else "serialize_field"
        plan.append((dst, symbol))
    plan += [(0x3d2dd80, "3end"), (0x64e0b08, "6syntax"), (0x43bd910, "do_reserve"),
             (0x7db8e6, "anon."), (0x6493ad0, "anon."), (0x64df730, "5panic"),
             (0x43bd910, "do_reserve"), (0x64787e0, "anon."), (0x64df520, "add_overflow")]
    dests = [d for d,_ in plan]
    for r, (dst, name) in zip(rows, plan, strict=True):
        kind = 9 if dst in SLOTS else 2 if name == "anon." else 4
        check(r["kind"] == kind and name in r["symbol"], (name,r))
        p = r["offset"]
        if kind == 4:
            check(raw[p-1] == 0xe8 and dst in frames, "call")
        elif kind == 9:
            check(raw[p-2:p] == b"\xff\x15", "GOT")
        else:
            buf = data(fs, fn, r["symbol"])
            r["source_data"] = buf.hex()
            if dst in (0x64787e0, 0x6493ad0):
                loc = node.read(dst, 24)
                _, n, line, col = struct.unpack("<QQII", loc)
                path = node.read(node.relative(dst),n)
                check(path.endswith(b"/serde_json/src/ser.rs") and
                      (line,col) == ((664,42) if dst == 0x6493ad0 else (2022,9)), "location")
                r.update(target_location=loc.hex(), target_path=path.decode())
            else:
                check(buf == node.read(dst,len(buf)), "literal")
        r["destination"] = hex(dst)
    helpers = compare_children(node, frames, fs, fn, rows)
    check_members(node, fs, fn, rows, helpers)
    target = node.read(ROOT,len(raw))
    linked = place(raw, ROOT, END-ROOT, rows, dests)
    check(linked == target and node.read(ROOT+1, len(raw)) != target, "placement")
    mask = {i for r in rows for i in range(r["offset"], r["offset"]+4)}
    peers = [a for a, f in frames.items() if f["end"]-a == len(raw)]
    hits = [a for a in peers if all(i in mask or x == y for i, (x,y) in enumerate(
        zip(raw, node.read(a, len(raw)), strict=True)))]
    check(hits == [ROOT], "unique")
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            placed = place(bad, ROOT, len(raw), rows, dests)
        except ValueError as exc:
            check(str(exc) == "field" and i in mask, "field mutation")
        else:
            check(placed != target, "code mutation")
    for i in range(len(rows)):
        bad = dests.copy()
        bad[i] += 1
        check(place(raw, ROOT, len(raw), rows, bad) != target, "edge mutation")
    try:
        place(raw[:-1], ROOT, len(raw), rows, dests)
    except ValueError as exc:
        check(str(exc) == "extent", "truncation")
    else:
        raise ValueError("truncated body accepted")
    local = read(build/"local")
    alt, = local["state"]
    other = alt[3].data()
    check(len(other) == 1177 and b"native_token_reserve" not in [
        data(local, alt, r["symbol"]) for r in fields(alt)
        if r["kind"] == 2 and r["symbol"].startswith(".rodata.")], "local control")
    root = dict(**frames[ROOT], source_offset=0, symbol="state", raw=raw.hex(), placed=linked.hex(),
                source_body_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(linked),
                raw_equal=sum(x == y for x,y in zip(raw,target,strict=True)), relocations=rows,
                unwind=cfi(node, frames[ROOT], fn))
    doc = dict(target_sha256=NODE, records=[root], members=MEMBERS, caller=frames[PARENT],
               call_site=hex(SITE), caller_body=caller.hex(), helpers=helpers,
               slots={hex(k):hex(v) for k,v in SLOTS.items()}, same_size=len(peers), hits=hits,
               local=dict(raw=other.hex(), relocations=fields(alt)))
    for path, data_bytes in [("bodies.bin",raw), ("census.json",(json.dumps(doc,indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[2:] == ["--write"]:
            (HERE/path).write_bytes(data_bytes)
        check((HERE/path).read_bytes() == data_bytes, path)
    print("Linux #115", NODE)
    print(hex(ROOT), "raw", root["raw_equal"], "placed", len(raw), "fields", len(rows),
          "extra CFI nops", root["unwind"]["extra_nops"])
    print("Keys",len(MEMBERS),"root",sum(m[-1] for m in MEMBERS),"masked hits",len(hits),"of",len(peers))
    print("No secondary reserve caller",len(other))
    print("Helper comparisons outside their own fields, no registration")
    for addr, h in helpers.items():
        print(addr,len(h["raw"])//2,len(h["target"])//2,"masked" if h["matched"] else "gap")


if __name__ == "__main__":
    main()
