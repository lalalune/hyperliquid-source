"""RE-011 #3918. HyperEvm MessagePack dispatch and map iterator. MIT."""
import argparse
import capstone
from io import BytesIO
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
tx = runpy.run_path(str(ITEMS / "RE-011-evm-tx-collect-1768fe0/census.py"))
dispatch = runpy.run_path(str(ITEMS / "RE-011-i3918-evm-tx-write-2331bf0/verify.py"))
check, v = tx["check"], tx["v"]
WINDOW_PREFIX = "node115-evm-hyper-write-rmp-"
SITES = {
    0x434AF20: (0x3D33000, 0x3D3303C, dict(
        map=0x3D4F6D0, array=0x3D50270, key=0x41C6110, variant=0x41A7750,
        collect=0x412BE10, latest=0x4212B50, context=0x43CB920, boolean=0x4199640,
        native=0x43CBBF0, erc=0x43CC390, flag=0x43CC4B0, disabled=0x43CC910,
        put=0x43CC010, number=0x43CC2D0, ft=0x43CC3F0, mrb=0x43CB480)),
}
# Key address, length and spelling for fields whose keys moved inside a callee.
INDIRECT_KEYS = {
    "native": (0x7CA9F4, "l1_to_evm_native_token_queue"),
    "erc": (0x7CAA10, "l1_to_evm_erc20_queue"),
    "disabled": (0x7CAA39, "disabled_core_writer_actions"),
    "put": (0x7CAA55, "put"), "ft": (0x7CAA5C, "ft"), "mrb": (0x7CAA5E, "mrb"),
}


def leaf_keys(image, helpers):
    import struct
    result = {}
    for name, (addr, key) in INDIRECT_KEYS.items():
        a = helpers[name]
        code = image.read(a, image.extent(a)["end"] - a)
        at, = [i for i in range(len(code)-6) if code[i:i+3] == b"\x48\x8d\x05"
               and a+i+7+struct.unpack_from("<i", code, i+3)[0] == addr]
        call, = [i for i in range(at, at+40) if code[i] == 0xe8 and
                 a+i+5+struct.unpack_from("<i", code, i+1)[0] == helpers["key"]]
        check(b"\xba" + struct.pack("<I",len(key)) in code[at+7:call] and
              image.read(addr, len(key)) == key.encode(), "leaf key")
        result[name] = dict(site=hex(a+at), call=hex(a+call), key=key, addr=hex(addr),
                            code=code[at:call+5].hex())
    return result


def build(source, test):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        Path(tmp, "tx.rs").write_text(source, encoding="utf-8")
        cmd = ["rustc", "+1.95.0", "--edition=2021", "tx.rs", "-O", "-Ccodegen-units=1"]
        if test:
            subprocess.run(cmd + ["--test"], cwd=tmp, check=True)
            log = subprocess.check_output(["./tx", "--test-threads=1"], cwd=tmp).decode()
            print("tests", *[s for s in log.splitlines() if s.endswith(" ... ok")])
        subprocess.run(cmd + ["--crate-type=bin", "--emit=obj"], cwd=tmp, check=True)
        return tx["ELFFile"](BytesIO(Path(tmp, "tx.o").read_bytes()))


def measure(image, start, source, test=False):
    parent, site, helpers = SITES[start]
    elf = build(source, test)
    body, rels = dispatch["extract"](elf, "hyper")
    result = tx["compare"](image, start, dict(hex=body.hex(), relocations=rels))
    sym, = [s.name for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s.name.startswith("_ZN2tx5hyper17h")]
    calls, keys = {}, {}
    for r in rels:
        symbol, offset = r["object_symbol"], r["offset"]
        dest, = result["symbol_to_target"][symbol]
        check(body[offset:offset+4] == bytes(4) and r["width"] == 4 and r["addend"] == -4, "operand")
        if "data" in r:
            key = bytes.fromhex(r["data"])
            check(r["kind"] == 2 and key and image.read(int(dest, 16), len(key)) == key, "key")
            keys[dest] = key.decode()
        else:
            check(r["kind"] == 4 and body[offset-1] == 0xe8, "call opcode")
            role, = [k for k in helpers if f"_ZN2tx{len(k)}{k}17h" in symbol]
            check(dest == hex(helpers[role]), "binding")
            calls[hex(start + offset - 1)] = role
    check(set(calls.values()) == set(helpers) and len(calls) == 25 and
          set(keys.values()) == {"state2", "evm_db", "block_hashes", "NoEvmDb", "EvmDbSerde",
                                 "latest_block2", "small_block_context", "big_block_context",
                                 "is_initialized", "l1_transfers_enabled", "ul", "ub", "dt"}, "field set")
    caller = image.extent(parent)
    tail = image.read(site, 5)
    check(parent <= site < caller["end"] - 4 and tail[0] == 0xe9 and
          site+5+int.from_bytes(tail[1:], "little", signed=True) == start and
          not v.callers(image, start), "tail caller")
    check(v.callers(image, parent) == ["0x3c15054"] and
          image.read(0x7BA55D, 9) == b"hyper_evm" and
          0x3D33018 + int.from_bytes(image.read(0x3D33014, 4), "little", signed=True)
          == 0x7BA55D, "ABCI key")
    base, text = image.text()
    prefix = body[:min(r["offset"] for r in rels)]
    check(text.count(prefix) == 1 and text.find(prefix)+base == start, "duplicate prefix")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    actual = {}
    for ins in md.disasm(image.read(start, len(body)), start):
        if ins.mnemonic == "call":
            check(ins.imm_size == 4, "indirect call")
            actual[ins.address-start+ins.imm_offset] = 4
        elif any(op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                 for op in ins.operands):
            check(ins.mnemonic == "lea" and ins.disp_size == 4, "RIP field")
            actual[ins.address-start+ins.disp_offset] = 2
    check(ins.address+ins.size == start+len(body) and
          actual == {r["offset"]: r["kind"] for r in rels}, "instruction fields")
    f = image.extent(start)
    return dict(start=start, end=f["end"], length=len(body), symbol=sym,
                source_body_sha256=tx["sha"](body), comparison=result,
                caller=caller, site=hex(site), context=image.read(parent, caller["end"]-parent).hex(),
                unique_prefix_bytes=len(prefix), caller_key="hyper_evm", outer_call="0x3c15054",
                leaf_keys=leaf_keys(image, helpers),
                calls=calls, keys=keys, helpers={k: image.extent(a) for k, a in helpers.items()},
                relocations=rels, unwind=tx["unwind"](elf, sym, image, f),
                target_hex=image.read(start, len(body)).hex()), body


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="evm", target="node115",
                  label=f"MessagePack HyperEvm serializer ({hex(r['start'])})",
                  start=r["start"], end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Full #115 FDE, tail jump, rustc 1.95.0 STT_FUNC, CFI and literals",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        windows.append(window)
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import register_census_delta
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    shard = ROOT / "research/byte-windows/fp-evm.json"
    doc, owner = [json.loads(p.read_bytes()) for p in (index, shard)]
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == 1, "registered entries")
    for row in rows:
        doc["windows"].remove(row)
        owner["windows"].append(row)
    for p, data in [(index, doc), (shard, owner)]:
        style = dict(indent=2) if p.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
        p.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


def census(image, source, test=False):
    records, bodies = [], bytearray()
    for start in SITES:
        row, body = measure(image, start, source, test)
        row["source_offset"] = len(bodies)
        records.append(row)
        bodies.extend(body)
    return dict(target_sha256=v.TARGET_SHA, records=records), bytes(bodies)


def controls(image, source):
    for old, new in [('header(s, 2)?', 'header(s, 3)?'), ('"NoEvmDb"', '"NoEvmDB"'),
                     ('[u64; 111]', '[u64; 112]'), ('header(s, 15)?','header(s, 14)?'),
                     ('latest(&v.latest, s)', 'latest(s, &v.latest)'), ('u8::from(s.named) == 1', 's.named')]:
        check(old in source, "control missing")
        try:
            mutant = source.replace(old, new)
            if new.startswith("latest("):
                mutant = mutant.replace("fn latest(p: &[u64; 111], s: &mut Writer)",
                                        "fn latest(s: &mut Writer, p: &[u64; 111])")
            measure(image, 0x434AF20, mutant)
        except ValueError as exc:
            check(str(exc) in ("text differs", "unexpected data mismatch") or
                  str(exc).startswith("length differs"), str(exc))
            print("reject", new, exc)
        else:
            raise ValueError("accepted " + new)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = v.Image(v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", v.TARGET_SHA)
    source = (HERE / "hyper.rs").read_text(encoding="utf-8")
    result, body = census(image, source, True)
    controls(image, source)
    check(census(image, source) == (result, body), "second build")
    for row in result["records"]:
        c = row["comparison"]
        print("Two builds", hex(row["start"]), hex(row["end"]), "via", row["site"],
              "raw equal", c["raw_equal_bytes"], "/", row["length"], "masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"], "literals", c["data_literals"])
        i = row["source_offset"]
        tx["controls"](image, row, body[i:i+row["length"]])
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx["sha"](data))
    if args.register:
        register()
