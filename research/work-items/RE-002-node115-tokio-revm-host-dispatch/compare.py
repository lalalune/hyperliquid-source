"""REVM RETURN and SELFBALANCE compiler comparisons for Linux x86-64 #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from build import CONTROL, HERE, SHA, VARIANTS, pinned

if not __debug__:
    raise RuntimeError("Run without -O")

path = CONTROL/"compare.py"
pinned(path, "2fb06f58ef7635c27ac775f2aa51e56d925993a94dabee11d8791a73797dd6dd")
spec = importlib.util.spec_from_file_location("revm_control", path)
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
vt = control.vt
RET, REVERT, BALANCE = 0xf3, 0xfd, 0x47
ROLES = {RET:"ret", REVERT:"revert", BALANCE:"selfbalance"}
WITNESS = {0x32:"origin", 0x3a:"gasprice", 0x46:"chainid"}
TAGS = ("cache", "owned", "borrowed")
SITES = {
    RET: [0x2999560, 0x4335960, 0x546c1b0],
    REVERT: [0x29996d0, 0x4335ad0, 0x546c310],
    BALANCE: [0x2990f10, 0x2990e40, 0x432ed00, 0x4f026b0],
}


def classify(name):
    for i, role in ROLES.items():
        module = "4host" if i == BALANCE else "7control"
        if f"revm_interpreter12instructions{module}{len(role)}{role}17h" in name:
            return role


def probe(path):
    raw = path.read_bytes()
    slots, _, locations = control.compiler(path, "41.0.0")
    elf = ELFFile(io.BytesIO(raw))
    layout = struct.unpack("<10Q", elf.get_section_by_name(".rodata.LAYOUT").data())
    block, tx, cfg, gas, tx_off, block_off, cfg_off, local_off, journal, chain = layout
    assert (block,tx,gas,tx_off,block_off,chain) == (224,288,80,224,0,88)
    assert journal == cfg_off+cfg
    methods = {}
    found = vt.objects([path], classify)
    assert len(found) == 3
    for i, role in ROLES.items():
        name, body = slots[i]
        (method, code), = [(m,b) for m,b in found if m["family"] == role]
        assert code == body and name == method["section"] == ".text."+method["symbol"]
        assert [j for j,(n,_) in slots.items() if n == name] == [i]
        field, = method["relocations"]
        assert field["width"] == 4 and field["addend"] == -4
        p = field["offset"]
        callee = field["symbol"]
        if i == BALANCE:
            assert "25load_account_mut_optional17h" in callee
            assert field["kind"] == 9 and code[p-2:p] == b"\xff\x15"
            if len(code) == 199:
                assert p == 72 and struct.unpack_from("<I", code, 48)[0] == journal
        else:
            assert "12return_inner17h" in callee and field["kind"] == 4
            assert p == (13 if i == RET else 22) and code[p-1] == 0xe9
            assert struct.unpack_from("<I", code, p-10)[0] == cfg_off+gas
        helper = elf.get_section_by_name(".text."+callee.removeprefix(".text.")).data()
        method.update(helper_length=len(helper), helper_sha256=vt.digest(helper), body_sha256=vt.digest(code))
        methods[i] = method
    assert methods[RET]["relocations"][0]["symbol"] == methods[REVERT]["relocations"][0]["symbol"]
    for i, method in WITNESS.items():
        assert method in slots[i][0] and not elf.get_section_by_name(".rela"+slots[i][0])
    facts = dict(layout=layout, gas_offset=gas+cfg_off, chain_offset=chain+cfg_off, journal_offset=journal)
    return slots, locations, facts, dict(methods=methods, table_sha256=vt.digest(raw))


def observed(target, start, i, method):
    native = target.body(start)
    field, = method["relocations"]
    addr = control.field(native, start, field["offset"])
    callee = target.rel[addr] if i == BALANCE else addr
    code = target.body(callee)
    assert len(code) != method["helper_length"]
    desc = dict(callee=callee, target_length=len(code), target_sha256=vt.digest(code),
                compiler_length=method["helper_length"])
    if i == BALANCE:
        desc["slot"] = addr
        assert (method["helper_length"],len(code)) in ((1477,1546),(1477,1696))
    else:
        assert (method["helper_length"],len(code)) in ((565,1057),(565,1058))
    return desc


def inspect(root):
    local = dict(libraries=json.loads((root/"inputs.json").read_bytes()), builds={})
    variants, layouts, locations = {}, {}, {}
    for host in VARIANTS:
        slots, tags, layout, details = probe(root/f"{host}.o")
        local["builds"][host] = details
        layouts[host], variants[host], locations[host] = layout, slots, tags
        print(host, "gas", hex(layout["gas_offset"]), "journal", hex(layout["journal_offset"]))
    assert len({m["table_sha256"] for m in local["builds"].values()}) == len(VARIANTS)
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    bases = control.locate(target, variants["owned"])
    groups, tables = {}, []
    for a in bases:
        refs, tags = control.trace(target, a)
        assert all(v == tags for v in locations.values())
        sites = [target.rel[a+8*i] for i in range(256)]
        assert all(u in target.frames for u in sites)
        picked = {i:sites[i] for i in ROLES|WITNESS}
        assert all([j for j,v in enumerate(sites) if v == u] == [i] for i,u in picked.items())
        for host in TAGS:
            assert all(variants[host][i][1] == target.body(sites[i]) for i in WITNESS)
        groups.setdefault((sites[RET],sites[REVERT]), []).append(a)
        tables.append(dict(base=a, slots=picked, metadata=refs, locations=tags))
    assert [len(g) for g in groups.values()] == [2,2,1]
    for i in ROLES:
        assert list(dict.fromkeys(t["slots"][i] for t in tables)) == SITES[i]
    print("Five tables each with 64 anchors, four source positions and three complete host opcodes")
    rows, packed, names, controls, reference = [], bytearray(), set(), {}, []
    for host in VARIANTS:
        controls[host] = {}
        for i, starts in SITES.items():
            code = variants[host][i][1]
            method = local["builds"][host]["methods"][i]
            native = target.body(starts[-1])
            fact = dict(source_length=len(code), source_sha256=vt.digest(code), target_start=starts[-1])
            if len(code) == len(native):
                diff = vt.compare(code, native, vt.bare(method["relocations"]))
                expected = []
                if i == BALANCE and host in ("inline","unlimited","dev"):
                    expected = [48,55]
                elif i != BALANCE and host == "inline":
                    expected = [3 if i == RET else 12]
                assert diff["non_relocation_difference_offsets"] == expected, (host,i,diff)
                fact["comparison"] = diff
            else:
                assert i == BALANCE and host == "cache" and len(code) == 196 and len(native) == 199
                fact["target_length"] = len(native)
            controls[host][i] = fact
    for i, starts in SITES.items():
        for start in starts:
            index = starts.index(start)
            support = i == REVERT or (i == BALANCE and index < 2)
            host = TAGS[index] if i != BALANCE else ("owned" if index != 3 else "borrowed")
            method = local["builds"][host]["methods"][i]
            code = variants[host][i][1]
            native = target.body(start)
            fields = vt.bare(method["relocations"])
            check = vt.compare(code, native, fields)
            assert check["relocation_qualified"] and not check["raw_equal"]
            assert check["raw_equal_bytes"] == len(code)-4
            item = dict(opcode=i, role=ROLES[i], start=start, end=target.frames[start], variant=host,
                        tables=[t["base"] for t in tables if t["slots"][i] == start],
                        source_body_sha256=vt.digest(code), target_body_sha256=vt.digest(native),
                        comparison=check, observation=observed(target, start, i, method))
            assert item["tables"]
            if support:
                suffix = "revm-lazy" if i == REVERT else "i3929-hse"
                item["existing_id"] = f"node115-{suffix}-{start:x}"
                reference.append(item)
                continue
            assert method["symbol"] not in names
            names.add(method["symbol"])
            assert all(len(variants[host][j][1]) != len(code) for j in ROLES if j != i)
            assert not vt.compare(code, target.read(target.text, start+1, len(code)), fields)["relocation_qualified"]
            vt.negative_controls(code, native, fields)
            item.update(id=f"node115-tokio-revm-host-dispatch-{start:x}", source_offset=len(packed), relocations=fields)
            rows.append(item)
            packed.extend(code)
            print(hex(start), ROLES[i], host, check["raw_equal_bytes"], "of", len(code), "one unresolved field")
    for r, control_row in zip(rows[:3], reference[:3], strict=True):
        assert r["tables"] == control_row["tables"] and r["observation"] == control_row["observation"]
    assert len(names) == len(rows) == len(reference) == 5
    assert len(packed) == 449 and sum(r["comparison"]["raw_equal_bytes"] for r in rows) == 429
    print("Rejected 429 literal mutations, five field omissions, ten wrong roles and five one-byte shifts")
    print("Five unplaced functions, 429/449 raw. All observed helpers differ in length. No helper credit")
    proof = dict(target_sha256=target.sha, archive_sha256=SHA, tables=tables, records=rows,
                 controls=controls, layouts=layouts, reference_only=reference, bodies_sha256=vt.digest(packed))
    return {"bodies.bin":bytes(packed), "records.json":proof, "local.json":local}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    for name, content in inspect(args.target_dir).items():
        if not isinstance(content, bytes):
            content = (json.dumps(content, sort_keys=True, separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = pinned(HERE/name, "b7793aaa3cf1fe4830f29dc2131686b3bfad3e41dcfe16fb1030866eb97d4d3c")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name, vt.digest(content))


if __name__ == "__main__":
    main()
