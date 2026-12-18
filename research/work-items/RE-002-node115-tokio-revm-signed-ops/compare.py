"""Independent REVM signed operations and shifts for Linux x86-64 #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from build import CONTROL, HERE, SHA, pinned

if not __debug__:
    raise RuntimeError("Run without -O")

path = CONTROL/"compare.py"
pinned(path, "2fb06f58ef7635c27ac775f2aa51e56d925993a94dabee11d8791a73797dd6dd")
spec = importlib.util.spec_from_file_location("revm_control", path)
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
vt = control.vt
ROLES = {11:"signextend", 18:"slt", 19:"sgt", 27:"shl", 28:"shr", 29:"sar"}
SIZES = {
    "1.18.0": [327, 244, 244, 284, 330, 555],
    "1.20.0": [371, 240, 240, 312, 305, 535],
    "1.21.1": [350, 220, 235, 225, 220, 244],
}
SOURCE = "instructions/arithmetic.rs"


def classify(name):
    for i, role in ROLES.items():
        module = "10arithmetic" if i == 11 else "7bitwise"
        if f"revm_interpreter12instructions{module}{len(role)}{role}17h" in name:
            return role


def compiler_location(path, section):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    sections = dict(enumerate(elf.iter_sections()))
    def read(rel, r):
        sym = sections[rel["sh_link"]].get_symbol(r["r_info_sym"])
        return sections[sym["st_shndx"]], sym["st_value"] + r["r_addend"]

    rel = elf.get_section_by_name(".rela"+section)
    first, second = rel.iter_relocations()
    assert (first["r_info_type"], second["r_info_type"]) == (2, 9)
    record, offset = read(rel, first)
    assert record["sh_size"] == 24 and offset == -4 and record.name.startswith(".data.rel.ro.")
    n, line, col = struct.unpack("<QII", record.data()[8:])
    meta = elf.get_section_by_name(".rela"+record.name)
    r, = meta.iter_relocations()
    assert r["r_offset"] == 0 and r["r_info_type"] == 1
    text, k = read(meta, r)
    assert k >= 0 and k+n <= text["sh_size"]
    assert text.data()[k:k+n].endswith(f"revm-interpreter-41.0.0/src/{SOURCE}".encode())
    return [line, col]


def native_location(target, start):
    code = target.body(start)
    assert code[-13:-10] == bytes.fromhex("488d3d") and code[-6:-4] == bytes.fromhex("ff15")
    record = control.field(code, start, len(code)-10)
    n, line, col = struct.unpack("<QII", target.read(target.dr, record+8, 16))
    assert target.read(target.ro, target.rel[record], n).endswith(f"z_vendor/revm-interpreter/src/{SOURCE}".encode())
    slot = control.field(code, start, len(code)-4)
    assert target.rel[slot] in target.frames
    return dict(record=record, source=SOURCE, position=[line,col], panic_slot=slot, callee=target.rel[slot])


def objects(root, host, slots):
    paths = sorted((root/host).glob("*.o"))
    assert len(paths) == (1 if host == "owned" else 16)
    rows = vt.objects(paths, classify)
    assert len(rows) == len(ROLES)
    result = {}
    for i, role in ROLES.items():
        (method, code), = [(m,b) for m,b in rows if m["family"] == role]
        name, body = slots[i]
        assert code == body and name == method["section"] == ".text."+method["symbol"]
        assert [j for j,(n,_) in slots.items() if n == name] == [i]
        method["body_sha256"] = vt.digest(code)
        fields = method["relocations"]
        if i == 11:
            assert [r["offset"] for r in fields] == [len(code)-10,len(code)-4]
            assert "panic_const_mul_overflow" in fields[1]["symbol"]
            method["position"] = compiler_location(root/host/method["object"], name)
            assert method["position"] == [131,26]
        else:
            assert not fields
        result[i] = method
    return result


def inspect(root):
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    local = dict(libraries=json.loads((root/"inputs.json").read_bytes()), builds={})
    alternates, groups, tables, variants = {}, {}, [], {}
    for version in ("1.18.0", "1.21.1"):
        path = root/version/"owned.o"
        slots, _, tags = control.compiler(path, "41.0.0")
        sizes = [len(slots[i][1]) for i in ROLES]
        assert sizes == SIZES[version]
        assert all(classify(slots[i][0]) == role for i,role in ROLES.items())
        alternates[version] = dict(sizes=sizes, digests=[vt.digest(slots[i][1]) for i in ROLES], tags=tags)
        local["builds"][version] = dict(object_sha256=vt.digest(path.read_bytes()))
        print(version, "control sizes", *sizes)
    for host in control.VARIANTS:
        path = root/f"{host}.o"
        slots, _, tags = control.compiler(path, "41.0.0")
        methods = objects(root, host, slots)
        local["builds"][host] = dict(methods=methods, table_sha256=vt.digest(path.read_bytes()))
        assert all(tags == a["tags"] for a in alternates.values())
        assert [len(slots[i][1]) for i in ROLES] == [n-(0 if host=="owned" else 3) for n in SIZES["1.20.0"]]
        bases = control.locate(target, slots)
        variants[host] = slots
        if host != "owned":
            continue
        for a in bases:
            refs, locations = control.trace(target, a)
            assert tags == locations
            sites = [target.rel[a+8*i] for i in range(256)]
            assert all(u in target.frames for u in sites)
            chosen = tuple(sites[i] for i in ROLES)
            assert all([j for j,v in enumerate(sites) if v==u] == [i] for i,u in zip(ROLES,chosen))
            groups.setdefault(chosen, []).append(a)
            tables.append(dict(base=a, metadata=refs, locations=locations, slots=dict(zip(ROLES,chosen))))
    assert [len(g) for g in groups.values()] == [2,2,1]
    assert all(variants["borrowed"][i][1] == variants["boxed"][i][1] for i in ROLES)
    print("Five dispatch tables, 64 distinct anchors each, four independent source locations each")
    rows, packed, names = [], bytearray(), set()
    for (addresses, bases), host in zip(groups.items(), control.VARIANTS, strict=True):
        for (i,role), start in zip(ROLES.items(), addresses, strict=True):
            method = local["builds"][host]["methods"][i]
            assert method["symbol"] not in names
            names.add(method["symbol"])
            code = variants[host][i][1]
            native = target.body(start)
            fields = vt.bare(method["relocations"])
            check = vt.compare(code, native, fields)
            assert check["relocation_qualified"] and check["raw_equal"] == (i != 11)
            assert check["raw_equal_bytes"] == len(code)-4*len(fields)
            assert all(len(native) != d["sizes"][list(ROLES).index(i)] for d in alternates.values())
            for j in ROLES:
                if j != i:
                    other = variants[host][j][1]
                    assert len(other) != len(native) or not vt.compare(other, native, fields)["relocation_qualified"]
            assert not vt.compare(code, target.read(target.text, start+1, len(code)), fields)["relocation_qualified"]
            vt.negative_controls(code, native, fields)
            record = dict(id=f"node115-tokio-revm-signed-ops-{start:x}", role=role, opcode=i, start=start,
                          end=target.frames[start], variant=host, tables=bases, source_offset=len(packed),
                          source_body_sha256=vt.digest(code), target_body_sha256=vt.digest(native),
                          comparison=check, relocations=fields)
            if i == 11:
                loc = native_location(target, start)
                assert loc["position"] == method["position"]
                record["observation"] = loc
            rows.append(record)
            packed.extend(code)
            print(hex(start), role, host, check["raw_equal_bytes"], "of", len(code), len(fields), "fields")
    obs = [r["observation"] for r in rows if "observation" in r]
    assert len(obs) == 3 and len({d["record"] for d in obs}) == 3
    assert {(d["panic_slot"],d["callee"]) for d in obs} == {(0x64df870,0x1681dc0)}
    assert len(names) == len({r["start"] for r in rows}) == len(rows) == 18
    assert len(packed) == 5973 and sum(r["comparison"]["raw_equal_bytes"] for r in rows) == 5949
    print("Rejected 5949 literal mutations, 6 field omissions, 90 wrong roles and 18 one-byte shifts")
    print("15 direct exact FDEs, 4866 bytes. Three unplaced, 1083 of 1107 raw. No host or release claim")
    proof = dict(target_sha256=target.sha, archive_sha256=SHA, controls=alternates,
                 tables=tables, records=rows, bodies_sha256=vt.digest(packed))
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
            original = pinned(HERE/name, "e5cf921a9fd6619f4c1de4878717cf560ea1da6c7374a66cba4154df92752bbf")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name, vt.digest(content))


if __name__ == "__main__":
    main()
