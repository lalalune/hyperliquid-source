"""Compare the REVM EXP handler and check its unresolved helper on Linux node #115."""
from compile_probe import HERE, host, CASES
from elftools.elf.elffile import ELFFile
import io
import struct
import argparse
import importlib.util
import json
from pathlib import Path

reader = host.CONTROL/"compare.py"
host.pinned(reader, "2fb06f58ef7635c27ac775f2aa51e56d925993a94dabee11d8791a73797dd6dd")
spec = importlib.util.spec_from_file_location("control", reader)
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
vt = control.vt
EXP = 10


def classify(name):
    if "revm_interpreter12instructions10arithmetic3exp17h" in name:
        return "exp"
    if "ruint3pow" in name and "12wrapping_pow17h" in name:
        return "wrapping_pow"


def caller(folder, meta, tag):
    objects = sorted(folder.glob("*.o"))
    assert list(CASES[tag]) == meta["variant"]
    assert {p.name:vt.digest(p.read_bytes()) for p in objects} == meta["objects"]
    table = folder/"table.merged"
    slots, _, markers = control.compiler(table, "41.0.0")
    functions = vt.objects(objects, classify)
    assert len(functions) == (1 if tag == "inline" else 2)
    record, code = next(x for x in functions if x[0]["family"] == "exp")
    assert slots[EXP] == (record["section"], code)
    assert record["section"] == ".text."+record["symbol"]
    assert [op for op, (s, _) in slots.items() if s == record["section"]] == [EXP]
    record.update(body_sha256=vt.digest(code), length=len(code))
    elf = ELFFile(io.BytesIO(table.read_bytes()))
    layout = struct.unpack("<10Q",elf.get_section_by_name(".rodata.LAYOUT").data())
    result = dict(methods={EXP:record}, markers=markers, layout=layout, table_sha256=vt.digest(table.read_bytes()))
    if tag != "inline":
        helper, body = next(x for x in functions if x[0]["family"] == "wrapping_pow")
        field, = record["relocations"]
        assert field["symbol"] in (helper["symbol"],helper["section"])
        assert field["width"] == 4 and field["addend"] == -4
        assert not helper["relocations"]
        assert record["object"] == helper["object"] and record["symbol"] != helper["symbol"]
        assert code[0xb3:0xb6] == b"\x48\x8b\x89"
        assert layout[6]+layout[3] == struct.unpack_from("<i",code,0xb6)[0]
        assert layout[6]+layout[3] == (0x270 if tag == "stock" else 0x250)
        helper.update(body_sha256=vt.digest(body), length=len(body))
        result["helper"] = helper
    return slots, result


def inspect(root):
    inputs = json.loads((root/"inputs.json").read_bytes())
    builds, variants = {}, {}
    for tag in CASES:
        variants[tag], builds[tag] = caller(root/tag, inputs[tag], tag)
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    tables = []
    for a in control.locate(target, variants["owned"]):
        refs, markers = control.trace(target,a)
        assert all(markers == row["markers"] for row in builds.values())
        sites = [target.rel[a+8*i] for i in range(256)]
        assert all(u in target.frames for u in sites)
        assert sites.count(sites[EXP]) == 1
        tables.append(dict(base=a, slots={EXP:sites[EXP]}, metadata=refs, locations=markers))
    print("Five 256-entry tables, 64 anchor bodies, four source positions each")
    start = tables[0]["slots"][EXP]
    bases = [t["base"] for t in tables if t["slots"][EXP] == start]
    assert start == 0x298f6a0 and bases == [0x6441210,0x6441f00]
    native = target.body(start)
    controls = []
    for tag, slots in variants.items():
        code = slots[EXP][1]
        item = dict(variant=tag, source_sha256=vt.digest(code), length=len(code))
        if len(code) == len(native):
            fields = vt.bare(builds[tag]["methods"][EXP]["relocations"])
            check = vt.compare(code,native,fields)
            item["comparison"] = check
            assert check["relocation_qualified"] == (tag in ("owned","borrowed"))
            if tag == "stock":
                assert check["non_relocation_difference_offsets"] == [0xb6]
            print(tag, "raw", check["raw_equal_bytes"], "of", len(native))
        else:
            assert tag == "inline" and len(code) == 979
            print(tag, "length control", len(code), "vs", len(native))
        controls.append(item)
    assert variants["owned"][EXP][1] == variants["borrowed"][EXP][1]
    code = variants["owned"][EXP][1]
    fields = vt.bare(builds["owned"]["methods"][EXP]["relocations"])
    assert fields == [dict(offset=274,width=4,kind=4,addend=-4)]
    assert code[273:278] == b"\xe8"+bytes(4)
    check = vt.compare(code,native,fields)
    assert check["raw_equal_bytes"] == 330 and len(code) == 333
    vt.negative_controls(code,native,fields)
    assert not vt.compare(code,target.read(target.text,start+1,len(code)),fields)["relocation_qualified"]
    for op in range(256):
        if op == EXP:
            continue
        for base in bases:
            other = target.body(target.rel[base+8*op])
            assert len(code) != len(other) or not vt.compare(code,other,fields)["relocation_qualified"]
    print("Rejected 329 literal mutations, one field omission, a shift and 510 wrong table roles")
    callee = control.field(native,start,274)
    helper = builds["owned"]["helper"]
    body = target.body(callee)
    assert (callee,len(body),helper["length"]) == (0x29fcfb0,655,705)
    edge = dict(offset=274,callee=callee,target_length=len(body),target_sha256=vt.digest(body),
                compiler_length=helper["length"],compiler_sha256=helper["body_sha256"])
    print("Observed helper at",hex(callee),"655 bytes. Current helper 705 bytes, no credit")
    row = dict(id="node115-tokio-revm-exp-298f6a0", opcode=EXP, role="exp", variant="owned",
               tables=bases,start=start,end=target.frames[start],source_offset=0,
               source_body_sha256=vt.digest(code),target_body_sha256=vt.digest(native),
               relocations=fields,comparison=check,observations=[edge])
    proof = dict(target_sha256=target.sha,tables=tables,records=[row],
                 controls=controls,bodies_sha256=vt.digest(code))
    return {"bodies.bin":code,"records.json":proof,"local.json":dict(inputs=inputs,builds=builds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir",type=Path,required=True)
    parser.add_argument("--output-dir",type=Path)
    parser.add_argument("--strict-local",action="store_true")
    args = parser.parse_args()
    for name, content in inspect(args.target_dir).items():
        if not isinstance(content,bytes):
            content = (json.dumps(content,sort_keys=True,separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = host.pinned(HERE/name,"a8993b509e476cf62f6ca272fd473922c387e8931df8633f50045fda9e970416")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name,vt.digest(content))


if __name__ == "__main__":
    main()
