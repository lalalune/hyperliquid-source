"""Compare the REVM MULMOD handler and check its unresolved helper on Linux node #115."""
from compile_probe import HERE, build
import argparse
import importlib.util
import json
from pathlib import Path

host = build.host
reader = host.CONTROL/"compare.py"
host.pinned(reader, "2fb06f58ef7635c27ac775f2aa51e56d925993a94dabee11d8791a73797dd6dd")
spec = importlib.util.spec_from_file_location("control", reader)
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
vt = control.vt
MULMOD = 9


def classify(name):
    if "revm_interpreter12instructions10arithmetic6mulmod17h" in name:
        return "mulmod"
    if "ruint7modular" in name and "14mul_mod_by_ref17h" in name:
        return "mul_mod_by_ref"


def caller(folder, meta, tag):
    objects = sorted(folder.glob("*.o"))
    assert list(build.CASES[tag]) == meta["variant"]
    assert {p.name:vt.digest(p.read_bytes()) for p in objects} == meta["objects"]
    table = folder/"table.merged"
    slots, _, markers = control.compiler(table, "41.0.0")
    functions = vt.objects(objects, classify)
    assert len(functions) == 2
    record, code = next(x for x in functions if x[0]["family"] == "mulmod")
    helper, body = next(x for x in functions if x[0]["family"] == "mul_mod_by_ref")
    assert slots[MULMOD] == (record["section"], code)
    assert record["section"] == ".text."+record["symbol"]
    assert [op for op, (s, _) in slots.items() if s == record["section"]] == [MULMOD]
    field, = record["relocations"]
    assert field["symbol"] == helper["symbol"]
    assert field["width"] == 4 and field["addend"] == -4
    assert (record["object"], record["symbol"]) != (helper["object"], helper["symbol"])
    record.update(body_sha256=vt.digest(code), length=len(code))
    helper.update(body_sha256=vt.digest(body), length=len(body))
    return slots, dict(methods={MULMOD:record}, helper=helper, markers=markers,
                       table_sha256=vt.digest(table.read_bytes()))


def prior_helper(target, callee, prior):
    info = json.loads(host.pinned(prior/"census.json", "aecc5bfff64989c19eb86b66d6f94903f5055519b4837428310e29b59f324d50"))
    bodies = host.pinned(prior/"bodies.bin", "af1bf7f2bedd076218a1d0fc5f0906d4e0660d8d60a67b5caed9ca5e1cecb51e")
    assert info["target_sha256"] == target.sha and info["bodies_sha256"] == vt.digest(bodies)
    item, = [r for r in info["records"] if r["start"] == callee]
    assert item["id"] == "node115-i3929-ruintmod-43bfc80" and classify(item["source_symbol"]) == "mul_mod_by_ref"
    assert item["end"] == target.frames[callee]
    native = target.body(callee)
    offset = item["source_offset"]
    body = bodies[offset:offset+item["bytes"]]
    assert vt.digest(native) == item["target_body_sha256"] and vt.digest(body) == item["source_body_sha256"]
    check = vt.compare(body,native,item["relocations"])
    assert check["relocation_qualified"] and check["raw_equal_bytes"] == item["raw_equal_bytes"] == 8767
    return dict(id=item["id"], length=len(native), raw_equal_bytes=item["raw_equal_bytes"],
                source_sha256=vt.digest(body), target_sha256=vt.digest(native))


def inspect(root, prior):
    inputs = json.loads((root/"inputs.json").read_bytes())
    builds, variants = {}, {}
    for tag in build.CASES:
        variants[tag], builds[tag] = caller(root/tag, inputs[tag], tag)
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    tables = []
    for a in control.locate(target, variants["two"]):
        refs, markers = control.trace(target,a)
        assert all(markers == row["markers"] for row in builds.values())
        sites = [target.rel[a+8*i] for i in range(256)]
        assert all(u in target.frames for u in sites)
        assert sites.count(sites[MULMOD]) == 1
        tables.append(dict(base=a, slots={MULMOD:sites[MULMOD]}, metadata=refs, locations=markers))
    print("Five 256-entry tables, 64 anchor bodies, four source positions each")
    start = tables[2]["slots"][MULMOD]
    bases = [t["base"] for t in tables if t["slots"][MULMOD] == start]
    assert start == 0x432d730 and bases == [0x6485ef8,0x6486c60]
    native = target.body(start)
    controls = []
    for tag, slots in variants.items():
        code = slots[MULMOD][1]
        item = dict(variant=tag, source_sha256=vt.digest(code), length=len(code))
        if len(code) == len(native):
            fields = vt.bare(builds[tag]["methods"][MULMOD]["relocations"])
            check = vt.compare(code,native,fields)
            item["comparison"] = check
            assert check["relocation_qualified"] == (tag in ("two","three"))
            print(tag, "raw", check["raw_equal_bytes"], "of", len(native))
        else:
            assert tag == "full" and len(code) == 187
            print(tag, "length control", len(code), "vs", len(native))
        controls.append(item)
    assert variants["two"][MULMOD][1] == variants["three"][MULMOD][1]
    code = variants["two"][MULMOD][1]
    fields = vt.bare(builds["two"]["methods"][MULMOD]["relocations"])
    assert fields == [dict(offset=123,width=4,kind=9,addend=-4)]
    assert code[121:127] == b"\xff\x15"+bytes(4)
    check = vt.compare(code,native,fields)
    assert check["raw_equal_bytes"] == 164 and len(code) == 168
    vt.negative_controls(code,native,fields)
    assert not vt.compare(code,target.read(target.text,start+1,len(code)),fields)["relocation_qualified"]
    for op in range(256):
        if op == MULMOD:
            continue
        for base in bases:
            other = target.body(target.rel[base+8*op])
            assert len(code) != len(other) or not vt.compare(code,other,fields)["relocation_qualified"]
    print("Rejected 164 literal mutations, one field omission, a shift and 510 wrong table roles")
    slot = control.field(native, start, 123)
    callee = target.rel[slot]
    previous = prior_helper(target,callee,prior)
    helper = builds["two"]["helper"]
    assert (slot,callee,previous["length"],helper["length"]) == (0x64e6dd8,0x43bfc80,8909,9089)
    edge = dict(offset=123,slot=slot,callee=callee,prior=previous,compiler_length=helper["length"],
                compiler_sha256=helper["body_sha256"])
    print("Prior helper at",hex(callee),"8767/8909 raw. Current helper 9089 bytes, no credit")
    row = dict(id="node115-tokio-revm-mulmod-432d730", opcode=MULMOD, role="mulmod", variant="two",
               tables=bases,start=start,end=target.frames[start],source_offset=0,
               source_body_sha256=vt.digest(code),target_body_sha256=vt.digest(native),
               relocations=fields,comparison=check,observations=[edge])
    proof = dict(target_sha256=target.sha,archive_sha256=host.SHA,tables=tables,records=[row],
                 controls=controls,bodies_sha256=vt.digest(code))
    return {"bodies.bin":code,"records.json":proof,"local.json":dict(inputs=inputs,builds=builds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir",type=Path,required=True)
    parser.add_argument("--prior-dir",type=Path,default=host.ITEMS/"RE-002-i3929-ruint-modular-division")
    parser.add_argument("--output-dir",type=Path)
    parser.add_argument("--strict-local",action="store_true")
    args = parser.parse_args()
    for name, content in inspect(args.target_dir,args.prior_dir).items():
        if not isinstance(content,bytes):
            content = (json.dumps(content,sort_keys=True,separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = host.pinned(HERE/name,"380822e2f52c8fce42bcfe0c9df01279ee15d7372f71fa46469eb3c90b0eadce")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name,vt.digest(content))


if __name__ == "__main__":
    main()
