"""#115 static Order payload framing. Rebuild with a separate grouping check."""
import argparse
import runpy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ITEMS / "RE-009-node115-abci-action-envelope"))
from measure import (Target, compare, imports, refs, require, sha, stable_symbols,
                     uw, HARNESS, OUT, RESERVE, GROW, RESUME)

base = runpy.run_path(str(ITEMS / "RE-009-node115-abci-order-framing/verify.py"))
SHA, ORDER, TABLE = base["SHA"], base["ORDER"], base["TABLE"]
EXTEND, CLEAN, SLOTS = base["EXTEND"], base["CLEAN"], base["SLOTS"]
LINKS, SYMS, extension = base["LINKS"], base["SYMS"], base["extension"]


def compile_probe(source, control=False):
    deps = OUT / "release/deps"
    jem, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        folder = Path(tmp)
        (folder / "main.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--emit=obj", "-O",
                        "-Coverflow-checks=yes", "-Ccodegen-units=3", "-Clto=thin",
                        "-Cllvm-args=-threads=2", "--crate-name=probe",
                        "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                        "main.rs"], cwd=tmp, check=True)
        objects = [uw.Object(p.read_bytes()) for p in sorted(folder.glob("probe.probe.*.rcgu.o"))]

        def take(token):
            (obj, name, sec, start, n), = [
                (u, s, i, pos, size) for u in objects for names, i, pos, size in u.functions()
                for s in names if token in s]
            code = obj.body(sec, start, n)[0]
            fields, symbols, table = [], [], []
            for at, rel in sorted(obj.relocations(sec).items()):
                if not start <= at < start+n:
                    continue
                kind, sym, add = rel
                fields.append(dict(offset=at-start, width=4, kind=kind, addend=add))
                symbols.append(obj.symbol(sym))
                if token == "7message17h" and kind == 2 and not control:
                    idx, base = obj.place(rel)
                    require(base == -4 and obj.section(idx) == bytes(16), "table extent")
                    for offset, item in sorted(obj.relocations(idx).items()):
                        section, target = obj.place(item)
                        require(section == sec and offset == 4*len(table), "table field")
                        table.append(target-offset-start)
            return code, dict(name=name, length=n, sha256=sha(code), relocations=fields,
                              symbols=symbols, table=table, frame=obj.frame(sec, start))

        tokens = ["7message17h"]
        if not control:
            tokens.extend(["16extend_desugared17h", "flatten..FlatMap", "do_reserve_and_handle", "11finish_grow"])
        return [take(token) for token in tokens]


def check_order(t, code, model):
    target = t.body(ORDER)
    require(len(code) == len(target) == 1021, "full extent")
    cmp = compare(code, target, model["relocations"])
    require(cmp["relocation_qualified"], "non-relocation byte mismatch")
    placed = bytearray(code)
    bad = bytes([code[0] ^ 1]) + code[1:]
    require(not compare(bad, target, model["relocations"])["relocation_qualified"], "opcode")
    edges = refs(t, ORDER, target)
    require(len(edges) == len(LINKS) and imports(t)[RESUME] == "_Unwind_Resume", "edges")
    require(all(t.relative[k] == v for k, v in SLOTS.items()), "GOT")
    for va in [base["DROP"], EXTEND, RESERVE]:
        require(va in t.fdes, "callee FDE")
    for field, symbol, dest in zip(model["relocations"], model["symbols"], LINKS, strict=True):
        pos = field["offset"]
        require(field["addend"] == -4 and field["kind"] == (9 if dest in SLOTS else
                2 if dest == TABLE else 4), "kind")
        require(SYMS[dest] in symbol and edges[pos][1] == dest and
                code[pos:pos+4] == bytes(4), "binding")
        struct.pack_into("<i", placed, pos, dest - ORDER - pos - 4)
        bad = bytearray(target)
        bad[pos] ^= 1
        require(refs(t, ORDER, bad)[pos][1] != dest, "changed destination")
    table = t.read(TABLE, 16)
    encoded = struct.pack("<4i", *(ORDER + off - TABLE for off in model["table"]))
    require(table == encoded, "table placement")
    for i in range(4):
        bad = bytearray(table)
        bad[4*i] ^= 1
        require(bad != encoded, "table control")
    require(placed == target, "placed Order")
    def moves(data):
        return [f"{i.mnemonic} {i.op_str}" for i in t.disassemble(0, data[0x1d7:0x1e5])]
    expected = ["mov rax, qword ptr [rsp + 0x18]", "mov word ptr [rax], 0x13d",
                "mov rsi, qword ptr [rsp]"]
    require(moves(target) == moves(code) == expected, "moves")
    print("Order +0x1d7", moves(code))
    frame = uw.Image(t.data).frame(ORDER)
    require(uw.differences(model["frame"], frame) == ["personality"], "unwind")
    peers = [va for va, f in t.fdes.items() if f["end"]-va == len(code)]
    distances = {hex(va):len(compare(code, t.body(va), model["relocations"])
                              ["non_relocation_difference_offsets"]) for va in peers}
    require([k for k,v in distances.items() if v == 0] == [hex(ORDER)], "ambiguous")
    print("Order", len(code), "raw", cmp["raw_equal_bytes"], "outside RELA",
          cmp["equal_non_relocation_bytes"], "/", cmp["non_relocation_bytes"],
          "qualified and placed. Same-size FDEs", len(peers))
    print("16 operands, four table entries and their mutations checked. Unwind gap: personality")
    return dict(comparison=cmp, frame=frame, target_moves=moves(target), source_moves=moves(code),
                destinations=list(map(hex, LINKS)), slots={hex(k):hex(v) for k,v in SLOTS.items()},
                table=table.hex(), distances=distances)


def main(write):
    t = Target()
    require(sha(t.data) == SHA and t.relative[0x64e8f90] == ORDER, "target")
    call = refs(t, 0x36c5720, t.body(0x36c5720))
    require([(i.address, d) for i,d in call.values() if d == 0x64e8f90] ==
            [(0x36c5953, 0x64e8f90)], "Order caller")
    print(SHA)
    subprocess.run(["cargo","+1.95.0","build","--locked","--release","--offline","-p","probe",
                    "--manifest-path",HARNESS/"Cargo.toml","--target-dir",OUT,"-j3"],check=True)
    src = (HERE / "probe.rs").read_text()
    models = compile_probe(src)
    require(models == compile_probe(src), "two builds")
    doc = dict(target_sha256=SHA, source_sha256=sha(src.encode()), models=[], controls=[],
               order=check_order(t, *models[0]), caller=t.read(0x36c5953,6).hex(),
               lock_sha256=sha((HARNESS/"Cargo.lock").read_bytes()))
    extension(t, models)
    raw = bytearray()
    for va, (code, model) in zip([ORDER, EXTEND, CLEAN, RESERVE, GROW], models, strict=True):
        target = t.body(va)
        model.update(va=hex(va), fde=t.fdes[va], target_sha256=sha(target), offset=len(raw))
        if va != ORDER:
            cmp = compare(code, target, model["relocations"])
            require(cmp["relocation_qualified"], "helper")
            model["comparison"] = cmp
            print(hex(va), "qualified", cmp["non_relocation_bytes"])
        doc["models"].append(model)
        raw.extend(code)
    doc["records"] = [
        dict(start=va, end=t.fdes[va]["end"], target_body_sha256=model["target_sha256"],
             source_body_sha256=model["sha256"])
        for va, model in zip((ORDER, RESERVE, GROW), (doc["models"][i] for i in (0, 3, 4)), strict=True)
    ]
    prior = (ITEMS / "RE-009-node115-abci-order-framing/probe.rs").read_text()
    for before, after in [("", "combined validation"), ("n <= 100_000_000","n < 100_000_000"),
                          ("b.fee.to_be_bytes", "b.fee.to_le_bytes"),
                          ("TooMany = 317", "TooMany = 318"), ("checked_add(3)", "checked_add(4)")]:
        source = prior if not before else src.replace(before, after)
        require(not before or source != src, "missing mutation")
        (code, model), = compile_probe(source, control=True)
        require(code != models[0][0], "mutation ineffective")
        if len(code) == len(t.body(ORDER)):
            model["comparison"] = compare(code, t.body(ORDER), model["relocations"])
            if not before:
                print("combined validation differences",
                      len(model["comparison"]["non_relocation_difference_offsets"]))
            require(not model["comparison"]["relocation_qualified"], "negative control")
        model.update(change=after, offset=len(raw))
        doc["controls"].append(model)
        raw.extend(code)
        print(after, len(code), sha(code))
    for name, data in [("bodies.bin", bytes(raw)),
                       ("census.json", (json.dumps(doc,indent=2,default=bytes.hex)+"\n").encode())]:
        path = HERE / name
        if write:
            path.write_bytes(data)
        saved = path.read_bytes()
        require(data == saved or (name.endswith(".json") and
                stable_symbols(saved) == stable_symbols(data)), name)
        print(name, sha(saved))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
