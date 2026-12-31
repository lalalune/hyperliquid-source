"""Bind every #115 Eip712::encode_eip712 action instantiation and its inputs."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from samples import HERE, PRIOR, ROOT, IDS, model, require, driver, inputs, replay
from check import (ELFFile, BytesIO, LOCKED, DEPS, RUST, compare, destination, linked_symbol,
                   place, read, relocs, sha, span, edges)

from joint import prior_bodies, typed, validate

SYMBOL = "_ZN11ethers_core5types11transaction6eip7126Eip71213encode_eip71217h"
GOT = {
    "_rjem_malloc": (0x64df480, 0x6355830),
    "EIP712Domain9separator": (0x64e2178, 0x169e950),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "Hasher$GT$6update": (0x64e0148, 0x5cda910),
    "Hasher$GT$8finalize": (0x64e0150, 0x5cdad40),
    "12handle_error": (0x64df498, 0x141e264),
    "memcpy": (0x64df508, None),
}
DIRECT = {"6concat17h": 0x44e5db0, "_Unwind_Resume": 0x63f0a50,
          "drop_in_place$LT$ethers_core..types..transaction..eip712..EIP712Domain": 0x44e3fe0}


def compiled(path):
    obj, = [data for file in path.glob("e712drv.e712drv.*.rcgu.o")
            if (".text."+SYMBOL).encode() in (data := file.read_bytes())]
    return obj, (path/"e712drv").read_bytes(), (path/"hashes.txt").read_bytes(), typed(path)


def build(source, types):
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        (path/"driver.rs").write_text(source)
        (path/"typed.rs").write_text(types)
        env = dict(os.environ, CARGO_TARGET_DIR=str(DEPS), DRIVER_SRC=str(path/"driver.rs"),
                   TYPED_SRC=str(path/"typed.rs"), CARGO_NET_OFFLINE="true")
        subprocess.run(["bash", str(PRIOR/"build.sh"), str(path/"build")], cwd=ROOT,
                       stdout=subprocess.DEVNULL, env=env, check=True)
        return compiled(path/"build/1"), compiled(path/"build/2")


def bindings(img, elf, section, row, linked, name):
    fields = []
    linked_va, executed = linked_symbol(linked, name, "STT_FUNC")
    for off, kind, sym, local, addend in relocs(elf, section):
        callee = None
        if kind == 2:
            if local is None:
                addr, data = linked_symbol(linked, sym, "STT_OBJECT")
                require(destination(executed, linked_va, off) == addr+addend+4, "linked domain name")
                require(data == model.DOMAIN_NAME and addend in (6, -4), "name")
                dest = 0x7d2fe5
            else:
                data, dest = local.data(), 0x7d06a1
                require(data == b"\x19\x01" and addend == -4, "prefix")
            require(read(img, dest, len(data)) == data, "target data")
        else:
            require(addend == -4, "call addend")
            if kind == 4:
                dest, = [value for part, value in DIRECT.items() if part in sym]
            else:
                require(kind == 9, "GOTPCREL")
                if "11struct_hash17h" in sym:
                    require(f"typed..A{row['builder']:x}$" in sym, "struct type")
                    dest, callee = row["slot"], row["struct_hash"]
                else:
                    (dest, callee), = [value for part, value in GOT.items() if part in sym]
                if callee is not None:
                    require(img.relative()[dest] == callee, "relative target")
        fields.append(dict(offset=off, kind=kind, width=4, symbol=sym, addend=addend,
                           destination=dest, got_callee=callee))
    require(len(fields) == 21 and sum(f["destination"] == row["slot"] for f in fields) == 1,
            "wrapper edges")
    return fields, executed


def measure(img, row, elf, symbol, section, linked, repeat):
    start = row["start"]
    name = symbol.name
    body, target = section.data(), span(img, start)
    require(symbol["st_value"] == 0 and symbol["st_size"] == len(body) == len(target) and
            section.name == ".text."+name, "complete function")
    fields, executed = bindings(img, elf, section, row, linked, name)
    result = compare(body, target, fields)
    require(result["relocation_qualified"] and place(body, start, fields) == target, "placement")
    require(executed == linked_symbol(repeat, name, "STT_FUNC")[1] and
            compare(body, executed, fields)["relocation_qualified"], "linked functions")
    table = elf.get_section_by_name(".gcc_except_table."+name).data()
    require(len(table) == 52 and table == read(img, row["lsda"], 52), "exception table")
    for j, f in enumerate(fields):
        wrong = fields.copy()
        wrong[j] = dict(f, destination=f["destination"]+1)
        require(place(body, start, wrong) != target, "shifted reference")
    masked = {f["offset"]+j for f in fields for j in range(4)}
    for j in set(range(len(body))) - masked:
        bad = bytearray(body)
        bad[j] ^= 1
        require(not compare(bad, target, fields)["relocation_qualified"], "changed instruction")
    try:
        compare(body[:-1], target, fields)
    except ValueError:
        pass
    else:
        raise ValueError("accepted truncation")
    row.update(symbol=name, end=start+len(body), lsda_hex=table.hex(), target_hex=target.hex(),
               target_body_sha256=sha(target), source_body_sha256=sha(body), relocations=fields,
               comparison=result)
    return body


def run():
    compiler = subprocess.check_output(RUST[:2]+["-vV"], text=True)
    require("release: 1.95.0" in compiler and "LLVM version: 22.1.2" in compiler and
            "host: x86_64-unknown-linux-gnu" in compiler, "compiler")
    print(compiler.strip())
    img = model.load_image()
    print("Linux x86-64 #115", model.SHA256)
    rows = inputs(img)
    expected = replay(img, rows)
    source = driver()
    # Consume the clone through the published Tokenizable trait. Test whether
    # the alternative to the local bytes_token helper preserves both methods.
    text = (PRIOR/"typed.rs").read_text()
    old = "Token::Bytes(self.data.clone().to_vec())"
    require(text.count(old) == 2, "SendToEvmWithData pair")
    types = text.replace(old, "ethers_core::abi::Tokenizable::into_token(self.data.clone())")
    (obj, exe, data, methods), (obj2, exe2, data2, methods2) = build(source, types)
    require(methods == methods2, "repeat type builders and struct hashes")
    require(obj == obj2 and data == data2 == expected, "repeat builds or digest replay")
    print("Two matching objects and 320 matching Rust, static and reference digests", sha(data))
    elf, linked, repeat = [ELFFile(BytesIO(buf)) for buf in (obj, exe, exe2)]
    edges(img)  # Verify the shared memcpy and _Unwind_Resume imports.
    helpers = {a: sha(span(img, a)) for a in (0x44e5db0, 0x44e3fe0)}
    for slot, target in GOT.values():
        if target is not None:
            helpers[target] = sha(span(img, target))
    prior = json.loads((HERE.parent/"RE-010-i3912-payload-recovery/records.json").read_bytes())
    require(prior["target_sha256"] == model.SHA256, "parent digest")
    multi = {r["wrapper"]: r["wrapper_sha256"] for r in prior["records"]}
    previous = prior_bodies(img)
    bodies = {}
    for sym in elf.get_section_by_name(".symtab").iter_symbols():
        if not sym.name.startswith(SYMBOL) or sym["st_info"]["type"] != "STT_FUNC":
            continue
        section = elf.get_section(sym["st_shndx"])
        ref, = [n for _, _, n, _, _ in relocs(elf, section) if "11struct_hash17h" in n]
        key = int(re.search(r"typed\.\.A([0-9a-f]+)\$", ref)[1], 16)
        row = rows[key]
        require(key not in bodies and img.relative()[row["builder_slot"]] == key, "builder")
        record = previous[row["start"]][1]
        row.update(lsda=record["lsda"], source_offset=record["source_offset"],
                   struct_sha256=sha(span(img, row["struct_hash"])),
                   builder_sha256=sha(span(img, key)))
        bodies[key] = measure(img, row, elf, sym, section, linked, repeat)
        if row["multi"]:
            require(multi.pop(row["start"]) == row["target_body_sha256"], "parent body")
    require(not multi and len(bodies) == 40, "wrapper family")
    counts = []
    records = sorted(rows.values(), key=lambda r: r["start"])
    # All twenty 870-byte instances have the same unplaced instruction
    # bytes. The typed struct-hash call at +0x13b distinguishes them.
    fixed = [r for r in records if r["cid"] == 0]
    require(len(fixed) == len({r["slot"] for r in fixed}) == 20, "fixed wrappers")
    require(len({bodies[r["builder"]] for r in fixed}) == 1, "unplaced shape")
    for r in fixed:
        body = bodies[r["builder"]]
        native = span(img, r["start"])
        require(len(body) == 870 and destination(native, r["start"], 0x13b) == r["slot"],
                "typed call offset")
        for peer in fixed:
            if peer is r:
                continue
            wrong = place(body, r["start"], peer["relocations"])
            diff = {j for j, (a, b) in enumerate(zip(wrong, native)) if a != b}
            require(diff and diff <= set(range(0x13b, 0x13f)), "wrong specialization")
    print("20 fixed-layout methods rejected all 380 other action-slot placements")
    for r in records:
        body = bodies[r["builder"]]
        checks = validate(img, previous, r, methods, body)
        counts.extend(checks.values())
        r["checks"] = checks
        for key in ("target_hex", "lsda", "lsda_hex", "comparison"):
            del r[key]
        print(f"{r['start']:#x} -> {r['struct_hash']:#x} -> {r['builder']:#x} "
              f"{r['action']} {'multi' if r['multi'] else 'direct'} cid +{r['cid']:#x}, "
              f"{checks['encode_eip712']['raw_equal']}/{len(body)} raw, {len(body)} placed")
    require(not previous and not methods and len(counts) == 120, "complete inventory")
    total = sum(c["bytes"] for c in counts)
    equal = sum(c["raw_equal"] for c in counts)
    operands = sum(c["relocations"] for c in counts)
    unwind = sum(len(c["lsda_hex"])//2 for c in counts)
    print(f"120 independently rebuilt bodies, {equal}/{total} raw, {total-4*operands} unmasked")
    print(f"{operands} prior placements, {total} placed bytes, {unwind} LSDA bytes and mutations")
    print("40 digest methods rejected 31624 instruction mutations, 840 shifted operands and 40 truncations")
    doc = dict(target_sha256=model.SHA256, compiler=compiler, lock_sha256=sha((LOCKED/"Cargo.lock").read_bytes()),
               types_sha256=sha(types.encode()), driver_sha256=sha(source.encode()), object_sha256=sha(obj), chain_ids=list(IDS),
               replay_sha256=sha(data), helpers=helpers, records=records)
    return {"records.json": json.dumps(doc, indent=2, sort_keys=True)+"\n",
            "digests.txt": data.decode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for filename, text in run().items():
        if args.write:
            (HERE / filename).write_text(text)
        require((HERE / filename).read_text() == text, "stale " + filename)
        print(filename, sha(text.encode()))
