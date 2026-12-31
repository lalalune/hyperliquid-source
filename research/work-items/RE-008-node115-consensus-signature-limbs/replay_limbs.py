#!/usr/bin/env python3
"""RE-008. Compare the two four-limb decoders reached from #115 signature reads."""
import argparse
import ast
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / "RE-008-node115-consensus-array-fields"
sys.path.insert(0, str(PREVIOUS))
from replay_arrays import (ROOT, SHA, MD, Target, Object, sha, table, check, check_operand,
                           compare, prior_results, incoming)
from verify import X86_OP_IMM

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry as byte_registry

TYPES = HERE.parent / "RE-005-node115-bincode-fork-cross-cgu-identity/verify.py"
CRATE = "bincode-2.0.1"
ARCHIVE = "36eaf5d7b090263e8150820482d5d93cd964a81e4019913c972f4edcc6edb740"
# Each variant has two callers within a single signature decode body.
# VA, caller, u64 primitive, unwrap Location, subtraction Location, use upstream collector.
CASES = [(0x2cd7d90, 0x2cd7830, 0x2cd7ac0, 0x644f218, 0x644f3a0, False),
         (0x5821540, 0x5821020, 0x5821250, 0x64b0f08, 0x64b0ff0, True)]
PANICS = {0x64df830: ("unwrap_failed", 0x1680c10), 0x64df848: ("panic_const_sub_overflow", 0x1681e40)}
SOURCES = {
    "unwrap": ("impls.rs", 0x437b43, 499, 20, b"unwrap()", b"unwrap()"),
    "refund": ("decoder.rs", 0x434850, 93, 13, b"self.bytes_read -= n", b"d.bytes_read -= 8"),
}
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]


def comparison_types(data):
    # Only the Rust literal is consumed. The enclosing verifier also
    # contains a registry census which changes independently of the type.
    code, = [ast.literal_eval(n.value) for n in ast.parse(data).body
             if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "BINCODE_FORK_LIB_RS"]
    check(sha(code.encode()) == "7e557bb21555aa45e172148c6cd1301b9365ec900c441c7fd2b7d3d708707ac9",
          "RE-005 comparison types")
    return code


def prepare(dest, archive):
    code = comparison_types(TYPES.read_bytes())
    (dest/"fork.rs").write_text(code)
    check(sha(archive.read_bytes()) == ARCHIVE, "cached MIT bincode archive")
    with tarfile.open(archive, "r:gz") as tar:
        for filename in ("impl_core.rs", "impls.rs", "decoder.rs"):
            member = tar.getmember(f"{CRATE}/src/de/{filename}")
            check(member.isfile(), filename)
            (dest/filename).write_bytes(tar.extractfile(member).read())
    for filename, name in [("fork.rs", "bincode_fork"), ("impl_core.rs", "collector"),
                           (ROOT/"src/node115-u64-reader-state/lib.rs", "reader")]:
        subprocess.run(FLAGS+["--crate-type=rlib", "--crate-name", name, "-Cembed-bitcode=yes",
                              filename, "-o", f"lib{name}.rlib"], cwd=dest, check=True)
    shutil.copyfile(HERE/"limbs.rs", dest/"limbs.rs")


def compile_body(dest, upstream, model="pie"):
    args = FLAGS+["--crate-type=rlib", "--crate-name=limbs", f"-Crelocation-model={model}",
                  "--extern", "bincode_fork=libbincode_fork.rlib"]
    if upstream:
        args += ["--cfg=upstream", "--extern", "collector=libcollector.rlib"]
    subprocess.run(args+["--emit=obj,link", "limbs.rs"], cwd=dest, check=True)
    obj = (dest/"limbs.o").read_bytes()
    if model == "pie":
        archive = dest/"liblimbs.rlib"
        members = subprocess.check_output(["ar", "t", archive], text=True).splitlines()
        member, = [m for m in members if m.endswith(".o")]
        check(subprocess.check_output(["ar", "p", archive, member]) == obj, "tested archive member")
        test = FLAGS+["--test", HERE/"cases.rs", "-Ldependency=.", "-o", "test"]
        for name in ("bincode_fork", "limbs", "reader"):
            test += ["--extern", f"{name}=lib{name}.rlib"]
        subprocess.run(test, cwd=dest, check=True)
        subprocess.run(["./test", "--test-threads=1"], cwd=dest, check=True)
    return Object(obj)


def load_registry(addresses):
    doc = byte_registry(ROOT)
    scalars = {case[2] for case in CASES}
    registry = {}
    for row in doc["windows"]:
        va = row["start"]
        if row["target"] != "node115" or va not in addresses:
            continue
        check(va not in registry, "ambiguous window")
        # The PIC comparison consumes the original unlinked scalars. Both
        # were subsequently placed and retain their original candidates.
        if va in scalars and not row.get("relocations"):
            prior = row["prior_candidate"]
            check(all(row[k] == prior[k] for k in ("target", "start", "end", "target_body_sha256")),
                  "scalar span")
            row = prior
        ref = row.get("relocations")
        fields = []
        if ref:
            data = (ROOT/ref["path"]).read_bytes()
            check(sha(data) == doc["evidence_sha256"][ref["path"]], "relocation record")
            fields = json.loads(data)
            for key in ref["pointer"]:
                fields = fields[key]
        check(va not in scalars or fields, "unlinked scalar fields")
        registry[va] = dict(row, fields=fields)
    check(registry.keys() == addresses, "missing binding")
    return registry


def registered_body(registry, target, va):
    row = registry[va]
    source = row["source"]
    check(source["encoding"] == "binary" and target.ends[va] == row["end"] and
          row["target_body_sha256"] == sha(target.body(va)), "registered bounds and body")
    pos = source["offset"]
    code = (ROOT/source["path"]).read_bytes()[pos:pos+row["end"]-va]
    check(sha(code) == source["body_sha256"] and
          compare(code, target.body(va), row["fields"])["relocation_qualified"],
          "registered source")
    return code


def location(dest, obj, idx, target, va, role):
    file, ptr, line, column, observed, local = SOURCES[role]
    name = ("z_forks/bincode-fork/src/de/"+file).encode()
    check((dest/file).read_bytes().splitlines()[line-1][column-1:].startswith(observed),
          "published source anchor")
    check(target.relative[va] == ptr and target.read(".rodata", ptr, len(name)) == name,
          "target Location pointer")
    wire = struct.pack("<QQII", 0, len(name), line, column)
    check(target.read(".data.rel.ro", va, 24) == wire, "target Location record")
    raw = obj.body(idx)
    zero, length, ln, col = struct.unpack("<QQII", raw)
    (off, kind, add, _, sid, value), = obj.relocs(idx)
    check(not zero and (off, kind) == (0, 1) and
          obj.body(sid)[add+value:add+value+length] == b"limbs.rs", "source Location pointer")
    check((dest/"limbs.rs").read_bytes().splitlines()[ln-1][col-1:].startswith(local),
          "local source anchor")
    return dict(target_path=name.decode(), pointer=ptr, line=line, column=column,
                target_hex=wire.hex(), source_path="limbs.rs", source_hex=raw.hex(),
                source_line=ln, source_column=col, source_rela=[off, kind, add, value],
                raw_equal=raw == wire)


def verify(dest, archive):
    target = Target()
    inv, _ = prior_results(target)
    prior = (PREVIOUS/"records.json").read_bytes()
    check(sha(prior) == "6be29f80e75b21177a3a2ea385c4e5df164308bcf34d0f4bc859c1907c3f0403",
          "array report")
    missing = set(json.loads(prior)["coverage"]["missing"])
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    registry = load_registry({v for c in CASES for v in c[1:3]} | {p for _, p in PANICS.values()})
    code = {va: registered_body(registry, target, va) for va in registry}
    prepare(dest, archive)
    rows, binary = [], bytearray()
    for va, caller, scalar, unwrap, refund, upstream in CASES:
        check(va in missing, "new reference")
        missing.remove(va)
        callers = incoming(target, va, inv, ops)
        check([r["caller"] for r in callers] == [caller]*2 and
              [r["pc"]-caller for r in callers] == [0x13, 0x46], "r then s")
        obj = compile_body(dest, upstream)
        dst = target.body(va)
        symbol, idx = obj.function("5limbs", len(dst))
        src = obj.body(idx)
        scalar_symbol, scalar_idx = obj.function("u64$u20$as$u20$bincode_fork..Decode", 228)
        pic = compile_body(dest, upstream, "pic")
        _, pic_idx = pic.function("u64$u20$as$u20$bincode_fork..Decode", 229)
        check(pic.body(pic_idx) == code[scalar], "PIC scalar body")
        dec = {i.address+i.size: i for i in MD.disasm(dst, va)}
        roles = [("word", scalar)]*4 + [("unwrap", unwrap), ("panic", 0x64df830),
                                        ("refund", refund), ("panic", 0x64df848)]
        linked, rel, sites = bytearray(src), [], []
        for (role, addr), (off, typ, add, name, sid, value) in zip(roles, obj.relocs(idx), strict=True):
            check(value == 0 and add == -4 and src[off:off+4] == bytes(4), "RELA")
            ins = dec[va+off+4]
            check_operand(ins, typ, va+off-ins.address, addr)
            if role == "word":
                check(typ == 4 and name.removeprefix(".text.") == scalar_symbol and
                      ins.operands[0].type == X86_OP_IMM, "scalar binding")
                details = dict(target_body=sha(target.body(addr)), registered=registry[addr]["id"])
            elif role == "panic":
                token, function = PANICS[addr]
                check(typ == 9 and name.endswith(token) and target.relative[addr] == function,
                      "GOT to panic")
                details = dict(relative=function, target_body=sha(target.body(function)))
            else:
                check(typ == 2, "Location kind")
                details = location(dest, obj, sid, target, addr, role)
                target.relative[addr] += 1
                try:
                    location(dest, obj, sid, target, addr, role)
                except ValueError as error:
                    check(str(error) == "target Location pointer", "pointer control")
                else:
                    raise ValueError("accepted shifted Location")
                finally:
                    target.relative[addr] -= 1
            rel.append(dict(offset=off, type=typ, width=4, addend=add))
            sites.append(dict(pc=ins.address, destination=addr, role=role, symbol=name, **details))
            struct.pack_into("<i", linked, off, addr+add-va-off)
        result = compare(src, dst, rel)
        check(result["relocation_qualified"] and linked == dst, "whole function")
        for field in rel:
            changed = bytearray(linked)
            changed[field["offset"]] ^= 1
            check(changed != dst and compare(changed, dst, rel)["relocation_qualified"],
                  "relocation control")
        altered = bytearray(src)
        check(altered[20:23] == bytes.fromhex("833e01"), "limit mode")
        altered[22] ^= 1
        check(not compare(altered, dst, rel)["relocation_qualified"], "mode control")
        rows.append(dict(name="limbs", start=va, end=target.ends[va], upstream_collector=upstream,
                         callers=callers, source_symbol=symbol, source_offset=len(binary),
                         source_body_sha256=sha(src), target_body_sha256=sha(dst),
                         comparison=result, sites=sites, relocations=rel,
                         pie_word_hex=obj.body(scalar_idx).hex(), pic_word_sha256=sha(code[scalar]),
                         fixed_layout_sha256=sha(linked)))
        binary.extend(src)
    check(len(missing) == 28, "scope")
    coverage = dict(total=len(inv), matched=len(inv)-len(missing), missing=sorted(missing),
                    total_bytes=sum(int(r["length"]) for r in inv.values()),
                    matched_bytes=sum(int(r["length"]) for a, r in inv.items() if a not in missing))
    return dict(target_sha256=SHA, records=rows, coverage=coverage), bytes(binary)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    archive = args.archive or next((Path.home()/".cargo/registry/cache").glob(f"*/{CRATE}.crate"))
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
        doc, binary = verify(Path(temp), archive)
    for name, data in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", binary)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        check(data == path.read_bytes(), name)
        print(name, sha(data))
    print("RE-008", SHA)
    for r in doc["records"]:
        print(hex(r["start"]), len(r["relocations"]), "RELAs",
              {k: r["comparison"][k] for k in ("bytes", "raw_equal_bytes", "equal_non_relocation_bytes")})
    print("PASS scalar, mode, displacement, source anchor and path pointer controls")
    print({k: v for k, v in doc["coverage"].items() if k != "missing"})


if __name__ == "__main__":
    main()
