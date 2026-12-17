"""Place Wave 20 Rust integer formatters from two disjoint sysroot witnesses."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
DROP = HERE.parent / "RE-002-node115-wave20-alloc-drop-link"
PANIC = HERE.parent / "RE-002-node115-wave20-alloc-panic-link"
W = runpy.run_path(str(DROP / "rebuild.py"))
U = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-call-link" / "rebuild.py"))
C, S, digest, require = U["C"], U["S"], U["digest"], U["require"]
WITNESSES = ("_RNvXsW_NtNtCsgEmfK2I1SDS_4core3fmt3nummNtB7_5Debug3fmt",
             "_RNvXsZ_NtNtCsgEmfK2I1SDS_4core3fmt3numjNtB7_5Debug3fmt")


def witness_addresses(std, resolver):
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"],
                                          text=True).strip())
    objects = U["objects"](libdir, std)
    reports, addresses = {}, {}
    for name in WITNESSES:
        packet, r = resolver.anchors[name]
        require(packet == U["STD"], "not a sysroot witness")
        va = resolver.verify_anchor(name)
        obj = objects[r["member"]]
        index = obj.functions[name]
        refs = sorted(obj.fields[index])
        require(digest(obj.section(index)) == r["source_body_sha256"] and
                [f[:3] for f in refs] == [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]],
                "sysroot source witness mismatch")
        body, mapping, uses = resolver.read(r), {}, []
        for pos, kind, addend, ref in refs:
            if kind != 2:
                continue
            _, sec, start, length = ref
            require(obj.sections[sec].startswith(".rodata") and not obj.fields[sec], "witness data section")
            raw = obj.section(sec)
            payload = raw[start:start + length] if length else raw[start:]
            address = va + pos + struct.unpack_from("<i", body, pos)[0] - addend
            at = address - resolver.ro_va
            require(at >= 0 and resolver.ro[at:at + len(payload)] == payload, "witness literal")
            mapping[payload] = address
            uses.append(dict(offset=pos, addend=addend, length=len(payload), sha256=digest(payload),
                             literal_va=address, rodata_occurrences=resolver.ro.count(payload)))
        require(len(mapping) == 4 and (not addresses or mapping == addresses), "literal witness disagreement")
        addresses = mapping
        reports[name] = uses
    return addresses, reports


def compiler_sources(deps, wanted, addresses):
    templates, literals = defaultdict(list), {}
    for path in sorted(deps.glob("*hl_w20_unb_bin*.rcgu.o")):
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        obj = U["Object"](blob)
        symtab, = [s for s in obj.sh if s[1] == 2]
        for at in range(symtab[4], symtab[4] + symtab[5], 24):
            ptr, _, _, section, value, length = struct.unpack_from("<IBBHQQ", blob, at)
            if not 0 < section < len(obj.sh) or length not in (2, 16, 200):
                continue
            if not obj.sections[section].startswith(".rodata") or obj.fields[section]:
                continue
            start = obj.sh[symtab[6]][4] + ptr
            name = blob[start:blob.index(0, start)].decode()
            payload = obj.section(section)[value:value + length]
            if name.startswith("anon.") and payload in addresses:
                require(literals.setdefault(name, payload) == payload, "duplicate external data symbol")
        for symbol, section in obj.functions.items():
            raw = obj.section(section)
            refs = sorted(obj.fields[section])
            key = digest(raw), tuple(f[:3] for f in refs)
            if key in wanted and "3fmt" in symbol:
                name = re.sub(r"\.llvm\.\d+$", "", symbol)
                templates[key].append((name, raw, refs))
    return templates, literals


def generate(root, deps):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    sources, rows = W["inputs"](root)
    used, prior = set(), {}
    for packet in (DROP, PANIC):
        blob = (packet / "linked-comparison.json").read_bytes()
        result = json.loads(blob)
        require(result["inputs"] == sources, "prior inputs")
        prior[packet.name] = digest(blob)
        used.update(r["id"] for r in result["records"])
    rows = [row for row in rows if row[1]["id"] not in used and row[1]["dependency"] == "rust-core"
            and any(f[1] == 2 for f in row[3][1])]
    read, _, fixed = S["index_node"](node)
    std, thin = [json.loads((U[p] / "census.json").read_bytes()) for p in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    addresses, reports = witness_addresses(std, resolver)
    templates, symbols = compiler_sources(deps, {x[3] for x in rows}, addresses)
    accepted, deferred, bindings, code = [], [], {}, bytearray()
    for band, window, r, key, unlinked in sorted(rows, key=lambda t: t[1]["start"]):
        identifier = window["id"]
        require(window["start"] not in [resolver.anchors[n][1]["start"] for n in WITNESSES],
                "caller used as witness")
        choices = [(name, raw, refs) for name, raw, refs in templates.get(key, ())
                   if band == "a" or name == r["source_symbol"]]
        if not choices:
            deferred.append(identifier)
            continue
        alternatives = set()
        for name, raw, refs in choices:
            require(raw == unlinked, "compiler bytes")
            fields = []
            for pos, kind, addend, (sym, section, _, _) in refs:
                if kind == 2 and section == 0 and sym in symbols:
                    value = addresses[symbols[sym]]
                elif kind == 9 and sym in resolver.anchors:
                    value, = resolver.slots[resolver.verify_anchor(sym)]
                else:
                    break
                require(bindings.setdefault(sym, value) == value, "symbol changes placement")
                fields.append((pos, kind, addend, sym))
            if len(fields) == len(refs):
                alternatives.add(tuple(fields))
        if len(alternatives) != 1 or len({tuple(x[2]) for x in choices}) != 1:
            deferred.append(identifier)
            continue
        fields, = alternatives
        name, raw, _ = min(choices)
        va = window["start"]
        result = U["place"](raw, fields, va, bindings)
        literal = next(f[3] for f in fields if f[1] == 2)
        other = min(address for address in addresses.values() if address != bindings[literal])
        wrong = U["place"](raw, fields, va, {**bindings, literal: other})
        target = read(window)
        before = sum(a == b for a, b in zip(raw, target))
        require(result == target and before == r["raw_equal_bytes"] < len(raw) and wrong != target,
                "comparison or control " + identifier)
        accepted.append(dict(id=identifier, source_symbol=name, prior_symbol=r["source_symbol"],
                             aliases=sorted(n for n, _, _ in choices), dependency=window["dependency"],
                             source_sha256=digest(raw), fields=fields, offset=len(code),
                             length=len(result), sha256=digest(result), before_raw_equal_bytes=before,
                             wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
        code.extend(result)
    require(len(accepted) == 137, "formatter cohort")
    report = dict(target_sha256=S["TARGET"], inputs=sources, prior=prior, anchors=resolver.used,
                  witnesses=reports, bindings=bindings, linked_sha256=digest(code), bytes=len(code),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in accepted),
                  deferred=deferred, records=accepted)
    return {"linked-code.bin": bytes(code),
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or W["build"](root / W["CENSUS"].format("b") / "harness", Path(tmp))
        outputs = generate(root, deps.resolve())
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
