"""Predict the Storage snapshot reference rows before consulting held code or the old rows."""
import argparse
from collections import Counter, defaultdict
import copy
import json
from pathlib import Path
import struct

import capstone

from capture import HERE, ROOT, OLD, SHIM, SOURCE, SIZES, refs, require, sha, verify
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HELD = {0x22b6070: 421, 0x22b6220: 609, 0x230af10: 297,
        0x277fc00: 297, 0x2ee7a10: 297, 0x3d8fc80: 297}
AUX = ("fold", "source", "prefix", "destination", "output", "reserve", "grow")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
JEM = "research/work-items/RE-002-node115-jemalloc-source-link"


def one(seq):
    v, = set(seq)
    return v


def masked(body, fields):
    raw = bytearray(body)
    for f in fields:
        p = f["offset"]
        raw[p:p+4] = bytes(4)
    return bytes(raw)


def instructions(body, pc):
    ins = {i.address - pc: i for i in MD.disasm(body, pc)}
    require(sum(i.size for i in ins.values()) == len(body), "incomplete decode")
    return ins


def direct(i):
    require(i.mnemonic == "call" and i.bytes[0] == 0xe8 and i.size == 5, "direct call")
    return i.operands[0].imm


class View:
    """Only disjoint functions, external symbol names, dynamic relocations and the PLT."""
    def __init__(self, elf, fill):
        def section(name):
            s = elf.secs[name]
            return bytes(elf.data[s["offset"]:s["offset"] + s["size"]])

        text = bytearray(section(".text"))
        self.start = elf.secs[".text"]["address"]
        for pc, n in HELD.items():
            p = pc - self.start
            text[p:p+n] = bytes([fill]) * n
        self.text = bytes(text)
        self.extent = {pc: f["end"] - pc for pc, f in elf.fdes.items() if pc not in HELD}
        self.starts = defaultdict(list)
        for pc in sorted(self.extent):
            self.starts[self.extent[pc]].append(pc)
        self.dyn = section(".rela.dyn")
        self.jumps = section(".rela.plt")
        self.names = [s[0] for s in elf._symtab(".dynsym", ".dynstr")]
        self.plt, self.plt_va = section(".plt"), elf.secs[".plt"]["address"]
        self.got = elf.secs[".got"]["address"]
        self.end = self.got + elf.secs[".got"]["size"]

    def read(self, pc, size):
        require(all(pc+size <= a or a+n <= pc for a, n in HELD.items()), "held interval")
        require(self.extent[pc] == size, "wrong witness extent")
        p = pc - self.start
        require(0 <= p <= len(self.text) - size, "text bounds")
        return self.text[p:p+size]

    def matching(self, section):
        raw = bytes.fromhex(section["raw"])
        n = len(raw)
        return [a for a in self.starts[n] if masked(self.read(a, n), section["fields"]) == raw]


def entries(sections):
    """Attest compiled identities and the entire captured relocation census."""
    require(set(sections) == set(SIZES), "definitions")
    imports = {}
    for k, row in sections.items():
        raw = bytes.fromhex(row["raw"])
        require(len(raw) == SIZES[k], "definition size")
        ins = instructions(raw, 0)
        used = set()
        for f in row["fields"]:
            role, p, kind = f["role"], f["offset"], f["kind"]
            require(f["addend"] == -4 and raw[p:p+4] == bytes(4) and
                    used.isdisjoint(range(p, p+4)), "field extent or addend")
            used.update(range(p, p+4))
            if kind == 4:
                require(direct(ins[p-1]) == p+4, "PLT32 placeholder")
            else:
                op = ins[p-3 if role == "memcpy" else p-2]
                require(kind == 9 and op.disp_size == 4 and op.address+op.disp_offset == p and
                        ((role == "memcpy" and op.mnemonic == "mov" and "[rip]" in op.op_str)
                         or op.bytes[:2] in (b"\xff\x15", b"\xff\x25")), "GOTPCREL placeholder")
            if role in sections:
                dst = sections[role]
                expect = dict(function=dst["symbol"], size=SIZES[role],
                              sha256=sha(bytes.fromhex(dst["raw"])),
                              fields=[v["offset"] for v in dst["fields"]])
                require(f["compiled"] == expect and kind == 4 and f["name"] == dst["symbol"],
                        "object call graph")
            else:
                require(role == f["name"] and kind == (4 if role == "_Unwind_Resume" else 9),
                        "external reference")
                require(imports.setdefault(role, f["compiled"]) == f["compiled"], "identity")
    for k in ("record", "body", "forward"):
        require([(f["offset"], f["role"]) for f in sections[k]["fields"] if f["kind"] == 4
                 and f["role"] in sections] == [(97, "record"), (209, "record")], k)
    return imports


def bindings(view, imports):
    """Resolve fixed-linked jemalloc, the Rust shims and dynamic imports independently."""
    old = ROOT / JEM
    jem = json.loads((old / "linked-comparison.json").read_bytes())
    code = (old / "linked-code.bin").read_bytes()
    require(jem["target_sha256"] == SHA and jem["code_sha256"] == sha(code), "jemalloc link")
    slots = defaultdict(list)
    for addr, info, add in struct.iter_unpack("<QQq", view.dyn):
        if view.got <= addr < view.end:
            if info == 8:
                slots[add].append(addr)
            if info & 0xffffffff == 6 and not add:
                slots[view.names[info >> 32]].append(addr)
    bound = {}
    for name, ref in imports.items():
        if name in ("_Unwind_Resume", "memcpy"):
            require(ref == {"undefined": name}, "dynamic import symbol")
            if name == "memcpy":
                slot = dest = one(slots[name])
            else:
                slot = one(a for a, k, add in struct.iter_unpack("<QQq", view.jumps)
                           if k & 0xffffffff == 7 and not add and view.names[k >> 32] == name)
                dest = one(i.address for i in MD.disasm(view.plt, view.plt_va) if
                           i.bytes[:2] == b"\xff\x25" and i.address+i.size+i.disp == slot)
            bound[name] = dict(operand=dest, endpoint=name, slot=slot)
        elif name.startswith("_rjem_"):
            require(ref == {"undefined": name}, "allocator symbol")
            row, = (r for r in jem["records"] if any(b["symbol"] == name for b in r["builds"]))
            pc, off, size = row["start"], row["offset"], row["end"]-row["start"]
            body = view.read(pc, size)
            require(pc == refs.placer.JEMALLOC[name[6:]] and
                    body == code[off:off+size] and sha(body) == row["sha256"], "allocator link")
            bound[name] = dict(operand=one(slots[pc]), endpoint=hex(pc), size=size,
                               sha256=sha(body), linked_offset=off)
        else:
            require(ref["function"] == name and
                    name.endswith(("12handle_error", "16panic_in_cleanup")), "Rust helper")
            size = ref["size"]
            fields = [{"offset": p} for p in ref["fields"]]
            hits = [a for a in view.starts[size] if
                    sha(masked(view.read(a, size), fields)) == ref["sha256"] and slots[a]]
            pc = one(hits)
            bound[name] = dict(operand=one(slots[pc]), endpoint=hex(pc), size=size,
                               masked_sha256=ref["sha256"], mask=ref["fields"])
    return bound


def locate(view, sections):
    shapes = {k: view.matching(sections[k]) for k in AUX}
    sites = []

    def incoming(pc, size, offsets):
        body = view.read(pc, size)
        ins = instructions(body, pc)
        to = one(direct(ins[o]) for o in offsets)
        sites.append(dict(caller=hex(pc), bytes=size, sha256=sha(body),
                          calls=list(offsets), destination=hex(to)))
        return to

    # A worker's output destructor distinguishes the 208-byte out-of-place
    # vector from the 200-byte in-place case, without looking at either selector.
    widths = defaultdict(list)
    for pc in (0x22b6490, 0x22b6cd0, 0x22b7510, 0x22b7d50):
        drop = incoming(pc, 2099, (0x754,))
        ins = instructions(view.read(drop, 202), drop)
        stride = one(ins[p].operands[-1].imm for p in (0x24, 0x4e, 0x84, 0xaa))
        require([ins[p].mnemonic for p in (0x24, 0x4e, 0x84, 0xaa)] ==
                ["add", "imul", "add", "imul"], "output stride")
        widths[stride].append((incoming(pc, 2099, (0x1d7, 0x1f2, 0x286)), drop))
    require({k: len(v) for k, v in widths.items()} == {208: 2, 200: 2}, "worker groups")
    wide, output = one(widths[208])
    narrow, second = one(widths[200])
    fold, prefix, dest = (one(shapes[k]) for k in ("fold", "prefix", "destination"))
    source = incoming(fold, 403, (0x156, 0x180))
    forward = incoming(prefix, 143, (0x3e, 0x6b))
    body = incoming(source, 194, (0x40, 0x8f))
    require(body == forward and sections["body"]["fields"] == sections["forward"]["fields"]
            and sections["body"]["raw"] == sections["forward"]["raw"], "shared cleanup")
    record = one(incoming(a, n, (0x2e, 0x8b)) for a, n in
                 ((dest, 199), (output, 202), (second, 202)))
    reserve = one(incoming(pc, 367, (0x139,)) for pc in (0x22b8590, 0x22b8c90))
    grow = incoming(reserve, 142, (0x5f,))

    # The two additional recursive Record copies have different calling contexts.
    vec, tag = 0x2eea880, 0x3d84b60
    ins = instructions(view.read(vec, 119), vec)
    require(all(ins[p].mnemonic == "lea" and ins[p].disp == 168 for p in (0x26, 0x55)),
            "record vector stride")
    ins = instructions(view.read(tag, 1045), tag)
    for p, delta in ((0x187, 8), (0x2b5, 16)):
        a, b = ins[p-4], ins[p+5]
        require(a.mnemonic == "lea" and a.op_str.startswith("rdi, [rbx + ") and
                b.mnemonic == "mov" and b.op_str.startswith("rsi, qword ptr [rbx + ") and
                (a.disp, b.disp) == (delta, delta+168), "tagged record")
    vector_copy = incoming(vec, 119, (0x30, 0x5f))
    tagged_copy = incoming(tag, 1045, (0x187, 0x2b5))
    roles = dict(wide=wide, narrow=narrow, fold=fold, source=source, prefix=prefix,
                 destination=dest, output=output, reserve=reserve, grow=grow,
                 body=body, forward=forward, record=record)
    targets = {wide: "wide", narrow: "narrow", body: "body", record: "record",
               vector_copy: "record", tagged_copy: "record"}
    require({pc: SIZES[key] for pc, key in targets.items()} == HELD,
            "incoming calls disagree with held scope")
    require(all(roles[k] in shapes[k] for k in AUX), "disjoint helper mismatch")
    info = dict(helper_candidates={k: list(map(hex, v)) for k, v in shapes.items()},
                external_calls=sites, primary={k: hex(v) for k, v in roles.items()})
    return roles, targets, info


def place(row, pc, roles, external, wrong=None):
    out = bytearray.fromhex(row["raw"])
    fields = []
    for f in row["fields"]:
        p, role = f["offset"], f["role"]
        if role in roles:
            operand, endpoint = roles[role], hex(roles[role])
        else:
            operand, endpoint = external[role]["operand"], external[role]["endpoint"]
        if p == wrong:
            operand += 1
        struct.pack_into("<i", out, p, operand - pc - p + f["addend"])
        fields.append({"offset": p, "kind": f["kind"], "delta": 0, "to": endpoint,
                       "compiled": f["compiled"],
                       "class": "symbol" if "undefined" in f["compiled"] else "code"})
    return bytes(out), fields


def predict(view, sections):
    external = bindings(view, entries(sections))
    roles, targets, info = locate(view, sections)
    info["external_bindings"] = external

    # Some helper destinations came from other helpers' calls. Those comparisons
    # are consistency checks, separate from all six held predictions.
    checks = {}
    for key in AUX:
        pc, n = roles[key], SIZES[key]
        want, _ = place(sections[key], pc, roles, external)
        have = view.read(pc, n)
        require(want == have, f"disjoint {key} does not match")
        checks[key] = dict(start=hex(pc), bytes=n, fields=len(sections[key]["fields"]),
                           placed_sha256=sha(want), observed_sha256=sha(have))
    info["disjoint_checks"] = checks
    predicted = []
    for pc, key in sorted(targets.items()):
        # A fresh instance of the primary Record definition has an ET_REL edge
        # to itself. B and the secondary Record instead call the primary Record.
        addresses = roles | {"record": pc} if key == "record" else roles
        row = sections[key]
        code, fields = place(row, pc, addresses, external)
        record = dict(start=hex(pc), bytes=len(code), fields=fields, symbol=row["symbol"],
                      sha256=sha(bytes.fromhex(row["raw"])), harness="snapshot-reference")
        predicted.append((key, pc, code, record, addresses))
    return predicted, info


def control_failure(op, why):
    try:
        op()
    except (AssertionError, SystemExit, ValueError):
        return
    raise ValueError(f"accepted {why}")


def controls(target, sections, info, key, pc, record, addresses, have):
    sec = sections[key]
    ext = info["external_bindings"]
    offsets, altered, variants = [], [], []
    for i, field in enumerate(sec["fields"]):
        p = field["offset"]
        wrong, _ = place(sec, pc, addresses, ext, wrong=p)
        require(wrong != have and masked(wrong, sec["fields"]) == bytes.fromhex(sec["raw"]),
                "one-byte-shift control")
        offsets.append(p)
        for action in ("omit", "rename", "destination", "class"):
            row = copy.deepcopy(record)
            item = row["fields"][i]
            if action == "omit":
                row["fields"].pop(i)
            elif action == "rename":
                if "undefined" in item["compiled"]:
                    item["compiled"]["undefined"] = "unknown"
                else:
                    item["compiled"]["sha256"] = "0"*64
            elif action == "destination":
                item["to"] = "unknown"
            else:
                item["class"] = "other"
            control_failure(lambda: verify.check(target, row), action)
            altered.append(action)
        name = field["role"]
        options = []
        if name in info["helper_candidates"]:
            options = [int(a, 16) for a in info["helper_candidates"][name]]
        elif name in ("body", "record"):
            options = [a for a, n in HELD.items() if n == 297]
        for other in options:
            if addresses[name] != other:
                wrong = bytearray(have)
                struct.pack_into("<i", wrong, p, other - pc - p - 4)
                require(wrong != have and masked(wrong, sec["fields"]) == bytes.fromhex(sec["raw"]),
                        "alternate callee")
                variants.append([p, hex(other)])
    for i in range(len(have)):
        bad = bytearray(have)
        bad[i] ^= 1
        require(not compare(bytes(bad), have, [])["raw_equal"], "byte mutation")
    return dict(shifted_operands=offsets, verifier_rejections=dict(Counter(altered)),
                alternate_calls=variants, rejected_single_byte_mutations=len(have))


def compare_plan(target, sections, predicted, info):
    log, blob = [], bytearray()
    for key, pc, want, record, addresses in predicted:
        have = target.elf.body(pc, len(want))
        row = sections[key]
        before = compare(bytes.fromhex(row["raw"]), have, row["fields"])
        after = compare(want, have, [])
        require(before["relocation_qualified"] and after["raw_equal"], f"comparison {pc:#x}")
        verify.check(target, record)
        negatives = controls(target, sections, info, key, pc, record, addresses, have)
        log.append(dict(start=hex(pc), role=key, source_offset=len(blob), unlinked=before,
                        placed=after, placed_sha256=sha(want), target_sha256=sha(have),
                        controls=negatives))
        blob.extend(want)
    return log, bytes(blob)


def history(target, rows, full):
    orig_data = (OLD.parent / 'RE-009-i3910-storage-integration/baseline' / "records.json").read_bytes()
    require(sha(orig_data) == "90a4b20ea87220510c25e02d5b68985dbca5bd79a864c5224c66967359447342",
            "original reference check")
    original = json.loads(orig_data)
    previous = {r["start"]: r for r in original
                if r["harness"] in ("snapshot-inplace", "snapshot-convert")}
    current = {r["start"]: r for r in rows}
    require(previous.keys() == current.keys() and len(previous) == 6, "reference scope")
    print("Historical scope", verify.summary(previous.values()))
    print("Replacement scope", verify.summary(rows))
    changed = []
    for pc, before in previous.items():
        after = current[pc]
        verify.check(target, before)
        verify.check(target, after)
        require(before["bytes"] == after["bytes"] and before["sha256"] == after["sha256"],
                "regressed body")
        require(len(before["fields"]) == len(after["fields"]), "missing fields")
        for a, b in zip(before["fields"], after["fields"]):
            require(all(a[k] == b[k] for k in ("offset", "kind", "delta", "to")), "new operand")
            if a["class"] == "other":
                require(b["class"] == "code", "unresolved")
                changed.append(dict(start=pc, operand=a["offset"], endpoint=b["to"],
                                    prior_bytes=a["compiled"]["size"], bytes=b["compiled"]["size"]))
                bogus = copy.deepcopy(before)
                next(f for f in bogus["fields"] if f["offset"] == a["offset"])["class"] = "code"
                control_failure(lambda: verify.check(target, bogus), "relabeling insufficient code")
            else:
                require(a["class"] == b["class"] and b["class"] in refs.SAME, "lost reference")
    require(len(changed) == 11, "changed reference census")
    if full:
        require(len(original) == 97, "full historical set")
        merged = [current.get(r["start"], r) for r in original]
        for records in (original, merged):
            for r in records:
                verify.check(target, r)
            require(verify.controls(target, records) == 11, "original controls")
            print("97-row audit, 11 damage controls passed", verify.summary(records))
    return changed


def source_controls(info):
    cases = json.loads((HERE / "source-controls.json").read_bytes())
    counts = {k: len(v["qualified"]) for k, v in cases.items()}
    require(counts == dict(neg_small=5, neg_align=6, neg_niche=6, neg_nofill=4,
                           neg_far_caller=4, neg_nousers=4, six_units=4), "source controls")
    require(cases["neg_small"]["reserve"] == [129] and
            cases["neg_small"]["mismatches"][0]["field"]["offset"] == 339, "reserve control")
    wrong = cases["neg_align"]
    require(wrong["changed"] == ["grow", "reserve"] and
            len(bytes.fromhex(wrong["growth"]["raw"])) == 206 and
            info["disjoint_checks"]["grow"]["bytes"] == 233, "downstream mismatch")
    require(not cases["neg_niche"]["changed"], "representation positive control")
    print("Alternate builds, qualified windows", counts)
    return counts


def inputs():
    paths = [SHIM, SOURCE, OLD.parent / 'RE-009-i3910-storage-integration/baseline' / "records.json", ROOT / JEM / "linked-comparison.json",
             ROOT / JEM / "linked-code.bin"]
    paths.extend(Path(m.__file__) for m in (verify, refs, refs.deep, refs.raw_equal, refs.placer,
                                         refs.raw_equal.closure, refs.rules, refs.uc))
    return {str(p.resolve().relative_to(ROOT.resolve())): sha(p.read_bytes()) for p in paths}


def run(write=False, full=True):
    sections = json.loads((HERE / "compiler.json").read_bytes())
    elf = refs.uc.load_target()
    require(sha(elf.data) == SHA, "node #115 digest")
    plans = [predict(View(elf, fill), sections) for fill in (0x55, 0xaa)]
    require(plans[0] == plans[1], "held-byte dependency")
    predicted, info = plans[0]
    # Compare only after the predictions and symbol bindings have been frozen.
    rows = [record for _, _, _, record, _ in predicted]
    require(rows == json.loads((HERE / "records.json").read_bytes()), "predicted references")
    del elf
    target = refs.Target()
    require(sha(target.elf.data) == SHA, "comparison target")
    comparisons, blob = compare_plan(target, sections, predicted, info)
    changed = history(target, rows, full)
    counts = source_controls(info)
    result = dict(target_sha256=SHA, fills=[85, 170], placements=info, comparisons=comparisons,
                  references_changed=changed, alternate_builds=counts, inputs=inputs(),
                  local={p: sha((HERE / p).read_bytes()) for p in ("native.sh", "probe.rs",
                         "compiler.json", "records.json", "source-controls.json", "capture.py")})
    data = (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()
    for filename, raw in (("comparison.json", data), ("placed.bin", blob)):
        path = HERE / filename
        if write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, filename)
        print(sha(raw), filename)
    raw = sum(r["unlinked"]["raw_equal_bytes"] for r in comparisons)
    fields = sum(len(r["fields"]) for r in rows)
    helper = sum(s["bytes"] for s in info["disjoint_checks"].values())
    alternatives = sum(len(r["controls"]["alternate_calls"]) for r in comparisons)
    print("Node #115", SHA)
    print(f"Before placement {raw}/{len(blob)} raw, {fields} four-byte fields")
    print(f"After placement {len(blob)}/{len(blob)} raw, no masks. "
          f"{len(AUX)} disjoint helpers, {helper} bytes matched separately")
    print(f"Rejected {len(blob)} byte mutations, {alternatives} alternative calls, "
          f"{fields} operand shifts, {4*fields} damaged rows, {len(changed)} relabels")


if __name__ == "__main__":
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--write", action="store_true")
    p.add_argument("--subset", action="store_true", help="skip the two 97-row audits")
    args = p.parse_args()
    run(args.write, not args.subset)

