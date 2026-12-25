"""External witnesses shared by the placement of 43 withheld functions."""
from collections import defaultdict
import json
import re
import struct

from scope import (DYNAMIC, GROUP, RESUME, TEXT, WORK, decode, one, read, require,
                   secs, sha, slot, word)


def patterns(s, inputs):
    # Compiler sections only. No target operand is imported from an earlier record.
    v = WORK/"RE-009-node115-archive-value-ownership"
    blob = bytes.fromhex((v/"rebuilt.hex").read_text())
    # File offsets and RELA offsets in the original unplaced compiler blob.
    # The earlier mixed records file is kept out of the prediction process.
    for key, p, n, fields in [
        ("envvec", 621, 194, (49, 94, 145, 176, 184, 190)),
        ("wire", 427, 194, (65, 106, 144, 176, 184, 190)),
        ("header", 4608, 208, (105, 190, 198, 204)),
        ("option", 4540, 34, (29,)),
        ("inner_slices", 4354, 186, (157, 170, 176, 182)),
    ]:
        s.pattern(key, blob[p:p+n], fields)
    extras = json.loads((WORK/"RE-009-i3910-row-link/objects.json").read_bytes())
    for key in ("long_block", "map", "pair", "row", "writer"):
        obj = extras[key]
        s.pattern(key, bytes.fromhex(obj["body"]), [f[0] for f in obj["fields"]])
    for key, folder, p, size, doc, array, idx, fields in [
        ("block125", "RE-011-evm-node-drops-23046c0", 80, 125, "census", "records", 1, "relocations"),
        ("env330", "RE-011-evm-node-drops-23046c0", 607, 330, "census", "records", 4, "relocations"),
        ("env748", "RE-011-evm-context-seq-2fae280", 1882, 748, "census", "records", 3, "relocations"),
        ("block430", "RE-009-node115-archive-value-ownership-units", 0, 430,
         "records", "models", 0, "fields"),
        ("nested", "RE-001-node115-foundation-struct-vec-drop-variants", 390, 195,
         "windows", "records", 1, "relocations"),
    ]:
        d = WORK/folder
        r = json.loads((d/(doc+".json")).read_bytes())[array][idx]
        raw = (d/"bodies.bin").read_bytes()[p:p+size]
        s.pattern(key, raw, [f["offset"] for f in r[fields]])
    for n in (80, 430, 411, 388):
        o = inputs[n]
        s.pattern(str(n), bytes.fromhex(o["body"]), [f[0] for f in o["fields"]])
    # The map model retains all four helper identities across codegen units.
    children = inputs[430]["helpers"]
    original = s.hits["inner_slices"]
    for k, child in children.items():
        s.pattern(k, bytes.fromhex(child["body"]), child["offsets"])
    require(original == s.hits["inner_slices"], "the two inner-slice probes disagree")
    require([s.extents[s.hits[k][0]] for k in ("inner_iter", "dying", "pair_item")] == [231, 938, 298],
            "map helper extents")
    a, b = (bytes.fromhex(children[k]["body"]) for k in ("dying", "alternative"))
    require(len(a) == len(b) == 938 and sum(x != y for x, y in zip(a, b)) == 86
            and not set(s.hits["dying"]) & set(s.hits["alternative"]), "wrong dying_next")
    require(all(s.edge(p, 0x14) == s.edge(p, 0x36) == s.hits["alternative"][i]
                for i, p in enumerate(s.hits["inner_iter"])), "inner dying_next")


def converter(s):
    # From RE-009-i3910-tx-hash/verify.py constructor_witnesses. Search the
    # entire available text for all five state-3 stores in one indexed function.
    obj = json.loads((WORK/"RE-009-i3910-tx-hash/object.json").read_bytes())
    states = [0xb0+r["state"]-r["signed_offset"] for r in obj["arms"]]
    require(len(set(states)) == 5, "constructor variants")
    candidates = []
    for state in states:
        prefix = struct.pack("<3sII", b"\xc7\x84\x24", state, 3)
        sites = {s.owner(TEXT+m.start()) for m in re.finditer(re.escape(prefix), s.text)}
        candidates.append(sorted(sites-{None}))
    addr = one(set.intersection(*(set(xs) for xs in candidates)))
    body = s.code(addr)
    ins = decode(body, addr)
    labels = [i.mnemonic+" "+i.op_str for i in ins]
    seen = []
    for state in states:
        mem = f"dword ptr [rsp + {state:#x}]"
        k = one(i for i, w in enumerate(labels) if w == "mov "+mem+", 3")
        require(labels[k+1:k+4] == [f"lea r14, [rsp + {state-32:#x}]", "mov eax, "+mem, "test eax, eax"]
                and ins[k+4].mnemonic == "jne", "state gate")
        target = ins[k+4].operands[0].imm
        j = one(i for i, inst in enumerate(ins) if inst.address == target)
        require(labels[j:j+2] == ["lea rsi, [rsp + 0xb0]", "mov rdi, r14"]
                and ins[j+2].mnemonic == "call" and labels[j+3] == "mov ebp, "+mem, "initializer arm")
        seen.append([ins[k].address, target, ins[j+2].operands[0].imm])
    require(len(set(x[2] for x in seen)) == 5, "initializer targets")
    return dict(slot=slot(("relative", addr)), destination=addr, size=len(body), sha256=sha(body),
                state_offsets=states, candidate_functions=candidates, constructor_paths=seen)


def runtime(s):
    out = {}
    for token, folder, file, off, n in [
        ("_rjem_sdallocx", "RE-002-node115-jemalloc-source-link", "linked-code.bin", 84307, 165),
        ("_rjem_malloc", "RE-002-node115-jemalloc-source-link", "linked-code.bin", 50066, 194),
        ("handle_error", "RE-001-node115-reserve-growth", "linked.bin", 67, 21),
        ("panic_in_cleanup", "RE-002-node115-sysroot-call-link", "linked-code.bin", 3181, 20),
        ("panic_fmt", "RE-002-node115-sysroot-call-link", "linked-code.bin", 3322, 44),
        ("rust_eh_personality", "RE-002-node115-std-vtable-link", "linked-code.bin", 4788, 1439)
    ]:
        path = WORK/folder/file
        b = path.read_bytes()[off:off+n]
        i = s.text.find(b)
        require(len(b) == n and i >= 0 and s.text.find(b, i+1) < 0, "runtime body uniqueness")
        out[token] = dict(path=str(path), offset=off, size=n, sha256=sha(b),
                          destination=TEXT+i, slot=slot(("relative", TEXT+i)))
    out["memcpy"] = dict(slot=slot(("glob", "memcpy")))
    out["_Unwind_Resume"] = dict(slot=RESUME, jump_slot=slot(("jump", "_Unwind_Resume")))
    out["converter"] = converter(s)
    return out


def constants(obj):
    """Locate all occurrences before using any order or reference information."""
    table = obj["diagnostic"]
    sec = secs[".rodata"]
    R = sec["address"]
    ro = read(R, sec["size"])
    labels = table["labels"]
    jumps = defaultdict(list)
    addresses = set(GROUP[1056])
    for k, (first,) in enumerate(struct.iter_unpack("<i", ro)):
        p = R+4*k
        a = p+first-labels[0]
        if a in addresses and all(p+word(ro, 4*k+4*i) == a+off for i, off in enumerate(labels)):
            jumps[a].append(p)
    jumps = {a: one(jumps[a]) for a in GROUP[1056]}
    require(list(jumps.values()) == sorted(jumps.values()), "table order")
    message = bytes.fromhex(table["message"])
    messages = [R+m.start() for m in re.finditer(re.escape(message), ro)]
    filename = table["filename"].encode()
    files = {R+m.start() for m in re.finditer(re.escape(filename), ro)}
    require(len(files) == 1 and filename.endswith(b"/library/std/src/sys/sync/once/futex.rs"),
            "rustc path identity")
    locations = sorted(addr for addr, (k, value) in DYNAMIC.items()
                       if k == "relative" and value in files and struct.unpack("<QII", read(addr+8, 16))
                       == (len(filename), table["line"], table["column"]))
    require(len(messages) == len(locations) == 36, "diagnostic counts")
    return jumps, messages, locations
