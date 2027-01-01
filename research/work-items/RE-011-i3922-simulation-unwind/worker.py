"""RE-011 #3922. Compare worker cleanup paths without aligning unlike poll extents."""
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from cleanup import HERE, digest, measure, name, readers, require, result, rpc, unwind

PERMIT = 0x2abdb30
ADD = "tokio::sync::batch_semaphore::Semaphore::add_permits_locked"
MUTEX = "parking_lot::raw_mutex::RawMutex::lock_slow"
ARC = "alloc::sync::Arc<T,A>::drop_slow"
DROP = "core::ptr::drop_in_place::<probe::Timing>"
TARGETS = {
    "call": (0x2b215d0, 0x29c1ee0, 0x2aa7cc0, 2375),
    "estimate": (0x2b29f80, 0x29c87b0, 0x2ab9db0, 2448),
}


def symbol(obj, sec, pos, off):
    kind, idx, add = obj.relocations(sec)[pos+off]
    text, _, sh, val, _ = obj.syms[idx]
    require(add == -4, "call addend")
    label = obj.text(text)
    if not label:
        label, = [ns[0] for ns, h, x, _ in obj.functions() if (h, x) == (sh, val)]
    return kind, name(label)


def timing(obj, elf, image, target):
    func, = [f for f in obj.functions() if name(f[0][0]) == DROP]
    row, body, code = measure((obj, *func), PERMIT, image, target)
    table = elf.get_section_by_name(".gcc_except_table."+func[0][0]).data()
    require(table == image.read(row["lsda"], len(table), ".gcc_except_table"), "permit LSDA")
    row["lsda_hex"] = table.hex()
    expected = [(ADD, 0x5ce5310), (ARC, 0x64e21f8), (MUTEX, 0x64e01f8),
                (ARC, 0x64e21f8), ("_Unwind_Resume", result.RESUME),
                ("core::panicking::panic_in_cleanup", result.PANIC)]
    slots = {0x64e21f8: 0x5ce88c0, 0x64e01f8: 0x5bb59d0, result.PANIC: 0x1680cab}
    for field, (label, ref) in zip(row["relocations"], expected, strict=True):
        off = field["offset"]
        require(symbol(obj, func[1], func[2], off) == (9 if ref in slots else 4, label),
                "permit symbol")
        require(PERMIT+off+4+struct.unpack_from("<i", code, off)[0] == ref, "permit binding")
        if ref in slots:
            require(image.relative[ref] == slots[ref], "GOT")
        field.update(symbol=label, reference=ref, destination=slots.get(ref, ref))
    row["raw_hex"] = body.hex()
    return row


def paths(body, base, frame, names, estimate):
    ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm_lite(body, base))
    require(ins[-1][0]+ins[-1][1] == base+len(body), "partial decode")
    edges = {}
    for role in ("submit", "add", "slow"):
        site, = [va for va, label in names.items() if label == role]
        region, = [r for r in frame["sites"] if r[0] <= site-base < r[0]+r[1]]
        require(region[2] and any(va == site and op == "call" for va, _, op, _ in ins), role)
        edges[role] = dict(site=site, region=region, pad=base+region[2])
    first, second = edges["add"]["pad"], edges["submit"]["pad"]
    require(first == edges["slow"]["pad"] and first < second, "separate unwind pads")
    tail = [(va, op, arg) for va, _, op, arg in ins if va >= first]
    prefix = [(va, op, arg) for va, op, arg in tail if va < second]
    suffix = tail[len(prefix):]
    calls = [(va, names.get(va)) for va, op, _ in prefix if op == "call"]
    require([n for _, n in calls] == ["pool", "result", "panic"], "release ownership")
    permit, = [va for va, label in names.items() if label == "permit"]
    after = [(va, names.get(va)) for va, op, _ in suffix if va <= permit and op == "call"]
    require([n for _, n in after] == ["worker", "permit"], "submit ownership")
    for branch, skip in [(prefix, calls[0][0]+6), (suffix, after[0][0]+(6 if base else 5))]:
        j = next(i for i, (_, op, _) in enumerate(branch) if op == "lock dec")
        require(branch[j+1][1] == "jne", "Arc count")
        require(int(branch[j+1][2], 16) == skip, "Arc skip")
    worker_dec = next(i for i, (_, op, _) in enumerate(suffix) if op == "lock dec")
    worker_load = suffix[worker_dec-1]
    require(worker_load[1] == "mov" and worker_load[2].startswith("rax, qword ptr [rsp"),
            "worker Arc address")
    k = next(i for i, (_, op, _) in enumerate(suffix) if op == "test")
    _, op, flag = suffix[k]
    reg, same = flag.split(", ")
    wide = {"bpl": "ebp", "r14b": "r14d"}[reg]
    require(reg == same and suffix[k+1][1] == "je" and
            suffix[k+1][0] < permit < int(suffix[k+1][2], 16), "permit guard")
    require(worker_dec < k and
            ("mov", f"{reg}, 1") in [(op, arg) for _, op, arg in suffix[:3]], "permit armed")
    clear, = [j for j, (_, op, arg) in enumerate(prefix) if (op, arg) == ("xor", f"{wide}, {wide}")]
    require(prefix[clear][0] == calls[1][0]+5 and prefix[clear+1][1] == "jmp"
            and int(prefix[clear+1][2], 16) == worker_load[0], "permit disarmed")
    checks = [(j, arg) for j, (_, op, arg) in enumerate(prefix)
              if op == "cmp" and arg.endswith(", 0x25")]
    require(len(checks) == int(estimate), "estimate result")
    if estimate:
        j = checks[0][0]
        require(prefix[j+1][1:] == ("je", hex(prefix[clear][0])), "success skips error")
    return dict(edges=edges, release_calls=calls, submit_calls=after, flag=reg,
                raw_cleanup=body[first-base:permit-base+5].hex())


def check(root, method, image, target):
    start, submit, output, expected = TARGETS[method]
    path, = sorted((root / method).glob("probe.probe.*.o"))
    data = path.read_bytes()
    obj = unwind.Object(data)
    ns, sec, pos, n = next(f for f in obj.functions() if "raw4poll" in f[0][0])
    body, _ = obj.body(sec, pos, n)
    code = target.body(start, image.fdes[start]-start)
    require(n == expected and n != len(code), "revisit poll extent")
    refs = {submit: "submit", 0x5ce5310: "add", 0x64e01f8: "slow", output: "result",
            0x64e21f8: "pool", 0x64e6f18: "worker", PERMIT: "permit", result.PANIC: "panic"}
    labels = {"submit": "submit", ADD: "add", MUTEX: "slow", ARC: "pool", DROP: "permit",
              "core::panicking::panic_in_cleanup": "panic",
              "<alloc::sync::Arc<probe::Worker>>::drop_slow": "worker",
              "core::ptr::drop_in_place::<probe::Output>": "result",
              "core::ptr::drop_in_place::<probe::Api>": "result"}
    compiled, linked = {}, {}
    for off, (kind, _, _) in obj.relocations(sec).items():
        if kind in (4, 9):
            _, label = symbol(obj, sec, pos, off-pos)
            if label in labels:
                compiled[off-pos-(1 if kind == 4 else 2)] = labels[label]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for va, size, op, _ in md.disasm_lite(code, start):
        if op == "call" and size in (5, 6):
            ref = va+size+struct.unpack_from("<i", code, va-start+size-4)[0]
            if ref in refs:
                linked[va] = refs[ref]
    require(image.relative[0x64e6f18] == 0x5a8e4c0, "worker GOT")
    gas = method == "estimate"
    frame = target.frame(start)
    observed = paths(code, start, frame, linked, gas)
    model = paths(body, 0, obj.frame(sec, pos), compiled, gas)
    bad = bytearray(code)
    flag = observed["flag"]
    pad = observed["edges"]["submit"]["pad"]
    for va, size, op, arg in md.disasm_lite(code[pad-start:], pad):
        if (op, arg) == ("mov", f"{flag}, 1"):
            bad[va-start+size-1] = 0
            break
    try:
        paths(bytes(bad), start, frame, linked, gas)
    except ValueError as error:
        require(str(error) == "permit armed", "guard control")
    else:
        raise ValueError("accepted disarmed submit")
    return dict(start=start, end=image.fdes[start], symbol=name(ns[0]), fde=frame["fde"],
                lsda=frame["lsda_va"], target_sha256=digest(code), target=observed,
                source_sha256=digest(body), source_length=n, source=model,
                probe_sha256=digest((root/"probe.rs").read_bytes()),
                witness=timing(obj, rpc.ELFFile(io.BytesIO(data)), image, target))


if __name__ == "__main__":
    image, target = readers.Image(), unwind.load_target()
    left, right = [Path(p)/"worker18" for p in sys.argv[1:3]]
    require(left.resolve() != right.resolve(), "distinct build directories")
    doc = dict(target_sha256=readers.SHA, resume=result.check_plt(image))
    for method in TARGETS:
        r = check(left, method, image, target)
        require(r == check(right, method, image, target), "worker build drift")
        doc[method] = r
        print(method, hex(r["start"]), r["source_length"], "/", r["end"]-r["start"],
              "submit/add pads", *(hex(r["target"]["edges"][k]["pad"]) for k in ("submit", "add")))
    require(doc["call"]["witness"] == doc["estimate"]["witness"], "permit drift")
    print(readers.SHA, "two builds, disarmed submit rejected, witness raw",
          doc["call"]["witness"]["raw_equal_bytes"], "/ 129")
    path = HERE/"worker.json"
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if "--write" in sys.argv:
        path.write_bytes(data)
    require(path.read_bytes() == data, "worker record drift")
