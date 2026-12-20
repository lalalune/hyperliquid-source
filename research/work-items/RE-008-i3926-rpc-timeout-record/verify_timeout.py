"""Bind the Linux #115 timeout diagnostic to its callers, row and socket serializer."""
import importlib.util
import io
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PREV = HERE.parent / "RE-008-i3926-borrowed-rpc-reports"
spec = importlib.util.spec_from_file_location("timeout_origins", PREV / "check_rpc.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
q, p, r, elf, require = prior.q, prior.p, prior.r, prior.elf, prior.require
stream = q.stream
ROW, SOCKET, CLOCK = prior.TIMEOUT, stream.socket.ENTRY, 0x4E3F110
p.DIRECT[ROW] = "records3put"
p.GOALS[ROW] = [
    0x64DF480, r.STAMP, r.FREE, r.ESC, SOCKET, r.ESC, r.FREE, r.DROP, r.FREE, p.LINE
] + [r.RES]*4 + [r.MSG, 0x64A1EE8, r.PANIC] + [r.RES]*5 + [q.R2, 0x64DF498, r.FREE, r.RESUME]


def origins():
    prior.origins()
    # Record staging from a 32-byte peer object and a temporary UTF-8
    # string. The allocation belongs to the server on return.
    prior.expect(prior.SERVER, {
        0x5A78278: "movups xmm0, xmmword ptr [rbx]",
        0x5A7827B: "movups xmm1, xmmword ptr [rbx + 0x10]",
        0x5A7827F: "movaps xmmword ptr [rsp + 0x1090], xmm1",
        0x5A78287: "movaps xmmword ptr [rsp + 0x1080], xmm0",
        0x5A782FA: "mov rax, qword ptr [rsp + 0xbb0]",
        0x5A78302: "mov qword ptr [rsp + 0x1b0], rax",
        0x5A7830A: "movups xmm0, xmmword ptr [rsp + 0xba0]",
        0x5A78312: "movaps xmmword ptr [rsp + 0x1a0], xmm0",
        0x5A78335: "movaps xmm0, xmmword ptr [rsp + 0x1080]",
        0x5A7833D: "movaps xmm1, xmmword ptr [rsp + 0x1090]",
        0x5A7836D: "mov rsi, qword ptr [rsp + 0x1a0]",
        0x5A78375: "test rsi, rsi",
        0x5A78378: "je 0x103a",
        0x5A7837A: "mov rdi, qword ptr [rsp + 0x1a8]",
        0x5A78382: "xor edx, edx",
    })
    cleanup = r.read(0x5A78384, 6)
    require(cleanup[:2] == b"\xff\x15" and r.destination(cleanup, 0x5A78384, 2) == r.FREE
            and r.dyn[r.FREE] == p.GOT[r.FREE][0], "post-report string release")
    prior.expect(CLOCK, {
        CLOCK+0x11: "mov r15, rdx",
        CLOCK+0x2D: "mov dword ptr [rsp + 0x80], eax",
        CLOCK+0x37: "mov qword ptr [rsp + 0x78], rax",
        CLOCK+0x3C: "mov qword ptr [rsp + 0x88], r15",
        CLOCK+0x154: "lea rdx, [rsp + 0x78]",
    })
    prior.expect(ROW, {
        ROW+0xF1: "mov rbp, qword ptr [r15 + 0x28]",
        ROW+0x148: "mov rsi, r15",
        ROW+0x15F: "mov r15, qword ptr [r15 + 0x40]",
        ROW+0x2A1: "cmp rsi, r12",
        ROW+0x2A4: "je 0x418",
        ROW+0x2AA: "mov byte ptr [r15 + rax], 0xa",
        ROW+0x2AF: "inc r12",
        ROW+0x430: "mov r15, qword ptr [rsp + 8]",
        ROW+0x435: "mov rax, qword ptr [rsp + 0x10]",
        ROW+0x43A: "jmp 0x2aa",
    })
    for off, dest in ((0x68, r.STAMP), (0x11E, r.ESC), (0x1BA, r.ESC),
                      (0x2C0, p.LINE), (0x42B, q.R2)):
        prior.edge(ROW, ROW+off, dest)
    for slot in (r.COPY, r.RESUME):
        p.import_at(stream.target(), slot, q.IMPORTS[slot])



def verify_function(app, target, addr, key, obj, sec, linked, names):
    """Use both placements. Only direct local calls and known GOT slots occur here."""
    require(app.symbols[key] == addr, f"callee {target:#x}")
    raw = obj.section(sec)
    ref = r.body(target)
    require(len(raw) == len(ref), f"callee extent {target:#x}")
    live = app.body(addr, len(raw))
    frame = q.frame(obj, sec, app, addr, target)
    fields = []
    for (off, (kind, i, add)), dest in zip(sorted(obj.relocations(sec).items()),
                                           q.GOALS[target], strict=True):
        rule, role = q.role(dest)
        label = obj.symbol(i)
        require((kind, add) == (rule, -4) and role in label, f"role {dest:#x}")
        actual = r.destination(live, addr, off)
        p.bind(linked, dest, actual)
        if dest in q.GOT:
            require(r.dyn[dest] == q.GOT[dest][0] and app.slots[actual] == label, "GOT")
        elif dest in q.IMPORTS:
            require(label == q.IMPORTS[dest], "import")
            p.import_at(app, actual, label)
        else:
            symbol = p.symbol(label)
            require(dest in q.DIRECT and app.symbols[symbol] == actual, "local callee")
            p.bind(names, dest, symbol)
        fields.append(dict(offset=off, width=4, kind=kind, addend=add, role=role, destination=dest))
    require(q.place(raw, target, fields, (addr, linked)) == live, "callee local placement")
    require(q.place(raw, target, fields) == ref, "callee node placement")
    print("callee", hex(target), len(raw), "fields", len(fields), "sites", len(frame["sites"]),
          r.sha(raw), r.sha(ref))


def control(folder, *, many):
    """A 12-unit build matches the clock. Neither control matches the row."""
    app = elf.Image((folder / "hl").read_bytes())
    funcs, _ = q.object_row(sorted(folder.glob("hl.node.*.o")))
    clock, = [n for n in funcs if "4diag6expiry17h" in n]
    (obj, sec), = funcs[clock]
    (off, writer), = [(off, p.symbol(obj.symbol(i))) for off, (kind, i, add) in
                      obj.relocations(sec).items() if (kind, add) == (4, -4) and
                      "records3put" in obj.symbol(i)]
    live = app.body(app.symbols[clock], len(obj.section(sec)))
    require(live[off-1] == 0xE8 and r.destination(live, app.symbols[clock], off)
            == app.symbols[writer], "control clock to row")
    (owner, index), = funcs[writer]
    row = owner.section(index)
    require(len(row) == (1178 if many else 1148) and len(row) != len(r.body(ROW)),
            "negative writer extent")
    if many:
        verify_function(app, CLOCK, app.symbols[clock], clock, obj, sec, {ROW: app.symbols[writer]},
                        {ROW: writer})
    print("control", "twelve units" if many else "default load PRE",
          "clock", len(obj.section(sec)), "row", len(row), r.sha(row))


def inspect(folder):
    node, app = stream.target(), elf.Image((folder / "hl").read_bytes())
    obj, funcs, name = stream.locate(folder, "4diag6expiry")
    fo = elf.Object(next(folder.glob("hl.node.*.o")).read_bytes())
    for caller in ("4diag6expiry", "4diag9expiry_at"):
        require(p.row_edge(obj, funcs, caller, app) == name, "differing timeout rows")
    linked, names = {}, {ROW: name}
    body, report = p.inspect_one(ROW, obj, fo, funcs[name], name, names, node, app, linked, 0)
    for a in (r.STAMP, r.DISPLAY, r.DROP, *r.METHODS.values(), r.ESC):
        key = names[a]
        p.inspect_one(a, obj, fo, funcs[key], key, names, node, app, linked, 0)
    line = names[p.LINE]
    owners = []
    for path in folder.glob("hl.base.*.o"):
        data = path.read_bytes()
        aux = elf.Object(data)
        for keys, idx, _, _ in aux.functions():
            if line in keys:
                owners.append((aux, ELFFile(io.BytesIO(data)), idx))
    (aux, base, idx), = owners
    p.inspect_one(p.LINE, base, aux, base.get_section(idx), line, names, node, app, linked, 0)
    socket_hash = stream.socket_check(folder, names[SOCKET], node, app, linked)
    funcs, _ = q.object_row(sorted(folder.glob("hl.base.*.o")))
    for target in (q.R2, q.GROW2):
        key = names[target]
        (owner, sec), = funcs[key]
        verify_function(app, target, linked[target], key, owner, sec, linked, names)
    require(len(set(linked.values())) == len(linked), "aliased endpoints")
    require(linked[r.RES] != linked[q.R2], "two reserve specializations")
    for a in (r.RES, q.R2):
        print("reserve", hex(a), app.frame(linked[a])["range"], node.frame(a)["range"])
    require((app.frame(linked[r.RES])["range"], node.frame(r.RES)["range"]) == (127, 142),
            "JSON reserve control")
    print("timeout", len(body), "fields", len(report["relocations"]), "sites", len(report["sites"]))
    return body, dict(sha256=r.SHA, records=[report], socket_object_sha256=socket_hash)
