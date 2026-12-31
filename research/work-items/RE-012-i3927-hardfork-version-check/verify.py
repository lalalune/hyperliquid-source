"""RE-012 #3927. The comparison of hardfork versions at the start of node #115, 0x595aff0, in both run modes. The target is never run."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("startup_panic", HERE.parent/"RE-012-i3927-validator-home-checks/startup_panic.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
L, check, target = S.L, S.check, S.target
spec = importlib.util.spec_from_file_location("x86_115", HERE.parents[2]/"tools/x86_115.py")
x = importlib.util.module_from_spec(spec)
spec.loader.exec_module(x)

CHECK, SLOT = 0x595aff0, 0x64e7468
PATH, LOAD, RESOLVE, ERROR, DROP, FREE = 0x59429e0, 0x50db530, 0x50d9c50, 0x5966e00, 0x5955f30, 0x64df4a0
KEY, RELEASES, ALERTER = 0x64b6818, 0x15a20a0, 0x5a35f50
STATE, DISPATCH = x.HEAP_BASE+0x1000, 0x2ae1690
# The two startup futures. `states` is the table of the state byte, `inner` that of a validator state.
# `wallet` is the call of the wallet checks, `box` the load of the state word, `local` the restore.
FUTURES = [
    dict(future=0x2af0660, mode=0x2af06d9, validator=0x2af07eb, wallet=0x2af0df0, local=(0x2af072f, 0x2af45f0),
         join=(0x2af353e, 0x2af07b2), word=(0x2af07b2, "mov rsi, qword ptr [r14 + 0x18]"), call=0x2af07ba,
         good=(0x2af07c0, 0x2af07c7, 0x2af3815), panic=0x2af38e1, states=0x6042a8, inner=0x6042bc, store=(0x2af2438, 0x2af07e4),
         frames=[(0x2af0660, 0x2aec151, 0x2aeaef0), (0x2aeaef0, 0x2ae4627, 0x2ae41e0), (0x2aeaef0, 0x2ae548c, 0x2ae41e0), (0x2ae41e0, 0x2ae1a47, DISPATCH)]),
    dict(future=0x2cbbbe0, mode=0x2cbbc5e, validator=0x2cbbdfb, wallet=0x2cbc3f5, local=(0x2cbc4b4, 0x2cc1120),
         join=(0x2cbeb8e, 0x2cbc52d), word=(0x2cbc52d, "mov rsi, qword ptr [r14 + 0x18]"), call=0x2cbc535,
         good=(0x2cbc53b, 0x2cbc53e, 0x2cbee73), panic=0x2cbef3f, states=0x60bc10, inner=0x60bc34, store=(0x2cbdb10, 0x2cbc563),
         frames=[(0x2cbbbe0, 0x2cb7771, 0x2cb6500), (0x2cb6500, 0x2cde6f4, 0x2cde430), (0x2cb6500, 0x2cdf58b, 0x2cde430), (0x2cde430, 0x2ae1eeb, DISPATCH)]),
]
VALUES = [0, 1, 2, 108, 109, 110, (1 << 32)-1, 1 << 32, (1 << 63)-1, 1 << 63, (1 << 64)-1]


class Check(x.Machine):
    """0x595aff0 with stand-ins for its callees. `metadata` and `version` are an error or a value."""

    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        relative = img.relative()
        check(relative[KEY] == 0x9383c5 and img.blob[img.offset(0x9383c5):][:13] == b"node_metadata", "key")
        self.memory.statics = {FREE: relative[FREE], 0x64e0a98: relative[0x64e0a98]}
        self.slots[relative[FREE]] = lambda m: self.log.append("free path")
        self.calls = {PATH: self.path, LOAD: self.load, RESOLVE: self.resolve, ERROR: self.error,
                      DROP: lambda m: self.log.append("drop metadata")}

    def put(self, *words):
        if len(words) == 2 and not isinstance(words[1], int):
            self.memory.put_bytes(*words)
        else:
            super().put(*words)

    def path(self, m):
        check(m.regs[x.RSI] == KEY, "path key")
        self.memory.put_bytes(m.regs[x.RDI], struct.pack("<3Q", 8, STATE, 8))
        self.log.append("path")

    def load(self, m):
        check((m.regs[x.RSI], m.regs[x.RDX]) == (STATE, 8), "path of the file")
        head = (1 << 63, 0xe1) if self.case["metadata"] == "error" else (5, 0xda7a)
        self.memory.put_bytes(m.regs[x.RDI], struct.pack("<15Q", *head, *range(0x70, 0x7d)))
        self.log.append("read")

    def resolve(self, m):
        words = struct.unpack("<15Q", m.memory.bytes_at(m.regs[x.RSI], 120))
        check(words == (5, 0xda7a, *range(0x70, 0x7d)), "metadata")
        check((m.regs[x.RDX], m.regs[x.RCX]) == (self.case["chain"], 0), "arguments of the resolver")
        failed = self.case["version"] == "error"
        body = [1, 0xe2] if failed else [0, 0]
        self.memory.put_bytes(m.regs[x.RDI], struct.pack("<7Q", *body, 0, 0, 0, 0, 0 if failed else self.case["version"]))
        self.log.append("resolve")

    def error(self, m):
        at, args, text = m.regs[x.RDI], m.regs[x.RSI], ""
        values = [struct.unpack("<2Q", m.memory.bytes_at(args+16*i, 16)) for i in range(2)]
        check({show for _, show in values} == {0x1689420}, "number formatter")
        values = iter(str(m.memory.read(value, 8)) for value, _ in values)
        while (n := m.memory.read(at, 1)) != 0:
            at += 1
            if n == 0xc0:
                text += next(values)
            else:
                check(n < 0x80, "template")
                text += m.memory.bytes_at(at, n).decode()
                at += n
        self.text = text
        m.regs[x.RAX] = 0xe3

    def outcome(self, case):
        self.case, self.log, self.text = case, [], None
        self.memory.reset()
        self.run(CHECK, {x.RDI: case["chain"] | 0xabcd00, x.RSI: case["state"]})
        code = self.regs[x.RAX]
        ending = {0: "goes on", 0xe1: "metadata error", 0xe2: "version error", 0xe3: self.text}.get(code, hex(code))
        return ending, ", ".join(self.log)


def cases():
    for state in VALUES:
        for version in VALUES:
            yield dict(state=state, version=version, metadata="read", chain=3)
    for chain in range(4):
        yield dict(state=109, version=109, metadata="read", chain=chain)
        yield dict(state=109, version="error", metadata="read", chain=chain)
        yield dict(state=109, version=109, metadata="error", chain=chain)


def emulate(img, patches=None):
    machine, rows = Check(img, patches), []
    for case in cases():
        ending, log = machine.outcome(case)
        if case["metadata"] == "error":
            want = "metadata error", "path, read, free path"
        elif case["version"] == "error":
            want = "version error", "path, read, free path, resolve, drop metadata"
        else:
            same = case["state"] == case["version"]
            text = f"unexpected state hardfork version: {case['state']}, expected hardfork version: {case['version']}"
            want = "goes on" if same else text, "path, read, free path, resolve, drop metadata"
        check((ending, log) == want, f"case {case}: {ending}, {log}")
        rows.append((case, ending))
    return rows


def reach(code, starts, avoid=()):
    """The instructions after `starts` in normal flow. A call returns, an indirect jump leaves."""
    todo, seen = list(starts), set()
    while todo:
        at = todo.pop()
        if at in seen or at not in code or at in avoid:
            continue
        seen.add(at)
        ins = code[at]
        if ins.mnemonic.startswith("j") and ins.operands[0].type == L.X86_OP_IMM:
            todo.append(ins.operands[0].imm)
        if ins.mnemonic not in ("jmp", "ud2", "ret"):
            todo.append(at+ins.size)
    return seen


def text(ins):
    return f"{ins.mnemonic} {ins.op_str}"


def future(img, f):
    code = {i.address: i for i in img.insns(f["future"])}
    entry = lambda at, n: at+struct.unpack("<i", img.read(at+4*n, 4))[0]  # noqa: E731
    fresh = entry(f["states"], 0)
    # The byte 2 is run-non-validator. It alone skips the jump to the other arm.
    ins = code[f["mode"]]
    check(ins.mnemonic == "cmp" and ins.operands[1].imm == 2 and ins.op_str.startswith(("dl", "cl")), "mode")
    after = code[f["mode"]+ins.size]
    check(after.mnemonic == "jne" and target(img, after) == f["validator"], "arm of the validator")
    check(f["mode"] in reach(code, [fresh]), "first state")

    # Both arms meet at the load of the version word (+0x18) of the state.
    calls = {at for at, i in code.items() if i.mnemonic == "call" and i.operands[0].type == L.X86_OP_MEM
             and i.operands[0].mem.base == L.X86_REG_RIP and img.rip_target(i, i.operands[0]) == SLOT}
    check(calls == {f["call"]}, "calls of the check")
    site, callee = f["local"]
    check(target(img, code[site]) == callee, "restore")
    check(text(code[f["word"][0]]) == f["word"][1], "version word")
    at, to = f["join"]
    check(code[at].mnemonic == "jmp" and target(img, code[at]) == to and f["call"] in reach(code, [to]), "join")
    validator = [f["validator"], entry(f["inner"], 3)]
    check(at in reach(code, validator+[f["wallet"]+5]), "way of the validator")
    check(target(img, code[f["wallet"]]) == 0x24b7920, "wallet checks")
    before = reach(code, validator, {f["wallet"]})
    check(at not in before and f["call"] not in before, "a way around the wallet checks")

    # Only a zero goes on, and only then can the future complete (state byte 1).
    test, branch, bad = f["good"]
    check(text(code[test]) == "test rax, rax" and code[branch].mnemonic == "jne" and target(img, code[branch]) == bad, "test")
    store, one = f["store"]
    check(text(code[store]) == "mov byte ptr [rbx + 0x21], al" and text(code[one]) == "mov al, 1", "completed state")
    ones = [a for a, i in code.items() if text(i) == "mov al, 1" and store in reach(code, [a+i.size]) and a+i.size in code
            and code[a+i.size].mnemonic == "jmp" and target(img, code[a+i.size]) == store]
    check(ones == [one], "completions")
    starts = [entry(f["states"], n) for n in (0, 3, 4)]+validator
    check(one not in reach(code, starts, {f["call"]}), "a completion without the check")

    panic = code[f["panic"]]
    check(f["panic"] in reach(code, [bad], {test}) and target(img, panic) == 0x1680e80, "panic")
    near = [code[a] for a in sorted(code) if bad <= a <= f["panic"]]
    leas = {img.rip_target(i, i.operands[1]) for i in near if i.mnemonic == "lea" and i.operands[1].mem.base == L.X86_REG_RIP}
    check(0x43bcbc in leas and 0x2600610 in leas, "text of the panic")
    check(img.read(0x43bcbc, 40) == b"\x25failed to validate hardfork version: \xc0\0", "template of the panic")
    wheres = [s for s in leas if img.slot(s)]
    check(len(wheres) == 1, "location")
    file, (size, line, column) = img.slot(wheres[0])[1], struct.unpack("<QII", img.read(wheres[0]+8, 16))
    where = f"{img.read(file, size).decode()}:{line}:{column}"
    check(where == "node/src/startup.rs:60:21", "place of the panic")

    # No frame up to main catches it, and the runtime is dropped on the way.
    fde = img.fde_at(f["panic"])
    check(img.row_class(fde, f["panic"]+panic.size)[0] == "cleanup", "own frame")
    for callee, site, caller in f["frames"]:
        frame = {i.address: i for i in img.insns(caller)}
        kind, pad, _ = img.row_class(img.fde_at(site), site+frame[site].size)
        check(target(img, frame[site]) == callee and kind == "cleanup", f"frame {site:#x}")
    check(S.reaches(img, pad, S.RESUME, None) and not S.reaches(img, pad, S.RESUME, S.DROP_RUNTIME), "drop of the runtime")
    return dict(future=hex(f["future"]), place=where, state_word="+0x18")


def verify(img, blob, patches=None):
    rows = emulate(x.Image(blob), patches)
    S.verify(img)
    out = [future(img, f) for f in FUTURES]
    refs = img.refs_many([CHECK, KEY, RESOLVE, RELEASES, 0x2adce40])
    sites = lambda f: {at for kind, at, _ in refs[f] if kind != "word"}  # noqa: E731
    check(sites(CHECK) == {f["call"] for f in FUTURES}, "callers of the check")
    check({img.fde_at(a)["start"] for a in sites(KEY) | sites(RESOLVE)} == {CHECK}, "readers of the metadata")
    # The step after a freeze is in the restore of both modes.
    check(sites(0x2adce40) == {0x2af4797, 0x2b41c63}, "callers of the restore")
    # The other text, "is newer than binary hardfork version", is for a release on the server.
    check({img.fde_at(a)["start"] for a in sites(RELEASES)} == {ALERTER}, "caller of the release records")
    return rows, dict(cases=len(rows), refused=sum(e.startswith("unexpected") for _, e in rows), futures=out)


# (instruction, its bytes, new bytes, error, what it stands for)
CONTROLS = [
    (0x595b10b, "7505", "7205", "case", "refuses lower versions only"),
    (0x595b10b, "7505", "7705", "case", "refuses higher versions only"),
    (0x595b060, "0f80f0000000", "0f81f0000000", "case", "an unread file"),
    (0x595b0fa, "488b442440", "488b442438", "case", "another word of the metadata"),
    (0x2af353e, "e96fd2ffff", "e98ad2ffff", "join", "a validator that skips the check"),
    (0x2cbeb8e, "e99ad9ffff", "e9b1d9ffff", "join", "the same in the other future"),
    (0x2af07c7, "0f8548300000", "0f8448300000", "test", "a panic for equal versions"),
    (0x2af07b2, "498b7618", "498b7610", "version word", "initial_height in place of the version"),
]


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--save", action="store_true")
    save = args.parse_args().save
    blob = (HERE.parents[2]/"artifacts/node/115/hl-node").read_bytes()
    img = L.Image(blob)
    rows, record = verify(img, blob)
    table = "state\trelease\tend\n"+"".join(f"{c['state']}\t{c['version']}\t{e}\n" for c, e in rows[:len(VALUES)**2])
    if save:
        (HERE/"versions.tsv").write_text(table)
    check((HERE/"versions.tsv").read_text() == table, "versions.tsv")
    record["controls"] = []
    for at, old, new, error, what in CONTROLS:
        where = img.off(at)
        check(blob[where:where+len(old)//2].hex() == old, f"control {at:#x} {blob[where:where+8].hex()}")
        changed = blob[:where]+bytes.fromhex(new)+blob[where+len(new)//2:]
        try:
            verify(L.Image(changed, check_digest=False), changed)
        except ValueError as failure:
            check(str(failure).startswith(error), f"control {at:#x}: {failure}")
        else:
            raise ValueError(f"insensitive {at:#x}")
        record["controls"].append(dict(va=hex(at), what=what, rejected=error))
    print(json.dumps(record, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
