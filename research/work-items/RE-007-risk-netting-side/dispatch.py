"""RE-007 #3916. Compare the whole netting caller across the changed drop layout."""
from pathlib import Path
import struct
import subprocess
import tempfile

from force import A, decode, elf, events, joined, link, need, uw

HERE = Path(__file__).resolve().parent
FLAGS = ["-Cllvm-args=-static-likely-prob=60", "-Cllvm-args=-disable-machine-cse"]


def build(root, args, flags, *, delta=False, mark_weight=None, source=events.source):
    src = source(root)
    code = src.read_text()
    begin = code.index("    let Position { leverage")
    end = code.index("const _: ()", begin)
    code = (code[:begin].replace("notional_limit();", "gap_limit();")
            + (HERE/"dispatch.rs").read_text() + code[end:])
    if delta:
        product = "product(c.mark.get(), delta)?"
        need(code.count(product) == 1, "delta product")
        code = code.replace(product, (HERE/"delta.rs").read_text())
    lib_flags = []
    extra = ""
    if mark_weight is not None:
        need(not delta, "conflicting products")
        begin = code.index("    let change = if tag == 0")
        end = code.index("    let rest = {", begin)
        code = code[:begin] + """    let mark = convert::cross_mark(tag, c.mark)?;
    let change = if tag == 0 { mark.checked_mul(delta)? } else { 0 };
""" + code[end:]
        extra = (HERE/"mark.rs").read_text()
        if mark_weight:
            lib_flags.append(f"-Cllvm-args=-likely-branch-weight={mark_weight}")
    src.write_text(code.replace("i64::try_from(sum.margin).unwrap()", "convert::convert(sum.margin)")
                   .replace("i64::try_from(*c.qty).unwrap()", "convert::qty::qty(*c.qty)"))
    lib = root/"convert.rs"
    lib.write_text((events.P/"convert.rs").read_text().replace("mod qty", "pub mod qty") + extra)
    subprocess.run(link.LIB + lib_flags + [f"--remap-path-prefix={root}=netting", "--crate-name", "convert",
                               lib, "--out-dir", root], check=True)
    subprocess.run(link.SIDE + args + flags + ["--extern", "convert="+str(root/"libconvert.rlib"),
                                              src, "--out-dir", root], check=True)
    archive = root/"libside.a"
    units = []
    for name in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if name.startswith("side.side."):
            data = subprocess.check_output(["ar", "p", archive, name])
            funcs = elf.functions(data)
            if "side" in funcs:
                units.append((data, *funcs["side"]))
    (data, body, fields), = units
    obj = uw.Object(data)
    (_, sec, off, size), = [f for f in obj.functions() if "side" in f[0]]
    frame = obj.frame(sec, off)
    need(len(body) == size == frame["range"], "whole symbol")
    return body, fields, frame


# Object [start,end), target start. Separate the two unpaired jumps,
# the first add's long/short jump and the redundant pre-SAR addition.
RUNS = [(0, 0x1d4, 0), (0x1d4, 0x1de, 0x289), (0x1de, 0x27a, 0x1d9),
        (0x27f, 0x291, 0x277), (0x29a, 0x316, 0x293)]
SITES = {pc: (dest, role) for pc, dest, role in joined.SITES}
MARKERS = {"lookup": "IndexMap", "update": "math10transition", "report": "14overflow_event",
           "discard": "errors..Error", ".rodata": "anon."}


def field(r, pc, ins, dest, role):
    kind = 4 if role in ("lookup", "update", "discard") else 9 if ins.mnemonic == "call" else 2
    marker = "anon." if pc >= 0x2c5 and role == ".data.rel.ro" else MARKERS.get(role, role)
    need((r["width"], r["kind"], r["addend"]) ==
         (4, kind, 116 if dest == 0x64fdaf8 else -4) and marker in r["symbol"], ("RELA", pc, r))


def compare(body, raw, fields, verbose=False):
    x, y = decode(body), decode(raw)
    need((len(body), len(raw), len(x), len(y)) == (790, 783, 182, 181), "extent")
    pairs = {}
    for start, stop, base in RUNS:
        need(start in x and (stop in x or stop == len(body)), "object boundary")
        for a in x:
            if start <= a < stop:
                pairs[a] = base+a-start
    need(set(x)-pairs.keys() == {0x27a, 0x291, 0x296} and len(pairs) == 179, "object partition")
    need(set(pairs.values()) <= y.keys(), "target boundaries")
    need(set(y)-set(pairs.values()) == {0x1d4, 0x275}, "target partition")
    # Subtraction falls through to the common call only in Rust. The
    # second addition falls through to that same call only in the ELF.
    for ins, at, dest, width in [(x, 0x27a, 0x1d4, 5), (x, 0x291, 0x1d4, 5),
                                  (y, 0x1d4, 0x289, 5), (y, 0x275, 0x289, 2)]:
        j = ins[at]
        need(j.mnemonic == "jmp" and j.size == width and j.operands[0].imm == dest, "drop edge")
    need(body[0x296:0x29a] == bytes.fromhex("488d140b"), "extra lea rdx,[rbx+rcx]")
    rel = {r["offset"]: r for r in fields}
    used, seen, jumps, aliases = set(), set(), [], {}
    for a, b in pairs.items():
        i, j = x[a], y[b]
        need(i.size == j.size and i.mnemonic == j.mnemonic, ("form", a, b))
        if b in SITES:
            off = a+i.size-4
            need(off in rel and i.bytes[-4:] == bytes(4) and i.bytes[:-4] == j.bytes[:-4], "operand")
            dest, role = SITES[b]
            r = rel[off]
            field(r, b, i, dest, role)
            need(A+b+j.size+struct.unpack("<i", j.bytes[-4:])[0] == dest, "destination")
            need(aliases.setdefault(dest, r["symbol"]) == r["symbol"], "repeated symbol")
            used.add(off)
            seen.add(b)
            if verbose:
                print("field", hex(off), r["kind"], r["addend"], hex(A+b), hex(dest), role)
        elif i.mnemonic.startswith("j"):
            # The accumulator overflow enters the extra LEA before the shared SAR.
            u, v = i.operands[0].imm, j.operands[0].imm
            need((i.bytes[:-i.imm_size] == j.bytes[:-j.imm_size]) and
                 (pairs.get(u) == v or (a, u, v) == (0x182, 0x296, 0x293)), "branch")
            if u != v:
                jumps.append((hex(a), hex(u), hex(v)))
        else:
            need(i.bytes == j.bytes, ("raw", a, b))
    need(used == rel.keys() and seen == SITES.keys() and len(fields) == 26, "field coverage")
    need(aliases[events.GAP] != aliases[events.NTL], "distinct report locations")
    need(len(set(aliases.values())) == len(aliases)-1 and
         aliases[0x64fda80] == aliases[0x64fdaf8], "EMPTY and state are the sole alias")
    if verbose:
        print("changed jump destinations (object PC, object destination, node offset)", jumps)
        print("stack instructions", sum("rsp" in i.op_str for i in x.values()))
        print("raw prefix", sum(a == b for a, b in zip(body[:0x1d4], raw[:0x1d4])), "/ 468")


def main():
    t = elf.Target()
    raw = t.read(A, t.fde_extent(A))
    target = uw.load_target().frame(A)
    print("RE-007 #3916 node #115", elf.TARGET_SHA256, hex(A), hex(A+len(raw)))
    print(*link.LIB)
    print(*link.SIDE, *FLAGS)
    args = events.deps()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        control, refs, _ = build(Path(tmp)/"control", args, FLAGS[:1])
        ops = decode(control)
        need(len(control) == 781 and len(ops) == 181 and len(refs) == 26 and
             ops[0x153].op_str == "ebx, ebx" and ops[0x297].mnemonic == "sar", "CSE control")
        print("machine CSE enabled", len(control), elf.sha(control), control.hex())
        first = build(Path(tmp)/"first", args, FLAGS)
        need(first == build(Path(tmp)/"second", args, FLAGS), "two builds")
    body, fields, frame = first
    print("object", len(body), elf.sha(body), body.hex())
    print("target", len(raw), elf.sha(raw), raw.hex())
    need(target["range"] == len(raw) and all(frame[k] == target[k] for k in frame
         if k not in ("start", "range")), "unwind")
    print("CIE", frame["cie"].hex(), "CFA", frame["cfa"].hex())
    compare(body, raw, fields, True)
    controls(body, raw, fields)


def controls(body, raw, fields):
    def reject(*args):
        try:
            compare(*args)
        except ValueError:
            return
        raise ValueError("corruption accepted")

    for i in range(len(fields)):
        bad = fields.copy()
        bad[i] = dict(fields[i], kind=1)
        reject(body, raw, bad)
    for i, data in enumerate((body, raw)):
        args = [body, raw, fields]
        args[i] = data[:-1]
        reject(*args)
        for offset, byte in enumerate(data):
            args[i] = data[:offset] + bytes([byte ^ 1]) + data[offset+1:]
            reject(*args)
    print("rejected 790 object and 783 target low-bit flips, two truncations, 26 wrong RELA kinds")



if __name__ == "__main__":
    main()
