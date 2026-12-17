"""RE-009. Distinguish three release sites for an optional route writer."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/("RE-009-node115-"+p)) for p in (
    "db-router-callers", "current-evm-snapshot", "loaded-evm-tables")]
from verify_index import callers, DROPS
from verify_save import (Object, SHA256, compare, decode, import_name, load_image, relative,
                         require, sha, signed)
from verify_load import ROWS, FREE, UNWIND, DB, PANIC, WRITER, SOME

RPC, REGISTER, CLOSE = 0x5b1f1c0, 0x64e10a0, 0x64dfe78
# Writer drop, optional buffer cleanup, registration cleanup and final BufWriter::drop.
GROUPS = [(WRITER, 0x3cef1c0, 0x3d0ef60, 0x41d42a0),
          (SOME, 0x38eb5c0, 0x38fa090, 0x41d42a0),
          (RPC, 0x5b0b790, 0x5b20840, 0x582c410)]
BUF = "option..Option$LT$std..io..buffered..bufwriter..BufWriter$LT$std..fs..File"
REG = "node115_base..registration..Registration"
DAILY = "node115_base..daily_liner..DailyLiner"
SLOTS = {FREE: (0x635de30, "_rjem_sdallocx"), REGISTER: (0x1570bf0, "registration..Registration"),
         CLOSE: (None, "close")}
DIRECT = {d: "bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop"
          for _, _, _, d in GROUPS}
DIRECT[UNWIND] = "_Unwind_Resume"


def sources(release, name):
    deps = release/"deps"
    binary = release/name
    stem, = [p.name for p in deps.glob(name.replace("-", "_")+"-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    result = {}
    for path in deps.glob(stem+"."+name.replace("-", "_")+".*.rcgu.o"):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        if name == "route-writer" and not any(DAILY in s and "drop_in_place" in s
                                               for s, _, _ in obj.functions.values()):
            continue
        for sec, (symbol, body, _) in obj.functions.items():
            if live.get(symbol) != len(body):
                continue
            if (DIRECT[0x582c410] in symbol or
                    ("drop_in_place" in symbol and
                     any(s in symbol for s in (REG, DAILY, BUF, "route_writer..Route")))):
                require(symbol not in result, "ambiguous object")
                result[symbol] = obj, sec
    return result, live


def select(funcs, token):
    pair, = [pair for name, pair in funcs.items() if token in name]
    return pair


def edges(pair):
    obj, sec = pair
    return [sym.removeprefix(".text.") for _, _, _, (sym, _, _) in obj.edges(sec)]


def trace(im, md):
    rel, sites = im.relative(), callers(im)
    require(import_name(im, CLOSE) == "close" and
            import_name(im, relative(im, UNWIND, b"\xff\x25"), True) == "_Unwind_Resume",
            "dynamic imports")
    require(rel[DB] == 0x1697b60 and rel[PANIC] == 0x1680cab, "Arc and panic")
    examined = {}

    def inspect(start):
        code, ins = decode(im, md, start)
        refs = {}
        for i in ins:
            if i.mnemonic not in ("call", "jmp"):
                continue
            if i.imm_size == 4:
                dest = i.operands[0].imm
                if start <= dest < start+len(code):
                    continue
            elif i.disp_size == 4 and "rip" in i.op_str:
                dest = i.address+i.size+i.disp
            else:
                continue
            refs[i.address] = dest
        examined[start] = dict(end=start+len(code), sha256=sha(code), references=refs)
        return {i.address-start: i.mnemonic+" "+i.op_str for i in ins}, list(refs.values())

    for writer, buf, token, slow in GROUPS:
        ins, refs = inspect(writer)
        require(refs == [0x14c3950, 0x1533e80, 0x14c4d00, slow, FREE, CLOSE, FREE, FREE,
                         REGISTER, FREE, FREE, CLOSE, FREE, UNWIND, buf, FREE, FREE, token,
                         UNWIND, PANIC, PANIC], "writer release chain")
        shift = 10 if writer == WRITER else 0
        if shift:
            require(ins[8] == "cmp qword ptr [rdi], 0" and ins[12].startswith("js "), "presence")
        require(ins[0xd+shift] == "cmp rax, qword ptr [rdi + 0x48]" and
                ins[0x13+shift] == "lea r14, [rbx + 0x48]" and
                ins[0x42+shift] == "cmp qword ptr [rbx + 0x60], rax" and
                ins[0x69+shift] == "mov edi, dword ptr [rbx + 0x7c]" and
                ins[0x9a+shift] == "lea r14, [rbx + 0x18]", "writer fields")
        inspect(slow)
    for parent in (0x14c3950, 0x1533e80, 0x14c4d00, rel[REGISTER]):
        inspect(parent)
    for i, (_, _, _, early, late, tree) in enumerate(ROWS):
        for start, writer, end in [(early, WRITER, tree), (late, SOME, tree),
                                   (DROPS[i], RPC, sites[i+3]["tree_drop"])]:
            ops, refs = inspect(start)
            require(refs == [FREE, DB, writer, end, writer, end, UNWIND, PANIC], "route drop")
            if writer != WRITER:
                require(all(ops[x] == "cmp qword ptr [rbx + 0x48], 0" and
                            ops[x+5].startswith("js ") for x in (0x30, 0x64)), "route signs")
    return dict(sites=sites, fdes=examined)


def verify(release):
    im = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    obs, rel = trace(im, md), im.relative()
    files, file_live = sources(release, "release-buffer")
    routes, route_live = sources(release, "route-writer")
    buf, token, daily = select(files, BUF), select(routes, REG), select(routes, DAILY)
    def name(pair):
        return pair[0].functions[pair[1]][0]

    # Already counted in the rust-std census. Check the RPC caller's actual
    # destination separately from the two distinct EVM builds.
    obj, sec = files[edges(buf)[0]]
    symbol, code, fields = obj.functions[sec]
    reference, _ = decode(im, md, 0x582c410)
    masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
    hits = compare(code, reference, masks)
    require(hits["relocation_qualified"] and len(code) == 442, "RPC buffered drop")
    expected = [0x64dffc0, 0x64dffc8, 0x57e1970, 0x64df568, 0x64b0ba0, 0x64df568,
                0x64b0ba0, 0x57e1970, 0x64c34d0, 0x64df570, 0x64c3960, 0x64df570,
                0x64c3960, 0x64df570, 0x64df578, UNWIND, PANIC]
    for (o, k, a, (sym, _, pos)), va in zip(obj.edges(sec), expected, strict=True):
        require(a == -4 and pos == 0 and 0x582c410+o+4+signed(reference, o) == va, "RPC operand")
        if k == 9:
            if va in rel:
                require(rel[va] == {0x64df570: 0x16817e0, 0x64df578: 0x5caa040,
                                    PANIC: 0x1680cab}[va], "RPC unwind")
            else:
                require(import_name(im, va) == sym, "RPC import")
        elif k == 4:
            require(("io..error..Error" if va == 0x57e1970 else "_Unwind_Resume") in sym,
                    "RPC call")
        else:
            require(k == 2 and sym.startswith("anon."), "RPC data")
    obs["rpc_buffer"] = dict(start=0x582c410, symbol=symbol, target_hex=reference.hex(),
                             code=code.hex(), relocations=masks, comparison=hits,
                             operands=expected)

    stream = edges(daily)
    # Liner::flush now owns the lazy open, flush and error drop. Follow
    # the release probe's actual dependency object through thin LTO.
    deps = release/"deps"
    stem, = [p.name for p in deps.glob("route_writer-*") if p.samefile(release/"route-writer")]
    require("5Liner5flush17" in stream[0], "flush call")
    flush, = [(obj, sec) for path in deps.glob(stem+".node115_base-*.rcgu.o.rcgu.o")
              for obj in [Object(path.read_bytes())]
              for sec, (label, code, _) in obj.functions.items()
              if label == stream[0] and len(code) == route_live[label]]
    ops = edges(flush)
    require("OpenOptions4open" in ops[2] and "flush_buf" in ops[4] and
            "io..error..Error" in ops[5] and "5Liner6writer" in ops[6], "flush dependencies")
    # The ordinary buffer release is inline. The cleanup arm still
    # references the separate optional buffer destructor.
    opt = select(routes, BUF)
    require(stream[1:4] == edges(opt)[:3] and stream[4:6] == ["_rjem_sdallocx"]*2 and
            stream[6:9] == edges(token)[:3] and stream[9] == "close" and
            stream[10] == name(opt) and stream[13] == name(token) and
            stream.count(name(token)) == stream.count(name(opt)) == 1, "release dependencies")
    for n in (4, 5, 8, 14):
        require(edges(select(routes, f"Route$LT${n}_usize")).count(name(daily)) == 2, "writer")
    records, rebuilt = [], bytearray()
    for writer, buf_va, reg_va, slow in GROUPS:
        for start, pair, dests, live in [
                (buf_va, buf, [slow, FREE, CLOSE, FREE, CLOSE, UNWIND], file_live),
                (reg_va, token, [REGISTER, FREE, FREE, UNWIND], route_live)]:
            obj, sec = pair
            symbol, code, fields = obj.functions[sec]
            target, ins = decode(im, md, start)
            require(code == obj.data[sec] and len(code) == len(target), "extent")
            masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
            result = compare(code, target, masks)
            require(result["relocation_qualified"], "instructions")
            refs = []
            for field, (off, kind, add, (sym, _, pos)), dest in zip(
                    fields, obj.edges(sec), dests, strict=True):
                require(field == (off, kind, -4) and add == -4 and not pos, "field")
                op, = [i for i in ins if i.address+i.size == start+off+4]
                require(op.mnemonic in ("call", "jmp") and code[off:off+4] == bytes(4)
                        and start+off+4+signed(target, off) == dest, "call operand")
                edge = dict(site=op.address, destination=dest, symbol=sym)
                if dest in SLOTS:
                    resolved, tag = SLOTS[dest]
                    require(kind == 9 and "rip" in op.op_str and op.disp_size == 4
                            and tag in sym and rel.get(dest) == resolved, "slot")
                    edge["resolved"] = resolved if resolved else import_name(im, dest)
                    if dest == REGISTER:
                        require("4drop17" in sym, "registration method")
                        edge["rebuilt_callee_size"] = live[sym]
                else:
                    require(kind == 4 and op.imm_size == 4 and DIRECT[dest] in sym, "direct")
                    if dest == slow:
                        edge["rebuilt_callee_size"] = live[sym]
                refs.append(edge)
            for i in range(len(target)):
                bad = bytearray(target)
                bad[i] ^= 1
                masked = [(o, dest) for (o, _, _), dest in zip(fields, dests)
                          if o <= i < o+4]
                require(compare(code, bad, masks)["relocation_qualified"] == bool(masked), "mask")
                if masked:
                    (o, expected), = masked
                    require(start+o+4+signed(bad, o) != expected, "redirect")
            records.append(dict(start=start, end=start+len(target), parent=writer,
                                instructions=len(ins), symbol=symbol, target_hex=target.hex(),
                                target_body_sha256=sha(target), source_offset=len(rebuilt),
                                source_body_sha256=sha(code), comparison=result,
                                relocations=masks, references=refs))
            rebuilt.extend(code)
    # Both probes now produce the same optional buffer destructor.
    # Check all six operand types, retaining one record per target.
    require(opt[0].functions[opt[1]][1:] == buf[0].functions[buf[1]][1:] and
            DIRECT[0x582c410] in edges(opt)[0] and edges(opt)[1:] == edges(buf)[1:],
            "writer buffer")
    obs["writer_buffer"] = dict(symbol=name(opt), operands=edges(opt))
    excluded = []
    for start, pair in [(SOME, daily), (RPC, daily),
                        *((row[4], select(routes, f"Route$LT${row[0]}_usize")) for row in ROWS),
                        *((addr, select(routes, f"Route$LT${n}_usize"))
                          for addr, n in zip(DROPS, (8, 4, 8)))]:
        target, _ = decode(im, md, start)
        obj, sec = pair
        symbol, code, fields = obj.functions[sec]
        require(len(target) != len(code), "review changed extent")
        excluded.append(dict(start=start, size=len(target), symbol=symbol, code=code.hex(),
                             target_hex=target.hex(), relocations=fields, symbols=edges(pair)))
    return dict(target_sha256=SHA256, capstone=cs.__version__, observations=obs,
                records=records, excluded=excluded), rebuilt.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("release", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, text = verify(args.release)
    print(SHA256, "Capstone", cs.__version__)
    for row in report["records"]:
        print(hex(row["start"]), row["end"]-row["start"], row["comparison"]["raw_equal_bytes"],
              "raw equal, all byte changes rejected")
    for row in report["excluded"]:
        print(hex(row["start"]), len(row["code"])//2, "against", row["size"], "excluded")
    for path, body in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", text)]:
        if args.write:
            (HERE/path).write_text(body)
        require((HERE/path).read_text() == body, path)


if __name__ == "__main__":
    main()
