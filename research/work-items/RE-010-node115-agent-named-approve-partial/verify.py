"""RE-010 issue 3914: rebuild the node 115 named-agent approval write 0x3be7200 twice and compare instructions (PARTIAL).

Never runs the node ELF (only the rebuilt probe, for its behavior checks). probe/ (cargo +1.95.0, ThinLTO, overflow
checks, default codegen units, hashbrown inline-more) builds Tracker::approve_named. Instructions are compared by
index after in-body branches become instruction indexes, calls (direct or through a GOT slot) become callee classes
that must pair one-to-one, GOT slots resolve through their RELATIVE (or, in the probe, GLOB_DAT) relocation,
rip-relative loads from read-only data become the bytes they read and other rip-relative operands become ADDR/RIP.
A second comparison also masks rsp displacements and the frame size. The script pins the result and the residue,
so any improvement or regression changes its output.
"""
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
from elf_index import sections
from fde_extents import eh_frame_records

sys.path.insert(0, str(HERE.parent / "RE-010-node115-agent-approve-partial/call-sites"))
import approval_links

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
START, END = 0x3be7200, 0x3be7996
SYMBOL = "13approve_named17h"
BIN = "agent_named_probe"
CALLEES = dict([
    (0x4716b00, "IndexMap$LT$K$C$V$C$S$GT$3get"),
    (0x4717440, "IndexMap$LT$K$C$V$C$S$GT$4hash"),
    (0x3ee6c20, "RawTable$LT$T$C$A$GT$4find"),
    (0x3ec6620, "RefMut$LT$K$C$V$GT$13insert_unique"),
    (0x3eccdb0, "IndexMapCore$LT$K$C$V$GT$11insert_full"),
    (0x3eca790, "IndexMapCore$LT$K$C$V$GT$11insert_full"),
    (0x3900d60, "BTreeMap$LT$K$C$V$C$A$GT$6insert"),
    (0x392ffe0, "Drop$GT$4drop"),
    (0x63f0a50, "@plt"),
])
GOT = dict([
    (0x64df4a0, "11je_sdallocx"), (0x64df9f8, "bcmp"), (0x64e0f70, "5found7seconds"),
    (0x64e0f78, "22overflowing_add_signed"), (0x64e0aa0, "9NaiveDate8add_days"),
    (0x64e60b0, "8grow_one"), (0x64df9f0, "4Once4call"), (0x64df620, "18panic_bounds_check"),
    (0x64df4c0, "16panic_in_cleanup"),
])
WIDTH = dict(byte=1, word=2, dword=4, qword=8, xmmword=16)
PAD = ("nop", "int3")
EXPECTED = dict(target_bytes=1942, rebuild_bytes=1898, instructions=397, identical=290, stack_masked_identical=390,
                target_frame="sub rsp, 0x128", rebuild_frame="sub rsp, 0x108")
EXPECTED_MASKED = [21, 22, 23, 316, 333, 334, 380]


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def got_slots(data, secs):
    """GOT slot -> (rel, address) for RELATIVE, (sym, name) for GLOB_DAT."""
    out = dict()
    dyn = None
    for va, info, add in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        kind = info & 0xffffffff
        if kind == 8:
            out[va] = ("rel", add)
        elif kind == 6:
            if dyn is None:
                names = table(data, secs, ".dynstr")
                dyn = [names[n:names.index(0, n)].decode()
                       for n, *_ in struct.iter_unpack("<IBBHQQ", table(data, secs, ".dynsym"))]
            out[va] = ("sym", dyn[info >> 32])
    return out


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def readonly(secs, va):
    return any(s["address"] <= va < s["address"] + s["size"] and s["flags"] & 2 and not s["flags"] & 1
               and s["type"] != 8 for s in secs if s["address"])


def plt_ranges(secs):
    return [(s["address"], s["address"] + s["size"]) for s in secs if s["name"] in (".plt", ".plt.sec")]


def unique(name, values):
    hit = sorted(set(v for v in values if v in name))
    require(len(hit) == 1, "unmapped probe reference %s" % name)
    return hit[0]


def stack_masked(line):
    line = re.sub(r"\[rsp( [+-] (0x[0-9a-f]+|[0-9]+))?\]", "[rsp+S]", line)
    return re.sub(r"^(sub|add) rsp, 0x[0-9a-f]+$", r"\1 rsp, F", line)


def stream(body, start, data, secs, syms=None):
    """Normalized instructions and the callee keys in call order (for the one-to-one check)."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(body, start))
    require(sum(i.size for i in insns) == len(body), "disassembly gap")
    keep = [i for i in insns if i.mnemonic not in PAD and not (i.mnemonic == "xchg" and i.op_str == "ax, ax")]
    index = dict((i.address, n) for n, i in enumerate(keep))
    got = got_slots(data, secs)
    plts = plt_ranges(secs)
    out, raw, calls = [], [], []
    for i in keep:
        ops = i.op_str
        m = re.fullmatch(r"0x([0-9a-f]+)", ops)
        if m and (i.mnemonic == "call" or i.mnemonic.startswith("j")):
            d = int(m.group(1), 16)
            if d in index:
                ops = "L%d" % index[d]
            elif syms is None:
                require(d in CALLEES, "unmapped target callee 0x%x" % d)
                ops = CALLEES[d]
                calls.append(d)
            else:
                ops = "@plt" if any(a <= d < b for a, b in plts) else unique(syms[d][0], CALLEES.values())
                calls.append(d)
        m = re.search(r"\[rip ([+-]) 0x([0-9a-f]+)\]", ops)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            d = i.address + i.size + disp
            if d in got and i.mnemonic == "call":
                kind, value = got[d]
                if syms is None:
                    require(d in GOT, "unmapped target GOT 0x%x" % d)
                    name = GOT[d]
                else:
                    name = unique(syms[value][0] if kind == "rel" else value, GOT.values())
                ops = ops[:m.start()] + "[GOT:" + name + "]" + ops[m.end():]
                calls.append(d)
            elif i.mnemonic == "lea":
                ops = ops[:m.start()] + "[ADDR]" + ops[m.end():]
            else:
                w = re.search(r"(byte|word|dword|qword|xmmword) ptr \[rip", ops)
                if w and readonly(secs, d):
                    ops = ops[:m.start()] + "[DATA:" + read(data, secs, d, WIDTH[w.group(1)]).hex() + "]" + ops[m.end():]
                else:
                    ops = ops[:m.start()] + "[RIP]" + ops[m.end():]
        out.append("%s %s" % (i.mnemonic, ops))
        raw.append(bytes(i.bytes).hex())
    return out, raw, calls, len(insns) - len(keep)


def target(original=None):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fde, = [r for r in eh_frame_records(data, secs)[1] if r["start"] == START]
    require(fde["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    calls = None if original is None else approval_links.reference(
        START, body, original, lambda addr, n: read(data, secs, addr, n), table(data, secs, ".rela.dyn"))
    return body, fde, stream(body, START, data, secs), calls


def build(path, original=None, calls=None):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    exe = path / "release" / BIN
    behavior = subprocess.run([str(exe)], check=True, capture_output=True, text=True).stdout.strip()
    data = exe.read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    (va, (name, size)), = [(v, x) for v, x in syms.items() if SYMBOL in x[0]]
    body = read(data, secs, va, size)
    if calls is not None:
        image = (syms, lambda addr, n: read(data, secs, addr, n), secs, table(data, secs, ".rela.dyn"))
        addresses = approval_links.resolve(calls, *image)
        changes = approval_links.check_link(original, body, va, addresses)
        if "--self-test" in sys.argv:
            from check_fresh import controls
            controls(original, body, va, calls, addresses, *image)
        print(f"verified {len(changes)} changed calls at {list(map(hex, changes))}, "
              f"fresh SHA-256 {digest(body)}", file=sys.stderr)
    return body, stream(body, va, data, secs, syms), behavior


def one_to_one(tcalls, pcalls):
    require(len(tcalls) == len(pcalls), "call count %d vs %d" % (len(tcalls), len(pcalls)))
    pairs = set(zip(tcalls, pcalls))
    require(len(set(t for t, p in pairs)) == len(pairs) == len(set(p for t, p in pairs)), "callee mapping not 1:1")
    return len(pairs)


def main():
    write = "--write" in sys.argv
    original = None if write or "--probe" in sys.argv else (HERE / "body.bin").read_bytes()
    captured, fde, (tins, traw, tcalls, tpads), calls = target(original)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "first", original, calls)
        second = build(Path(tmp) / "second", original, calls)
        require(first == second, "build drift")
        body, (pins, praw, pcalls, ppads), behavior = first
    require(behavior.startswith("behavior ok"), "probe behavior checks")
    require(len(tins) == len(pins), "instruction count %d vs %d" % (len(tins), len(pins)))
    distinct = one_to_one(tcalls, pcalls)
    other = [n for n, (t, p) in enumerate(zip(tins, pins)) if t != p]
    masked = [dict(index=n, target=t, rebuild=p, target_bytes=traw[n], rebuild_bytes=praw[n])
              for n, (t, p) in enumerate(zip(tins, pins)) if stack_masked(t) != stack_masked(p)]
    result = dict(target_bytes=len(captured), rebuild_bytes=len(body), instructions=len(tins),
                  identical=len(tins) - len(other), stack_masked_identical=len(tins) - len(masked),
                  target_frame=[t for t in tins if t.startswith("sub rsp")][0],
                  rebuild_frame=[p for p in pins if p.startswith("sub rsp")][0])
    if "--probe" in sys.argv:
        print(json.dumps(result, sort_keys=True))
        print(json.dumps(masked, indent=1, sort_keys=True))
        return
    require(result == EXPECTED, "result changed %r" % result)
    require([m["index"] for m in masked] == EXPECTED_MASKED, "stack-masked residue changed")
    toml = (HERE / "probe/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, fde=fde, cargo=CARGO, status="partial", builds=2,
                  profile=toml[toml.index("[profile.release]"):toml.index("[patch")].strip(),
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  callees=dict((hex(k), v) for k, v in sorted(CALLEES.items())),
                  got=dict((hex(k), v) for k, v in sorted(GOT.items())),
                  calls=len(tcalls), distinct_callee_pairs=distinct,
                  target_padding_insns=tpads, rebuild_padding_insns=ppads,
                  strict_residue_indexes=other, stack_masked_residue=masked,
                  target_body_sha256=digest(captured), source_body_sha256=digest(body), comparison=result)
    if not write:
        # Both linked bodies were checked independently. Compare every saved report field.
        report["source_body_sha256"] = digest(original)
        body = original
    for name, value in [("records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()), ("body.bin", body)]:
        path = HERE / name
        if write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(behavior)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
