"""RE-010 #3914: rebuild the node #115 MainAgent / ExtraAgent pretty-JSON serializers twice and compare (PARTIAL).

Never runs either ELF. Both rebuilt functions have the target sizes (709 B and 773 B) and the same calls, but a
few instructions differ: the rebuild keeps the Option tag (MainAgent) or one of the two skip-check values
(ExtraAgent) in a callee-saved register across the opening-brace write, where the target reloads it from self.
The script pins those counts, so any improvement or regression changes its output.
"""
import difflib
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

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
BIN = "hl_l1s_maser_bin"
TARGETS = [("MainAgent", 0x3be9170, 0x3be9435, "agent_tracker..MainAgent$GT$9serialize"),
           ("ExtraAgent", 0x3be99b0, 0x3be9cb5, "agent_tracker..ExtraAgent$GT$9serialize")]
CALLEES = dict([
    (0x3ee7590, "serialize_raw"),
    (0x43bd910, "do_reserve_and_handle"),
    (0x4713ba0, "serialize_key"),
    (0x46576f0, "serialize_entry17he2090545e43c537f"),
    (0x4663600, "serialize_entry17h0e587635f8b1319c"),
])
GOT = dict([(0x64e0b08, "Error6syntax"), (0x64df730, "panicking5panic"), (0x64df520, "panic_const_add_overflow"),
            (0x64df848, "panic_const_sub_overflow")])
EXPECTED = dict(
    MainAgent=dict(target_bytes=709, rebuild_bytes=709, target_insns=173, rebuild_insns=174, diff_lines=57,
                   diff_lines_branch_labels_masked=11),
    ExtraAgent=dict(target_bytes=773, rebuild_bytes=773, target_insns=192, rebuild_insns=192, diff_lines=20,
                    diff_lines_branch_labels_masked=16))


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def relative(data, secs):
    out = dict()
    for va, info, add in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if info & 0xffffffff == 8:
            out[va] = add
    return out


def globdat(data, secs):
    """GOT slots filled by R_X86_64_GLOB_DAT, named by their .dynsym entry."""
    names = table(data, secs, ".dynstr")
    dyn = list(struct.iter_unpack("<IBBHQQ", table(data, secs, ".dynsym")))
    out = dict()
    for va, info, add in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if info % 4294967296 == 6:
            n = dyn[info // 4294967296][0]
            out[va] = names[n:names.index(0, n)].decode()
    return out


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def plt_ranges(secs):
    return [(s["address"], s["address"] + s["size"]) for s in secs if s["name"] in (".plt", ".plt.sec")]


def unique(name, values):
    hit = [v for v in values if v in name]
    require(len(hit) == 1, "unmapped probe reference %s" % name)
    return hit[0]


def stream(body, start, data, secs, syms=None):
    """Instructions with in-body branches as instruction indexes and outside references as callee names."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(body, start))
    require(sum(i.size for i in insns) == len(body), "disassembly gap")
    index = dict((i.address, n) for n, i in enumerate(insns))
    rel = relative(data, secs)
    plts = plt_ranges(secs)
    out, pads = [], 0
    for i in insns:
        if i.mnemonic in ("nop", "int3"):
            pads += 1
            continue
        ops = i.op_str
        m = re.fullmatch(r"0x([0-9a-f]+)", ops)
        if m and (i.mnemonic == "call" or i.mnemonic.startswith("j")):
            d = int(m.group(1), 16)
            if d in index:
                ops = "L%d" % index[d]
            elif syms is None:
                require(d in CALLEES, "unmapped target callee 0x%x" % d)
                ops = CALLEES[d]
            elif any(a <= d < b for a, b in plts):
                ops = "@plt"
            else:
                ops = unique(syms[d][0], CALLEES.values())
        m = re.search(r"\[rip ([+-]) 0x([0-9a-f]+)\]", ops)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            d = i.address + i.size + disp
            if not any(x["name"] == ".got" and x["address"] <= d < x["address"] + x["size"] for x in secs):
                ops = ops[:m.start()] + "[DATA]" + ops[m.end():]
                out.append((i.mnemonic, ops))
                continue
            glob = globdat(data, secs)
            if d in glob:
                ops = ops[:m.start()] + "[GOT:" + glob[d] + "]" + ops[m.end():]
                out.append((i.mnemonic, ops))
                continue
            require(d in rel, "GOT slot 0x%x has no RELATIVE relocation (%s %s at 0x%x)" % (d, i.mnemonic, i.op_str, i.address))
            if syms is None:
                require(d in GOT, "unmapped target GOT 0x%x" % d)
                name = GOT[d]
            else:
                name = unique(syms[rel[d]][0], GOT.values())
            ops = ops[:m.start()] + "[GOT:" + name + "]" + ops[m.end():]
        out.append((i.mnemonic, ops))
    return out, pads


def target(data, secs, fdes, start, end):
    fde, = [r for r in fdes if r["start"] == start]
    require(fde["end"] == end, "FDE changed")
    body = read(data, secs, start, end - start)
    return body, fde, stream(body, start, data, secs)


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "harness/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release" / BIN).read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    out = dict()
    for name, start, end, sym in TARGETS:
        (va, (full, size)), = [(v, x) for v, x in syms.items() if sym in x[0]]
        body = read(data, secs, va, size)
        out[name] = (body, stream(body, va, data, secs, syms))
    return out


def main():
    write = "--write" in sys.argv
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fdes = eh_frame_records(data, secs)[1]
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "first")
        second = build(Path(tmp) / "second")
        require(all(first[n][0] == second[n][0] for n in first), "build drift")
    result, detail, bodies = dict(), dict(), b""
    for name, start, end, sym in TARGETS:
        captured, fde, (tins, tpads) = target(data, secs, fdes, start, end)
        body, (pins, ppads) = first[name]
        bodies += body
        lines = list(difflib.unified_diff([" ".join(t) for t in tins], [" ".join(p) for p in pins],
                                          "target", "rebuild", n=0, lineterm=""))
        changed = [x for x in lines if x[:1] in "+-" and x[:3] not in ("+++", "---")]
        masked = list(difflib.unified_diff([re.sub(r"\bL[0-9]+\b", "L", " ".join(t)) for t in tins],
                                           [re.sub(r"\bL[0-9]+\b", "L", " ".join(p)) for p in pins],
                                           "target", "rebuild", n=0, lineterm=""))
        masked_changed = [x for x in masked if x[:1] in "+-" and x[:3] not in ("+++", "---")]
        result[name] = dict(target_bytes=len(captured), rebuild_bytes=len(body), target_insns=len(tins),
                            rebuild_insns=len(pins), diff_lines=len(changed),
                            diff_lines_branch_labels_masked=len(masked_changed))
        detail[name] = dict(fde=fde, target_body_sha256=digest(captured), source_body_sha256=digest(body),
                            target_padding_insns=tpads, rebuild_padding_insns=ppads, diff=lines,
                            diff_branch_labels_masked=masked)
    require(result == EXPECTED, "result changed %r" % result)
    toml = (HERE / "harness/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, cargo=CARGO, status="partial", builds=2,
                  profile=toml[toml.index("[profile.release]"):toml.index("[patch")].strip(),
                  l1_profile=toml[toml.index("[profile.release.package"):].strip(),
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  callees=dict((hex(k), v) for k, v in sorted(CALLEES.items())),
                  got=dict((hex(k), v) for k, v in sorted(GOT.items())),
                  functions=detail, comparison=result)
    for name, value in [("records.json", (json.dumps(report, indent=2) + "\n").encode()), ("body.bin", bodies)]:
        path = HERE / name
        if write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
