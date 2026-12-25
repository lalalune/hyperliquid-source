"""Static #115 dispatch, source-link and differential replay checks."""
from collections import Counter
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import cases
from cases import HERE, ROOT, digest, require, decode
sys.path.insert(0, "tools")
import unwind_compare_115 as u

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OLD = "63c1258de47e6d926ff3729eca8ecdcfd056c8fa3643c66c1522315c400f4b2a"
CURRENT = "91310cf63635e90b101d6f13a0dc93f079cf8d501d07ca4e17a96266426823db"
LEAF = Path("src/node115-db/src/block_reader/block_contents/lz4.rs")
LINK = ROOT / "RE-002-node115-lz4-source-link"
FDE = (0x616c010, 0x61bd4f0, 0x62ed7a0, 0x62ed7c0, 0x62ed7f0, 0x62ed820, 0x62ec780)
RANGES = (
    (0x616c09d, 0x616c0ec), (0x616c1d4, 0x616c1fb), (0x616c318, 0x616c326),
    (0x616c6f0, 0x616c7a9), (0x616c868, 0x616c876), (0x616c8a0, 0x616c925),
    (0x616cd76, 0x616cd91), (0x61bd4f0, 0x61bd53b), (0x62ed7a0, 0x62ed7b3),
    (0x62ed7c0, 0x62ed81d), (0x62ed820, 0x62ed894), (0x62ed8c0, 0x62ed8da),
    (0x62eda90, 0x62edaa0), (0x62ec780, 0x62ec81d), (0x62ec854, 0x62ec88f),
    (0x62ec8f8, 0x62ec93f), (0x62ec97c, 0x62ec984), (0x62ec9b0, 0x62eca10),
    (0x62ecaed, 0x62ecb2b), (0x62ecdd8, 0x62ece26), (0x62ece68, 0x62ece87),
    (0x62eceb0, 0x62ecefb), (0x62ed0f1, 0x62ed158),
)


def pin(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError("negative control accepted")


def original(proposal):
    current = pin(proposal / LEAF, CURRENT)
    prior = (ROOT / "RE-009-i3910-blocks41/success.log").read_text()
    require(OLD+"  "+str(LEAF) in prior, "historical source pin")
    require(b"unsafe" not in current, "safe Rust leaf")
    with tempfile.TemporaryDirectory() as temp:
        here = Path(temp)
        (here/"after").write_bytes(current)
        subprocess.run(["patch", "-s", "-R", "-F", "0", "-o", "before", "after"], cwd=here,
                       input=(HERE / "lz4.patch").read_bytes(), check=True)
        before = pin(here/"before", OLD)
        require(before.split(b"pub(super) fn expand(")[0] ==
                current.split(b"pub(super) fn expand(")[0], "split_size or length changed")
    print("PASS reverse patch and unchanged split_size", OLD, "->", CURRENT)


def linked(e):
    info = json.loads(pin(LINK/"linked-comparison.json",
        "daf9083edfc3f4b586df1930335d92e0dec6accb4d0f51dc50fbf3376a5a1bdf"))
    require(info["target_sha256"] == TARGET and not info["unresolved"], "source link")
    layout = info["text_layout"]
    text = e.body(layout["start"], layout["end"]-layout["start"])
    require(len(text) == 113539 and digest(text) == layout["sha256"] ==
            "a4d46fa6211281aa02c01ff2d26ac5df38b0b0cb66ef486c9a72c5fe92b23a71", "licensed interval")
    compiled = pin(LINK/"linked-code.bin", info["code_sha256"])
    found = {}
    for row in info["records"]:
        a, n, j = row["start"], row["end"]-row["start"], row["offset"]
        body = compiled[j:j+n]
        require(e.fdes[a]["end"] == a+n and digest(body) == row["sha256"] and
                body == e.body(a,n), "linked body "+hex(a))
        if a in FDE:
            found[a] = row["builds"][0]["symbol"]
    require(found[0x62ec780] == "LZ4_decompress_safe_forceExtDict" and
            found[0x62ed820] == "LZ4_decompress_safe_continue", "external dictionary source link")
    print("PASS linked LZ4 interval", len(text), "bytes and", len(info["records"]), "retained FDEs")
    return found


def routes(instructions):
    required = {
        0x616c09d:"cmp dword ptr [rbp - 0xf8], 1", 0x616c0a9:"ja 0x616c0d0",
        0x616c6fe:"mov esi, dword ptr [rax]", 0x616c704:"add rax, 8",
        0x616c8ea:"call 0x61bd4f0", 0x616c920:"jmp 0x616c71c",
        0x616c73a:"call 0x62ed7a0", 0x616c749:"mov rax, qword ptr [r13 + 8]",
        0x616c74d:"mov rdx, qword ptr [rax + 0x38]", 0x616c751:"test rdx, rdx",
        0x616c754:"jne 0x616c868", 0x616c868:"mov rsi, qword ptr [rax + 0x30]",
        0x616c86c:"call 0x62ed7f0", 0x616c871:"jmp 0x616c75a",
        0x616c77c:"call 0x62ed820", 0x616c78e:"call 0x62ed7c0",
        0x616c793:"movsxd rcx, dword ptr [rbp - 0x100]", 0x616c7a3:"jns 0x616c1d4",
        0x62ed7f4:"movsxd rax, edx", 0x62ed7fe:"mov qword ptr [rdi + 0x18], rax",
        0x62ed802:"add rax, rsi", 0x62ed818:"mov qword ptr [rdi + 8], rsi",
        0x62ed840:"mov r14, qword ptr [rdi + 0x18]", 0x62ed857:"je 0x62eda90",
        0x62eda96:"call 0x62eb080", 0x62ed861:"cmp rsi, r12", 0x62ed864:"je 0x62ed8c0",
        0x62ed8c0:"cmp r14, 0xfffe", 0x62ed866:"sub rsi, r14",
        0x62ed86d:"mov r9, r14", 0x62ed877:"mov r8, rsi", 0x62ed87d:"call 0x62ec780",
        0x62ec7c8:"lea rcx, [r8 + r9]", 0x62ec854:"movzx eax, word ptr [rdx]",
        0x62ec864:"sub rdx, rax", 0x62ec870:"add ecx, 4",
        0x62ec88d:"jb 0x62ec8f8", 0x62ec8f8:"cmp r12, 0xffff",
        0x62ec908:"jb 0x62ec97c", 0x62ec90a:"lea rax, [rbx - 5]",
        0x62ec91c:"sub rsi, r10", 0x62ec922:"jb 0x62ec9b0",
        0x62ec930:"call 0x63f0a70", 0x62ec9ca:"call 0x63f0a60",
        0x62ec9f0:"jb 0x62ecdd8", 0x62eca01:"call 0x63f0a60",
        0x62ece10:"movzx ecx, byte ptr [r14 + rax]", 0x62ece15:"mov byte ptr [rdi + rax], cl",
        0x62ece1f:"jne 0x62ece10", 0x62ecb12:"cmp r9, 0xffff",
        0x62ece73:"jb 0x62ec97c", 0x62eceb0:"lea rax, [r10 - 5]",
        0x62ececc:"jb 0x62ed0f1", 0x62ecee7:"call 0x63f0a70",
        0x62ed113:"call 0x63f0a60",
    }
    for pc, want in required.items():
        require(instructions[pc] == want, hex(pc)+" expected "+want)


def image():
    require(u.SHA256 == TARGET, "node #115")
    e = u.load_target()
    matches = linked(e)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins, excerpts, extents = {}, [], {}
    for a in FDE:
        n = e.fdes[a]["end"]-a
        body = e.body(a,n)
        decoded = list(md.disasm(body,a))
        require(decoded[-1].address+decoded[-1].size == a+n, "decoded extent")
        extents[hex(a)] = dict(end=hex(a+n), digest=digest(body), linked_symbol=matches.get(a))
        for op in decoded:
            ins[op.address] = op
            if any(x <= op.address < y for x,y in RANGES):
                excerpts.append([hex(op.address), op.bytes.hex(), op.mnemonic, op.op_str])
    instructions = {a:i.mnemonic+" "+i.op_str for a,i in ins.items()}
    routes(instructions)
    for a, b in ((0x616c74d,0x616c868), (0x62ed87d,0x62eda96), (0x62ec930,0x62ec9ca)):
        reject(lambda: routes({**instructions, a:instructions[b]}))
    branches = {}
    for pc, base, dest in ((0x616c0b3,0x97ba60,0x616c318), (0x616c0d8,0x97bb64,0x616c8a0)):
        i = ins[pc]
        require(i.mnemonic == "lea" and pc+i.size+i.disp == base, "table base")
        k = e._offset(".rodata", base)
        raw = e.data[k:k+260]
        for tag in (4,5):
            rel = struct.unpack_from("<i", raw, 4*tag)[0]
            require(base+rel == dest and dest in ins, "tag arm")
            require(base+(rel^1) != dest, "shift control")
        branches[hex(base)] = dict(tag4=hex(dest), tag5=hex(dest), digest=digest(raw))
    print("PASS two dispatch tables, four codec entries, three wrong routes rejected")
    return dict(target=TARGET, extents=extents, dispatch=branches, excerpts=excerpts)


def results():
    native = pin(HERE/"pinned.raw", "35e92b4b604816baedabc783d55256d6f67953d4d6c9df61978ad1002ff0212e")
    rust = pin(HERE/"rust.raw", "f2ab12e6e5b5ebbd919d167860a5c233156b2f270e9c6179ba5ab7df56853b59")
    require(digest(cases.TABLE.read_bytes()) == "471bc01885057f30ccdb5e87fbd355c9ed3488dba69ddcc5d54d8d6a1fe46503",
            "dicttable44 fixtures")
    trace = (HERE/"observations.tsv").read_text().splitlines()[1:]
    totals = Counter()
    for case, native_line, rust_line, row in zip(cases.lines(), native.decode().splitlines(),
                                                rust.decode().splitlines(),trace,strict=True):
        key,v,t,d,frame,expected = case
        name, output, loads, runs, cap, result = native_line.split()
        require(name == key and rust_line == name+" "+output, "pair "+key)
        require(loads == str(int(bool(d))*int(runs)), "dictionary loading")
        require((int(result) < 0) == (output == "reject"), "sign")
        if output == "reject":
            require(expected is None, "unexpected reject")
            outcome = "reject"
            totals["reject"] += 1
        else:
            actual = decode(output)
            require(len(actual) == int(result) <= int(cap), "output count")
            if isinstance(expected,tuple):
                require(expected[0] == "different" and actual != expected[1], "wrong history")
                totals["wrong_history"] += 1
            else:
                require(actual == expected, "logical bytes")
                totals["equal"] += 1
            outcome = digest(actual)
        require(row.split("\t") == list(map(str,(key,v,t,len(d),len(frame),loads,runs,cap,
                                                 result,result,digest(frame),outcome))), "raw record")
        totals["runs"] += int(runs)
        totals["loads"] += int(loads)
    require(totals == Counter(equal=375, wrong_history=12, reject=272, runs=644, loads=500), "corpus counts")
    print("PASS",len(trace),"cases",dict(totals))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--proposal", type=Path, default=Path("."))
    parser.add_argument("--fixtures", type=Path, default=cases.TABLE)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    cases.TABLE = args.fixtures
    original(args.proposal)
    data = (json.dumps(image(),indent=2,sort_keys=True)+"\n").encode()
    if args.save:
        (HERE/"static.json").write_bytes(data)
    require((HERE/"static.json").read_bytes() == data, "disassembly drift")
    results()
