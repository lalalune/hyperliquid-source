"""Read only #115 code. Verify the three post-visitor checks and count sites."""
from collections import defaultdict, deque
from hashlib import file_digest
from pathlib import Path
import re
from subprocess import check_output
import sys

HERE = Path(__file__).resolve().parent
ELF = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
READERS = ((0x3266520, 0x3267997), (0x32caf70, 0x32d0916), (0x332c430, 0x333208d))


def require(ok, where):
    if not ok:
        raise ValueError(where)


def disasm(start, end):
    dump = check_output(["objdump", "-d", "-Mintel", "--insn-width=16",
                         f"--start-address={start:#x}", f"--stop-address={end:#x}", ELF],
                        text=True)
    code = {}
    for line in dump.splitlines():
        if line.count("\t") < 2:
            continue
        va, raw, asm = line.split("\t", 2)
        op = " ".join(asm.split(" <")[0].split(" #")[0].split())
        code[int(va.strip()[:-1], 16)] = (bytes.fromhex(raw), op)
    return code


def count_path(code, start, end, slot):
    # Restrict to direct branches in one FDE, with calls falling through.
    # The corridor reaching the final count check is acyclic. Select a path
    # that includes every observed counter write and helper site.
    succ, pred = defaultdict(set), defaultdict(set)
    sites = set()
    for va, (raw, op) in code.items():
        if va == end:
            continue
        if re.fullmatch("j[a-z]+ [0-9a-f]+", op):
            succ[va].add(int(op.split()[1], 16))
        if not op.startswith(("jmp ", "ret", "ud2")):
            succ[va].add(va + len(raw))
        for dest in succ[va]:
            pred[dest].add(va)
        if op.startswith((f"lea rsi,[rsp+{slot:#x}]", f"mov DWORD PTR [rsp+{slot+8:#x}],")):
            sites.add(va)

    def reached(origin, edges):
        todo, seen = [origin], set()
        while todo:
            node = todo.pop()
            if node not in seen:
                seen.add(node)
                todo.extend(edges[node])
        return seen

    nodes = reached(start, succ) & reached(end, pred)
    queue = deque([start])
    best = {}
    while queue:
        va = queue.popleft()
        previous = [best[v] for v in (pred[va] & nodes)]
        best[va] = max(previous, key=len, default=()) + ((va,) if va in sites else ())
        queue.extend(v for v in (succ[va] & nodes) if (pred[v] & nodes) <= best.keys())
    require(best.keys() == nodes and set(best[end]) == sites, "incomplete array path")
    return best[end]


def analyze(root, exchange, locus, helpers, fdes):
    def expect(code, at, *ops):
        for expected in ops:
            raw, op = code[at]
            require(op == expected, f"{at:#x} {op} != {expected}")
            at += len(raw)

    # Child error goes to the caller before the array comparison.
    expect(root, 0x3266e69, "xor edx,edx", "call 32caf70",
           "cmp DWORD PTR [rsp+0xa8],0x2", "jne 326709c")
    expect(root, 0x3266eb1, "cmp al,0x9", "je 32670e4")
    expect(root, 0x32670e4, "cmp ebp,0x1", "jne 32671a5")
    expect(root, 0x32671a5, "mov BYTE PTR [rsp+0x88],0x4",
           "mov DWORD PTR [rsp+0x8c],0x1", "mov rdi,r15", "call 30291b0")
    expect(exchange, 0x32cb191, "xor edx,edx", "call 332c430")
    expect(exchange, 0x32cb171, "mov QWORD PTR [rsp+0xe0],rdx")
    expect(exchange, 0x32ccb1c, "mov eax,DWORD PTR [rsp+0x58]", "test eax,eax",
           "je 32ccb5e", "mov rcx,QWORD PTR [rsp+0xe0]", "sub ecx,eax", "jb 32cd531",
           "mov BYTE PTR [rsp+0x9800],0x4", "mov DWORD PTR [rsp+0x9804],ecx",
           "mov QWORD PTR [rsp+0x97f8],0x2", "lea rdi,[rsp+0x4060]", "call 3007980")
    expect(locus, 0x332dc1c, "mov QWORD PTR [rsp+0x58],r12")
    expect(locus, 0x333168f, "mov eax,DWORD PTR [rsp+0xf0]", "test eax,eax",
           "je 33316f6", "mov rcx,QWORD PTR [rsp+0x58]", "sub ecx,eax",
           "mov QWORD PTR [rsp+0x58],rcx", "jb 33319f7",
           "mov BYTE PTR [rsp+0xc78],0x4", "mov rax,QWORD PTR [rsp+0x58]",
           "mov DWORD PTR [rsp+0xc7c],eax", "mov QWORD PTR [rsp+0xc70],0x2",
           "lea rdi,[rsp+0x1c70]", "call 3031ba0")
    rows = ["record\tconsumed\tsite_va\tcount_setup_or_call_bytes\toperation\thelper_entry_through_store"]
    targets = set()
    for name, code, start, end, offset, n, expected_calls in (
        ("Exchange", exchange, 0x32cb144, 0x32ccb1c, 0x50, 59, 43),
        ("Locus", locus, 0x332c673, 0x333168f, 0xe8, 16, 8),
    ):
        used = calls = 0
        for va in count_path(code, start, end, offset):
            raw, op = code[va]
            prefix = b""
            if op.startswith("lea "):
                pc = va + len(raw)
                call, instr = code[pc]
                target = int(instr.split()[1], 16)
                require(call[0] == 0xe8 and target in fdes, hex(pc))
                raw += call
                op = instr
                targets.add(target)
                pc = target
                for _ in range(16):
                    data, insn = helpers[pc]
                    prefix += data
                    pc += len(data)
                    if insn == "mov DWORD PTR [rsi+0x8],eax":
                        break
                # On nonzero remaining, consume one element before its decoder.
                require(re.search(rb"\x8b\x46\x08\x85\xc0(?:\x74.|\x0f\x84....)"
                                  rb"(?:\x41\x56)?(?:\x53\x48\x83\xec.|\x53\x48\x81\xec....)?"
                                  rb"\xff\xc8\x89\x46\x08$", prefix, flags=re.S), hex(target))
                calls += 1
                used += 1
            else:
                # Exchange starts with the unmodified count. Locus folds
                # the first six reads in pairs into n-2, n-4 and n-6.
                if va == 0x32cb16b:
                    expect(code, va, "mov DWORD PTR [rsp+0x58],edx")
                else:
                    prev = next(i for i in range(va-1, va-9, -1) if i in code)
                    if va == 0x332e3b4:
                        prev = 0x332e3ad
                    op = code[prev][1]
                    raw = b"".join(code[a][0] for a in range(prev, va+1) if a in code)
                    va = prev
                    if name == "Locus" and used < 6:
                        require(op == ["lea r14d,[r12-0x2]", "add eax,0xfffffffc",
                                       "lea eax,[rdi-0x6]"][used // 2], hex(va))
                        used += 2
                    else:
                        used += 1
                        source = {
                            1: "lea ebp,[rdx-0x1]",
                            2: "lea r14d,[rax-0x2]",
                            3: "lea r14d,[rax-0x3]",
                            4: "lea r14d,[rax-0x4]",
                            5: "lea r14d,[rax-0x5]",
                            6: "add eax,0xfffffffa",
                            35: "lea ebp,[r13-0x1]",
                            36: "lea ebp,[r13-0x2]",
                            37: "add r13d,0xfffffffd",
                            52: "lea r14d,[r13-0x1]",
                            53: "add r13d,0xfffffffe",
                        }
                        require(op == source.get(used, "dec eax"), hex(va))
            helper = prefix.hex() or "-"
            rows.append(f"{name}\t{used}\t{va:#x}\t{raw.hex()}\t{op}\t{helper}")
        require((used, calls) == (n, expected_calls), name)
    return "\n".join(rows) + "\n", len(targets)


def main():
    with ELF.open("rb") as binary:
        require(file_digest(binary, "sha256").hexdigest() == DIGEST, "wrong image")
    print("RE-012-i11358-pair23-B-state-array-excess", DIGEST)
    print(check_output(["objdump", "--version"], text=True).splitlines()[0])
    readers = dict(READERS)
    with Path("work/index/node-115-fde.tsv").open() as f:
        next(f)
        fdes = {}
        for line in f:
            start, end, _, section, *_ = line.split("\t")
            a = int(start, 16)
            if section == ".text" and (0x3040860 <= a <= 0x3046150 or a in readers):
                fdes[a] = int(end, 16)
    require(all(fdes.get(a) == b for a, b in READERS), "wrong FDE bounds")
    root, exchange, locus = [disasm(a, b) for a, b in READERS]
    helpers = disasm(0x3040860, fdes[0x3046150])
    rows, distinct = analyze(root, exchange, locus, helpers, fdes)
    print("Exchange 16 inline + 43 helper, Locus 8 inline + 8 helper,", distinct, "distinct helpers")
    evidence = ["va\tbytes\tinstruction"]
    for code, ranges in (
        (root, [(0x3266e56, 0x3266e7e), (0x3266eb1, 0x3266eb9),
                (0x32670e4, 0x3267102), (0x32671a5, 0x32671c0)]),
        (exchange, [(0x32cb166, 0x32cb198), (0x32ccb1c, 0x32ccb5e)]),
        (locus, [(0x332c68f, 0x332c6b2), (0x332dc1c, 0x332dc33),
                 (0x332e193, 0x332e1a1), (0x332e74a, 0x332e755), (0x333168f, 0x33316db)]),
    ):
        for a, b in ranges:
            require(a in code and b in code, hex(a))
            for va, (raw, op) in code.items():
                if a <= va < b:
                    evidence.append(f"{va:#x}\t{raw.hex()}\t{op}")
    for name, result in [("counts.tsv", rows), ("branches.tsv", "\n".join(evidence) + "\n")]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(result, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == result, name)
        print(name, len(result.splitlines()) - 1, "records verified")
    # Corrupt the extracted instruction views only.
    for code, va, wrong in (
        (root, 0x32671ad, "mov DWORD PTR [rsp+0x8c],0x2"),
        (exchange, 0x32ccb2c, "add ecx,eax"),
        (locus, 0x33316ac, "mov BYTE PTR [rsp+0xc78],0x3"),
        (helpers, 0x3040874, None),
    ):
        original = code[va]
        code[va] = (original[0], wrong) if wrong else (b"\xff\xc0", original[1])
        try:
            analyze(root, exchange, locus, helpers, fdes)
        except ValueError as error:
            print(f"control {va:#x} rejected ({error})")
        else:
            raise AssertionError(hex(va))
        finally:
            code[va] = original


if __name__ == "__main__":
    main()
