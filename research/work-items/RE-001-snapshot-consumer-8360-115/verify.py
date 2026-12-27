#!/usr/bin/env python3
"""Self-check for this work item.  Usage (from the repository root):
    python3 research/work-items/RE-001-snapshot-consumer-8360-115/verify.py

Checks, in order (fails fast with a named check):
  1. artifact digest: work/hl-node-115.bin matches provenance/artifacts.json
  2. manifest: every packet file's SHA-256 matches MANIFEST.sha256
  3. excerpt regeneration: fresh objdump output is byte-for-byte the
     committed excerpt (the re-shipped excerpts were regenerated with the
     same command and diffed byte-for-byte against the source packets)
  4. excerpt bytes: every instruction line's bytes match the raw binary
     at the mapped file offset (program-header mapping)
  5. FDE lines: every line of frames.txt appears in a fresh readelf dump
  6. census: a fresh census run reproduces callers.tsv and relocations.txt
  7. records: the JSON parses and the model spot-check render matches
  8. model tests: tests/test_snapshot_consumer_8360_115.py exits 0
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "work" / "hl-node-115.bin"
PACKET = HERE

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
import census as census_mod
import export_excerpts as export_mod
import snapshot_consumer_8360_115 as model

FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" " + detail if detail else ""))
    if not ok:
        FAILURES.append(name)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_segments(data):
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _f, p_offset, p_vaddr, _p, p_filesz, _m, _a = \
            struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:
            loads.append((p_offset, p_vaddr, p_filesz))
    return loads


def vaddr_to_offset(loads, vaddr, size):
    for p_offset, p_vaddr, p_filesz in loads:
        if p_vaddr <= vaddr and vaddr + size <= p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


INSTR_RE = re.compile(r"^\s+([0-9a-f]+):\t([0-9a-f ]+?)(?:\t|$)")


EXPECTED_CALLER_5EF9520_TXT_EXACT = ['', 'work/hl-node-115.bin:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '0000000005ef9520 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1b10f0>:', ' 5ef9520:\tf3 0f 1e fa          \tendbr64', ' 5ef9524:\t41 56                \tpush   %r14', ' 5ef9526:\t41 55                \tpush   %r13', ' 5ef9528:\t41 54                \tpush   %r12', ' 5ef952a:\t55                   \tpush   %rbp', ' 5ef952b:\t53                   \tpush   %rbx', ' 5ef952c:\t48 81 ec 40 01 00 00 \tsub    $0x140,%rsp', ' 5ef9533:\t64 48 8b 04 25 28 00 \tmov    %fs:0x28,%rax', ' 5ef953a:\t00 00 ', ' 5ef953c:\t48 89 84 24 38 01 00 \tmov    %rax,0x138(%rsp)', ' 5ef9543:\t00 ', ' 5ef9544:\t31 c0                \txor    %eax,%eax', ' 5ef9546:\t48 83 bf 28 01 00 00 \tcmpq   $0x0,0x128(%rdi)', ' 5ef954d:\t00 ', ' 5ef954e:\t0f 84 cc 01 00 00    \tje     5ef9720 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1b12f0>', ' 5ef9554:\t83 f2 01             \txor    $0x1,%edx', ' 5ef9557:\t48 89 fd             \tmov    %rdi,%rbp', ' 5ef955a:\t4c 8d 6c 24 30       \tlea    0x30(%rsp),%r13', ' 5ef955f:\t49 89 f4             \tmov    %rsi,%r12', ' 5ef9562:\t0f b6 f2             \tmovzbl %dl,%esi', ' 5ef9565:\te8 36 63 ff ff       \tcall   5eef8a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1a7470>', ' 5ef956a:\t48 8b 9d 28 01 00 00 \tmov    0x128(%rbp),%rbx', ' 5ef9571:\t66 0f ef c0          \tpxor   %xmm0,%xmm0', ' 5ef9575:\t4c 89 6c 24 20       \tmov    %r13,0x20(%rsp)', ' 5ef957a:\t48 c7 44 24 28 00 00 \tmovq   $0x0,0x28(%rsp)', ' 5ef9581:\t00 00 ', ' 5ef9583:\t48 89 df             \tmov    %rbx,%rdi', ' 5ef9586:\tc6 44 24 30 00       \tmovb   $0x0,0x30(%rsp)', ' 5ef958b:\t48 c7 84 24 20 01 00 \tmovq   $0x0,0x120(%rsp)', ' 5ef9592:\t00 00 00 00 00 ', ' 5ef9597:\t0f 29 04 24          \tmovaps %xmm0,(%rsp)', ' 5ef959b:\t0f 29 44 24 10       \tmovaps %xmm0,0x10(%rsp)', ' 5ef95a0:\t0f 11 84 24 28 01 00 \tmovups %xmm0,0x128(%rsp)', ' 5ef95a7:\t00 ', ' 5ef95a8:\te8 b3 75 4f 00       \tcall   63f0b60 <pthread_mutex_lock@plt>', ' 5ef95ad:\t85 c0                \ttest   %eax,%eax', ' 5ef95af:\t0f 85 74 01 00 00    \tjne    5ef9729 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1b12f9>', ' 5ef95b5:\tf3 0f 6f 4b 28       \tmovdqu 0x28(%rbx),%xmm1', ' 5ef95ba:\tf3 0f 6f 53 38       \tmovdqu 0x38(%rbx),%xmm2', ' 5ef95bf:\t4c 8d 74 24 20       \tlea    0x20(%rsp),%r14', ' 5ef95c4:\t48 8d 73 48          \tlea    0x48(%rbx),%rsi', ' 5ef95c8:\t4c 89 f7             \tmov    %r14,%rdi', ' 5ef95cb:\t0f 29 0c 24          \tmovaps %xmm1,(%rsp)', ' 5ef95cf:\t0f 29 54 24 10       \tmovaps %xmm2,0x10(%rsp)', ' 5ef95d4:\te8 27 79 4f 00       \tcall   63f0f00 <_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_assignERKS4_@plt>', ' 5ef95d9:\tf3 0f 6f 5b 68       \tmovdqu 0x68(%rbx),%xmm3', ' 5ef95de:\t48 8b 83 48 01 00 00 \tmov    0x148(%rbx),%rax', ' 5ef95e5:\t48 89 df             \tmov    %rbx,%rdi', ' 5ef95e8:\t0f 29 5c 24 40       \tmovaps %xmm3,0x40(%rsp)', ' 5ef95ed:\tf3 0f 6f 63 78       \tmovdqu 0x78(%rbx),%xmm4', ' 5ef95f2:\t0f 29 64 24 50       \tmovaps %xmm4,0x50(%rsp)', ' 5ef95f7:\tf3 0f 6f ab 88 00 00 \tmovdqu 0x88(%rbx),%xmm5', ' 5ef95fe:\t00 ', ' 5ef95ff:\t0f 29 6c 24 60       \tmovaps %xmm5,0x60(%rsp)', ' 5ef9604:\tf3 0f 6f b3 98 00 00 \tmovdqu 0x98(%rbx),%xmm6', ' 5ef960b:\t00 ', ' 5ef960c:\t0f 29 74 24 70       \tmovaps %xmm6,0x70(%rsp)', ' 5ef9611:\tf3 0f 6f bb a8 00 00 \tmovdqu 0xa8(%rbx),%xmm7', ' 5ef9618:\t00 ', ' 5ef9619:\t0f 29 bc 24 80 00 00 \tmovaps %xmm7,0x80(%rsp)', ' 5ef9620:\t00 ', ' 5ef9621:\tf3 0f 6f 8b b8 00 00 \tmovdqu 0xb8(%rbx),%xmm1', ' 5ef9628:\t00 ', ' 5ef9629:\t0f 29 8c 24 90 00 00 \tmovaps %xmm1,0x90(%rsp)', ' 5ef9630:\t00 ', ' 5ef9631:\tf3 0f 6f 93 c8 00 00 \tmovdqu 0xc8(%rbx),%xmm2', ' 5ef9638:\t00 ', ' 5ef9639:\t0f 29 94 24 a0 00 00 \tmovaps %xmm2,0xa0(%rsp)', ' 5ef9640:\t00 ', ' 5ef9641:\tf3 0f 6f 9b d8 00 00 \tmovdqu 0xd8(%rbx),%xmm3', ' 5ef9648:\t00 ', ' 5ef9649:\t0f 29 9c 24 b0 00 00 \tmovaps %xmm3,0xb0(%rsp)', ' 5ef9650:\t00 ', ' 5ef9651:\tf3 0f 6f a3 e8 00 00 \tmovdqu 0xe8(%rbx),%xmm4', ' 5ef9658:\t00 ', ' 5ef9659:\t0f 29 a4 24 c0 00 00 \tmovaps %xmm4,0xc0(%rsp)', ' 5ef9660:\t00 ', ' 5ef9661:\tf3 0f 6f ab f8 00 00 \tmovdqu 0xf8(%rbx),%xmm5', ' 5ef9668:\t00 ', ' 5ef9669:\t0f 29 ac 24 d0 00 00 \tmovaps %xmm5,0xd0(%rsp)', ' 5ef9670:\t00 ', ' 5ef9671:\tf3 0f 6f b3 08 01 00 \tmovdqu 0x108(%rbx),%xmm6', ' 5ef9678:\t00 ', ' 5ef9679:\t0f 29 b4 24 e0 00 00 \tmovaps %xmm6,0xe0(%rsp)', ' 5ef9680:\t00 ', ' 5ef9681:\tf3 0f 6f bb 18 01 00 \tmovdqu 0x118(%rbx),%xmm7', ' 5ef9688:\t00 ', ' 5ef9689:\t48 89 84 24 20 01 00 \tmov    %rax,0x120(%rsp)', ' 5ef9690:\t00 ', ' 5ef9691:\t0f 29 bc 24 f0 00 00 \tmovaps %xmm7,0xf0(%rsp)', ' 5ef9698:\t00 ', ' 5ef9699:\tf3 0f 6f 83 28 01 00 \tmovdqu 0x128(%rbx),%xmm0', ' 5ef96a0:\t00 ', ' 5ef96a1:\t0f 29 84 24 00 01 00 \tmovaps %xmm0,0x100(%rsp)', ' 5ef96a8:\t00 ', ' 5ef96a9:\tf3 0f 6f 8b 38 01 00 \tmovdqu 0x138(%rbx),%xmm1', ' 5ef96b0:\t00 ', ' 5ef96b1:\t0f 29 8c 24 10 01 00 \tmovaps %xmm1,0x110(%rsp)', ' 5ef96b8:\t00 ', ' 5ef96b9:\tf3 0f 6f 93 50 01 00 \tmovdqu 0x150(%rbx),%xmm2', ' 5ef96c0:\t00 ', ' 5ef96c1:\t0f 11 94 24 28 01 00 \tmovups %xmm2,0x128(%rsp)', ' 5ef96c8:\t00 ', ' 5ef96c9:\te8 a2 74 4f 00       \tcall   63f0b70 <pthread_mutex_unlock@plt>', ' 5ef96ce:\t48 8b 95 80 07 00 00 \tmov    0x780(%rbp),%rdx', ' 5ef96d5:\t48 89 e7             \tmov    %rsp,%rdi', ' 5ef96d8:\t4c 89 e6             \tmov    %r12,%rsi', ' 5ef96db:\te8 80 ec ff ff       \tcall   5ef8360 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1aff30>', ' 5ef96e0:\t48 8b 7c 24 20       \tmov    0x20(%rsp),%rdi', ' 5ef96e5:\t4c 39 ef             \tcmp    %r13,%rdi', ' 5ef96e8:\t74 0e                \tje     5ef96f8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1b12c8>', ' 5ef96ea:\t48 8b 44 24 30       \tmov    0x30(%rsp),%rax', ' 5ef96ef:\t48 8d 70 01          \tlea    0x1(%rax),%rsi', ' 5ef96f3:\te8 88 76 4f 00       \tcall   63f0d80 <_ZdlPvm@plt>', ' 5ef96f8:\tb8 01 00 00 00       \tmov    $0x1,%eax', ' 5ef96fd:\t48 8b 94 24 38 01 00 \tmov    0x138(%rsp),%rdx', ' 5ef9704:\t00 ', ' 5ef9705:\t64 48 2b 14 25 28 00 \tsub    %fs:0x28,%rdx', ' 5ef970c:\t00 00 ', ' 5ef970e:\t75 14                \tjne    5ef9724 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1b12f4>', ' 5ef9710:\t48 81 c4 40 01 00 00 \tadd    $0x140,%rsp', ' 5ef9717:\t5b                   \tpop    %rbx', ' 5ef9718:\t5d                   \tpop    %rbp', ' 5ef9719:\t41 5c                \tpop    %r12', ' 5ef971b:\t41 5d                \tpop    %r13', ' 5ef971d:\t41 5e                \tpop    %r14', ' 5ef971f:\tc3                   \tret', ' 5ef9720:\t31 c0                \txor    %eax,%eax', ' 5ef9722:\teb d9                \tjmp    5ef96fd <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1b12cd>', ' 5ef9724:\te8 47 76 4f 00       \tcall   63f0d70 <__stack_chk_fail@plt>', ' 5ef9729:\t48 8b 94 24 38 01 00 \tmov    0x138(%rsp),%rdx', ' 5ef9730:\t00 ', ' 5ef9731:\t64 48 2b 14 25 28 00 \tsub    %fs:0x28,%rdx', ' 5ef9738:\t00 00 ', ' 5ef973a:\t75 e8                \tjne    5ef9724 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1b12f4>', ' 5ef973c:\t89 c7                \tmov    %eax,%edi', ' 5ef973e:\t4c 8d 74 24 20       \tlea    0x20(%rsp),%r14', ' 5ef9743:\te8 48 78 4f 00       \tcall   63f0f90 <_ZSt20__throw_system_errori@plt>', ' 5ef9748:\tf3 0f 1e fa          \tendbr64', ' 5ef974c:\t48 89 c5             \tmov    %rax,%rbp', ' 5ef974f:\te9 a2 fd ff ff       \tjmp    5ef94f6 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1b10c6>', ' 5ef9754:\tf3 0f 1e fa          \tendbr64', ' 5ef9758:\t48 89 c5             \tmov    %rax,%rbp', ' 5ef975b:\te9 8e fd ff ff       \tjmp    5ef94ee <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1b10be>']

def caller_5ef9520_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLER_5EF9520_TXT_EXACT else 'caller_5ef9520.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if caller_5ef9520_txt_exact_mismatch(open(_exact_dir / 'caller_5ef9520.txt').read().splitlines()):
        raise AssertionError('caller_5ef9520.txt exact mismatch')
    data = BIN.read_bytes()
    loads = load_segments(data)

    # 1. artifact digest
    prov = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    want = next(f["sha256"] for f in prov["files"]
                if f["path"] == "artifacts/node/115/hl-node")
    check("artifact digest", sha256_file(BIN) == want, want[:12])

    # 2. manifest
    manifest = {}
    for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        manifest[name.strip()] = digest
    bad = [n for n, d in manifest.items()
           if sha256_file(PACKET / n) != d]
    extra = sorted(p.name for p in PACKET.iterdir()
                   if p.is_file() and p.name not in manifest
                   and p.name != "MANIFEST.sha256")
    check("manifest", not bad and not extra,
          "bad=%s extra=%s" % (bad, extra))

    # 3. excerpt regeneration
    regen_bad = []
    for name, (start, stop) in export_mod.EXCERPTS.items():
        out = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            cwd=str(ROOT), check=True, capture_output=True, text=True).stdout
        if (PACKET / name).read_text() != out:
            regen_bad.append(name)
    check("excerpt regeneration", not regen_bad, str(regen_bad))

    # 4. excerpt bytes vs raw binary
    n_lines = n_bad = 0
    for path in sorted(PACKET.glob("*.txt")):
        if path.name in ("frames.txt", "callers.tsv", "relocations.txt"):
            continue
        for line in path.read_text().splitlines():
            m = INSTR_RE.match(line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            n_lines += 1
            off = vaddr_to_offset(loads, addr, len(raw))
            if off is None or data[off:off + len(raw)] != raw:
                n_bad += 1
                if n_bad <= 5:
                    print("  byte mismatch %s:%#x" % (path.name, addr))
    check("excerpt bytes vs binary", n_bad == 0,
          "%d lines, %d bad" % (n_lines, n_bad))

    # 5. FDE lines
    frames_out = subprocess.run(
        ["readelf", "--debug-dump=frames-interp", str(BIN)],
        check=True, capture_output=True, text=True).stdout
    missing = [ln for ln in (PACKET / "frames.txt").read_text().splitlines()
               if ln.strip() and ln not in frames_out]
    check("FDE lines", not missing, str(missing))

    # 6. census reproduction
    cdata, exec_segs, cloads = census_mod.load_segments()
    calls = census_mod.scan_calls(cdata, exec_segs, census_mod.fde_ranges())
    stored = census_mod.scan_stored_qwords(cdata, cloads)
    rels = census_mod.scan_relative_relocations()
    tsv_lines = ["target\tkind\tsite"]
    for _name, target in census_mod.TARGETS.items():
        for kind in ("call", "jmp"):
            for site in calls[target][kind]:
                tsv_lines.append("0x%x\t%s\t0x%x" % (target, kind, site))
    rel_lines = []
    for _name, target in census_mod.TARGETS.items():
        rel_lines.append("0x%x relative_records:%s" % (
            target, (" " + " ".join("0x%x" % o for o in rels[target]))
            if rels[target] else " none"))
        rel_lines.append("0x%x stored_qwords:%s" % (
            target, (" " + " ".join(
                "0x%x%s" % (v, " (in .rela.dyn, addend field)" if r else "")
                for v, r in stored[target])) if stored[target] else " none"))
    tsv_ok = (PACKET / "callers.tsv").read_text().splitlines() == tsv_lines
    rel_ok = (PACKET / "relocations.txt").read_text().splitlines() == rel_lines
    check("census reproduction", tsv_ok and rel_ok,
          "tsv=%s rel=%s" % (tsv_ok, rel_ok))

    # 7. records + model spot check
    records = json.loads((PACKET / "records.json").read_text())
    spot = records["model_spot_checks"]["render"]
    rendered = model.build_map(dict(spot["snapshot"]), spot["slot_now"])
    check("model spot check", rendered == spot["expected"])

    # 8. model tests
    proc = subprocess.run(
        [sys.executable, "tests/test_snapshot_consumer_8360_115.py"],
        cwd=str(ROOT), capture_output=True, text=True)
    check("model tests", proc.returncode == 0,
          proc.stdout.strip().splitlines()[-1] if proc.stdout else proc.stderr[-200:])

    print("ALL CHECKS PASSED" if not FAILURES
          else "FAILURES: %s" % ", ".join(FAILURES))
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
