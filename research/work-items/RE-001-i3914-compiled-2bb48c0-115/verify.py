# SPDX-License-Identifier: MIT
"""Offline RE-001 #3914. Run at repository root with assertions enabled."""
import hashlib
from io import BytesIO
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-010-i3919-lending-attempt-callers/harness")
PC = 0x2bb48c0
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(tmp, new):
    src = tmp / "src"
    shutil.copytree(BASE, src, ignore=shutil.ignore_patterns("target"))
    link = tmp / "collect.sh"
    shutil.copyfile(HERE / "collect.sh", link)
    link.chmod(0o700)
    p = src / "l1/src/bole/attempts.rs"
    assert sha(p.read_bytes()) == "f8a362f7718b0ae606f88369d13655f81ac2cfcd2516f41e4e77ff19acef714e"
    if new:
        s = p.read_text()
        s = s[:s.index("/// Stands in for one attempt")] + (HERE / "plain.rs").read_text() + s[s.index("#[inline(never)]\npub fn capped_too"):]
        for old, replacement in [
            ("pub a: bool, pub b: bool", "pub a: Level, pub b: Level"),
            ("let one = move |factor: Option<f64>| {\n            plain_two",
             """let (time, address, token, op) = (time, address, token, op);
        let pair = &skips;
        let one = move |factor: Option<f64>| {
            plain_two"""),
            ("op, skips, reserves, amount, meta }, factor)", "op, skips: *pair, reserves, amount, meta }, factor)"),
        ]:
            assert s.count(old) == 1
            s = s.replace(old, replacement)
        p.write_text(s)
    print("attempts.rs", sha(p.read_bytes()))
    env = dict(os.environ, TMPDIR=str(tmp), CARGO_HOME=str(tmp / "home"),
               CARGO_TARGET_DIR=str(tmp / "target"), CARGO_INCREMENTAL="0",
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(link),
               RUSTFLAGS="-Cllvm-args=-import-instr-limit=50 -Awarnings")
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-j1",
                    "--target", "x86_64-unknown-linux-gnu", "--features", "hl_l1/apart"],
                   cwd=src, env=env, check=True)


def objects(directory, constants):
    bodies = {}
    for p in directory.glob("*.o"):
        e = ELFFile(BytesIO(p.read_bytes()))
        assert e["e_machine"] == "EM_X86_64" and e["e_type"] == "ET_REL"
        sym = e.get_section_by_name(".symtab")
        for y in sym.iter_symbols():
            tags = ("5retry8attempts", "8attempts5plain", "8attempts8simulate", "11search_tree", "16binary_search_by")
            if y["st_info"]["type"] != "STT_FUNC" or not any(k in y.name for k in tags):
                continue
            sec = e.get_section(y["st_shndx"])
            assert y["st_value"] == 0 and y["st_size"] == sec.data_size
            rel = e.get_section_by_name(".rela" + sec.name)
            rows = {}
            for r in rel.iter_relocations() if rel else ():
                o = r["r_offset"]
                assert r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4
                assert sec.data()[o:o+4] == bytes(4) and all(abs(o-a) >= 4 for a in rows)
                z = sym.get_symbol(r["r_info_sym"])
                rows[o] = (r["r_info_type"], z.name or e.get_section(z["st_shndx"]).name)
                if z.name.startswith(".LCPI") and o in (0x224, 0x22e):
                    start = z["st_value"]
                    constants[y.name, o] = e.get_section(z["st_shndx"]).data()[start:start+16]
            assert y.name not in bodies
            bodies[y.name] = sec.data(), rows
    return bodies


def destination(t, pc, off):
    assert t[off-1] == 0xe8
    return pc + off + 4 + int.from_bytes(t[off:off+4], "little", signed=True)


def differences(b, t, rows):
    assert len(b) == len(t)
    mask = {i for o in rows for i in range(o, o+4)}
    diff = [i for i, (x, y) in enumerate(zip(b, t)) if x != y]
    return diff, [i for i in diff if i not in mask]


def report(pc, b, t, rows):
    print(hex(pc), "object", len(b), sha(b), "target", len(t), sha(t))
    if len(b) != len(t):
        print("unequal extents, no aligned comparison")
        return
    diff, outside = differences(b, t, rows)
    print("raw equal", len(b)-len(diff), "masked", 4*len(rows),
          "outside differences", len(outside), "of", len(b)-4*len(rows))
    if pc != PC:
        assert not outside
    else:
        print("outside offsets (hex)", " ".join(f"{i:x}" for i in outside))


def forwarding(b, slot, lookup):
    # Fixed instruction slices. The two stack layouts stay distinct.
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    ins = {i.address: (i.mnemonic, i.op_str) for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(b, 0)}
    for off, operands in [
        (0x4c, "rax, qword ptr [rdx + 0x30]"),
        (0x50, f"qword ptr [rsp + {slot:#x}], rax"),
        (0x62, "r13, qword ptr [rdx + 0x20]"),
        (0x1c2, "r15, r13"),
        (lookup, f"rax, qword ptr [rsp + {slot:#x}]"),
        (lookup+5, "qword ptr [rsp + 0x68], rax"),
        (lookup+10, "rdi, r15"),
        (0x479, f"rax, qword ptr [rsp + {slot:#x}]"),
        (0x47e, "qword ptr [rsp + 0x68], rax"),
        (0x49e, "qword ptr [rsp + 0x78], r15"),
        (0x4d8, "rsi, qword ptr [rsp + 0x48]"),
    ]:
        assert ins[off] == ("mov", operands), (off, ins[off])
    assert ins[0x4dd] == ("lea", "rdx, [rsp + 0x68]")


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · Compiled reserve lookup at 0x2bb48c0', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'The [inventory](../RE-001-node115-l1-shared-binary-inventory/undecided.tsv)', 'leaves ownership between l1-shared and exchange undecided. Identity stays open.', '', '## Result', '', 'The [caller harness](../RE-010-i3919-lending-attempt-callers/harness/)', 'leaves one attempt opaque. [plain.rs](plain.rs) adapts its MIT capped', 'attempt to the [forwarded key](../RE-001-i3914-115-2bb48c0/) in a scratch', "copy. The caller's relocation at +0x137 selects the compiled retry body.", 'The target call at 0x2762116 goes to the 2,515-byte extent', '[0x2bb48c0, 0x2bb5293).', '', '| Build | Body bytes | Raw equal | Object relocation bytes | Equal outside |', '|---|---:|---:|---:|---:|', '| [Original](baseline.log) | 908 | unequal extents | — | — |', '| [Candidate](candidate.log) | 2,515 | 1,936 | 116 | 1,930 / 2,399 |', '', 'The full comparison uses fixed offsets and excludes only four bytes per', 'object PC32, PLT32 or GOTPCREL field (29 fields). There are **469 differences**', 'outside these fields. Both 774-byte callers and the 2,435-byte capped sibling', 'retain zero differences outside relocations. Both logs include raw body hex.', '', '## What the build establishes', '', '* The two bytes called Skips in the caller model are consistent with the', '  existing pair of Level values. Capture +0x58 is compared with 2 and 0,', '  which rules out treating it as a Rust bool for this selection. When enabled,', '  these select 90% and 95% respectively. The object constants equal the', '  16 bytes at 0x453510 and 0x454e30. The second byte feeds the class and', '  the applied level. Names and enum domains remain inferred. The closure', '  borrows the pair after capturing time, address, token and operation.', '* Both builds of the lookup (candidate and target) load the key at capture', '  +0x30 and collection at +0x20. The key spills to stack +0x10 in the', '  candidate and +0x18 in #115. It is reloaded for lookup and again for the', '  outgoing record at stack +0x68. R15 supplies the collection at record', '  +0x10. RSI is restored separately. The apply call is at +0x4e2 in both.', '* The existing L1Map<u64, Reserve> produces two direct search relocations.', '  Following each symbol within this build gives **146/146 raw bytes** at', '  0x35bf460 (tree) and **308/308** at 0x4556410 (ring), without relocations.', '  The tree call occurs at +0x3cd versus target +0x3d3. The ring call at', '  +0x405 lines up. From +0x400 through the carry branch, ending before', '  +0x455, all 81 bytes outside its displacement agree, including the', '  unsigned length bound, wrap, 184-byte stride and loads at +0x18/+0x20.', '  These are existing helpers, with no additional function credit.', '', 'The limit branch schedules a spill differently and the maximum call also', 'comes six bytes early. No shift or stack normalization. A guarded match', 'trial gave 2,566 bytes and a copied-pair trial with a named limits record', 'gave 2,510. The harness retains stand-ins including max_amount and accrue.', 'No linked placement, complete call/data or vtable closure, unwind verdict,', 'runtime, ownership, whole-ELF or gate claim.', '', '## Replay', '', 'From repository root, using macOS, installed rustup 1.95.0 with Linux x86-64', 'std, Python 3.12, pyelftools 0.33 and Capstone 5.0.7. Tested against', '`3a2ab957b183a2955a8848616ff36a956d078d9c`. Caller harness unchanged at', '`8bf9867cbffe32a5f335b85e251438a00fc1a71a`.', '', '```sh', 'set -eo pipefail', 'export PATH=/opt/homebrew/opt/rustup/bin:$PATH', 'P=research/work-items/RE-001-i3914-compiled-2bb48c0-115', '(cd "$P" && shasum -a 256 -c MANIFEST.sha256)', 'for mode in baseline candidate; do', '  python3 -I "$P/verify.py" "$mode" | diff -u "$P/$mode.log" -', 'done', '```', '', '[verify.py](verify.py) builds the existing three local packages offline', 'with one Cargo job, release thin LTO, overflow checks, feature apart and', 'import limit 50. [collect.sh](collect.sh) retains pre-link objects only.', 'Four bit flips exercise the length displacement, stride, outgoing key slot', 'and collection slot. The last two also fail the decoded operand checks.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def verify(items, node, new, constants):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    for tag, pc, addr, size in [("8attempts8simulate", 0x2761cd0, 0x2bb68e0, 2435),
                                ("8attempts5plain", 0x2761fe0, PC, 2515)]:
        caller, = [k for k in items if tag in k]
        b, rows = items[caller]
        t = node(pc, 774)
        assert len(b) == len(t)
        report(pc, b, t, rows)
        (off, key), = [(o, k) for o, (kind, k) in rows.items() if "5retry8attempts" in k and kind == 4]
        assert destination(t, pc, off) == addr
        print("caller", hex(pc+off-1), "->", hex(addr), key)
        b, rows = items[key]
        t = node(addr, size)
        assert len(b) == (908 if addr == PC and not new else size)
        report(addr, b, t, rows)
    print("object hex", b.hex())
    print("target hex", t.hex())
    for off, (kind, name) in sorted(rows.items()):
        print(f"rel +{off:x}", kind, name.split(".llvm.")[0] if not name.startswith("anon.") else "anon")
    if not new:
        assert all("search_tree" not in k and "binary_search_by" not in k for _, k in rows.values())
        return
    assert len(rows) == 29 and len(differences(b, t, rows)[1]) == 469
    for field, target_field, tag, addr, length in [
        (0x285, 0x28b, "max_amount", 0x2bba100, 0),
        (0x3ce, 0x3d4, "11search_tree", 0x35bf460, 146),
        (0x406, 0x406, "16binary_search_by", 0x4556410, 308),
        (0x4e3, 0x4e3, "5apply", 0x2bb98a0, 0),
    ]:
        kind, name = rows[field]
        assert kind == 4 and tag in name and b[field-1] == 0xe8
        assert destination(t, PC, target_field) == addr
        print(f"object +{field-1:x} {tag} paired with {PC+target_field-1:#x} -> {addr:#x}")
        if length:
            helper, rel = items[name]
            assert not rel and helper == node(addr, length)
            report(addr, helper, node(addr, length), rel)
    # Ring lookup through the checked sum. One call displacement.
    assert [i for i in differences(b, t, rows)[1] if 0x400 <= i < 0x455] == []
    assert [o for o in rows if 0x400 <= o < 0x455] == [0x406]
    print("ring +400..455 outside equal 81/81")
    forwarding(t, 0x18, 0x396)
    forwarding(b, 0x10, 0x390)
    for field, target_field, percent in [(0x22e, 0x211, 90), (0x224, 0x227, 95)]:
        va = PC + target_field + 4 + int.from_bytes(t[target_field:target_field+4], "little", signed=True)
        raw = constants[key, field]
        assert raw == node(va, 16) == (1).to_bytes(8, "little") + (percent * 10**12).to_bytes(8, "little")
        print(f"constant +{field:x} -> {va:#x}", raw.hex())
    for off in (0x415, 0x436, 0x482, 0x4a2):
        changed = bytearray(b)
        changed[off] ^= 1
        assert differences(changed, t, rows)[1] == sorted(differences(b, t, rows)[1] + [off])
        if off in (0x482, 0x4a2):
            try:
                forwarding(bytes(changed), 0x10, 0x390)
            except AssertionError:
                pass
            else:
                raise AssertionError("accepted changed forwarding")
        print(f"detected bit flip +{off:x}")


if __name__ == "__main__":
    if not __debug__ or sys.argv[1:] not in (["baseline"], ["candidate"]):
        sys.exit("use verify.py baseline|candidate without -O")
    new = sys.argv[1] == "candidate"
    with open("artifacts/node/115/hl-node", "rb") as f, tempfile.TemporaryDirectory() as d:
        assert hashlib.file_digest(f, "sha256").hexdigest() == DIGEST
        print(sys.argv[1], DIGEST, subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())

        def node(a, n):
            f.seek(a if a < 0x500000 else a - 0x1000)
            return f.read(n)

        build(Path(d), new)
        constants = {}
        verify(objects(Path(d), constants), node, new, constants)
