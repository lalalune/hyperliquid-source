"""Verify the bounded node #115 subaccount cleanup-pad narrowing (issue 3925).

Default: authenticated target facts and committed-evidence checks.
--rebuild: two fresh offline candidate builds plus the original-source control.
--write: regenerate derived evidence after a deliberate source change.
No captured executable is run; only independently rebuilt harnesses are compiled.
"""
import difflib
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, SIZE = 0x366B0D0, 640
sys.path.insert(0, str(ROOT / "tools"))
import foundation_lsda_call_site as lsda  # noqa: E402
from elf_index import sections  # noqa: E402


def digest(data):
    return hashlib.sha256(data).hexdigest()


def norm(ins):
    ins = ins.split("#")[0].split("<")[0].strip().lower()
    for word in ("xmmword ptr", "qword ptr", "dword ptr", "word ptr", "byte ptr"):
        ins = ins.replace(word, "")
    ins = re.sub(r"\s+", " ", ins)
    ins = re.sub(r" ?([,\[\]+-]) ?", r"\1", ins)
    ins = re.sub(r"^(call|j\w+) \S+", r"\1 X", ins)
    ins = re.sub(r"rip[+-]0x[0-9a-f]+", "rip", ins)
    return ins.strip()


def objdump(args, reloc=False):
    cmd = ["objdump", "-dr" if reloc else "-d", "--no-show-raw-insn", "-M", "intel"] + args
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.splitlines()


def instruction_lines(lines):
    return [line.split("\t", 1)[1] for line in lines
            if re.match(r"^ +[0-9a-f]+:", line) and "\t" in line]


def target_insns():
    lines = objdump([f"--start-address={VA}", f"--stop-address={VA + SIZE}", str(NODE)])
    return [(int(line.split(":")[0], 16), line.split("\t", 1)[1]) for line in lines
            if re.match(r"^ +[0-9a-f]+:", line) and "\t" in line]


def err_sites(insns):
    out = []
    for i, (_, ins) in enumerate(insns):
        match = re.search(r"word ptr \[(\w+)\],0x158$", ins.lower())
        if not match:
            continue
        base = match.group(1)
        near = " ".join(x[1].lower() for x in insns[max(0, i - 5):i + 6])
        offsets = sorted(set(re.findall(r"ptr \[" + base + r"\+(0x[0-9a-f]+)\],", near)))
        out.append(offsets)
    return out


def decode_fde(data, address):
    by_name = {s["name"]: s for s in lsda.parse_sections(data)}
    eh, gcc = by_name[".eh_frame"], by_name[".gcc_except_table"]
    _, fdes = lsda.walk_eh_frame(data[eh["offset"]:eh["offset"] + eh["size"]], eh["va"])
    matches = [f for f in fdes if f["entry"] == address]
    assert len(matches) == 1, (hex(address), len(matches))
    fde = matches[0]
    table = lsda.decode_lsda(data[gcc["offset"]:gcc["offset"] + gcc["size"]],
                             fde["lsda"]["value"], gcc["va"])
    integer = lambda value: int(value, 0) if isinstance(value, str) else value
    calls = [(address + integer(c["start_offset"]), integer(c["byte_length"]),
              address + integer(c["landing_pad"]) if integer(c["landing_pad"]) else 0)
             for c in table["call_sites"]]
    pads = sorted({call[2] for call in calls if call[2]})
    return fde, calls, pads


def target_facts():
    data = NODE.read_bytes()
    assert len(data) == 105896032 and digest(data) == SHA
    text = [s for s in sections(data) if s["name"] == ".text"]
    assert len(text) == 1 and text[0]["address"] <= VA and VA + SIZE <= text[0]["address"] + text[0]["size"]
    offset = text[0]["offset"] + VA - text[0]["address"]
    body = data[offset:offset + SIZE]
    assert len(body) == SIZE and body == (PACKET / "target.bin").read_bytes()
    insns = target_insns()
    assert len(insns) == 157
    fde, calls, pads = decode_fde(data, VA)
    assert fde["range"] == SIZE
    assert pads == [0x366B324, 0x366B329]
    print("node sha256", SHA)
    print("target", hex(VA), SIZE, "B,", len(insns), "insns; body sha256", digest(body))
    print("target 0x158 residual offsets:", err_sites(insns))
    print("target LSDA calls:", [(hex(a), length, hex(pad) if pad else 0) for a, length, pad in calls])
    print("target distinct landing pads:", len(pads), [hex(pad) for pad in pads])
    return data, body, insns


def symbol_section(obj):
    lines = subprocess.run(["objdump", "-h", obj], capture_output=True, text=True, check=True).stdout.splitlines()
    found = [line.split()[1] for line in lines if "modify_sub_account" in line and line.split()[1].startswith(".text.")]
    assert len(found) <= 1, found
    return found[0] if found else None


def build(control=False):
    tmp = Path(tempfile.mkdtemp(prefix="i3925-cleanup-"))
    try:
        source = tmp / "harness"
        shutil.copytree(PACKET / "harness", source)
        if control:
            path = source / "l1/src/sub_account.rs"
            text = path.read_text()
            old = "if let Some(name) = action.name.as_deref() {"
            assert text.count(old) == 1
            path.write_text(text.replace(old, "if let Some(name) = &action.name {"))
        target_dir = tmp / "target"
        cmd = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "--target",
               "x86_64-unknown-linux-gnu", "--manifest-path", str(source / "Cargo.toml")]
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(target_dir))
        print("$ RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR=<fresh> cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu --manifest-path <packet>/harness/Cargo.toml",
              "(original-source control)" if control else "")
        subprocess.run(cmd, env=env, check=True, capture_output=True)
        objects = sorted(glob.glob(str(target_dir / "x86_64-unknown-linux-gnu/release/deps/hl_i3925_b1_bin-*.rcgu.o")))
        selected = [(obj, symbol_section(obj)) for obj in objects]
        selected = [(obj, section) for obj, section in selected if section]
        assert len(selected) == 1, selected
        obj, section = selected[0]
        body_path = tmp / "body.bin"
        subprocess.run(["objcopy", f"--dump-section", f"{section}={body_path}", obj], check=True)
        body = body_path.read_bytes()
        dis = objdump(["--section=" + section, obj], reloc=True)
        dis = ["<rebuilt-object>:     file format elf64-x86-64" if line.endswith(":     file format elf64-x86-64") else line
               for line in dis]
        insns = instruction_lines(dis)
        nm = subprocess.run(["nm", "-S", "--defined-only", obj], capture_output=True, text=True, check=True).stdout
        sizes = [int(line.split()[1], 16) for line in nm.splitlines() if "modify_sub_account" in line]
        assert sizes == [len(body)], (sizes, len(body))
        reloc_lines = subprocess.run(["objdump", "-r", "--section=" + section, obj],
                                     capture_output=True, text=True, check=True).stdout.splitlines()
        relocations = []
        for line in reloc_lines:
            match = re.match(r"^([0-9a-f]+)\s+(R_X86_64_(?:PLT32|GOTPCREL))\s+(\S+)$", line)
            if match:
                offset, kind, symbol = match.groups()
                assert re.search(r"-0x0*4$", symbol), symbol
                symbol = re.sub(r"-0x0*4$", "", symbol)
                relocations.append({"offset": int(offset, 16), "kind": kind, "symbol": symbol, "addend": -4})
        linked = target_dir / "x86_64-unknown-linux-gnu/release/hl_i3925_b1_bin"
        linked_data = linked.read_bytes()
        nm_linked = subprocess.run(["nm", "-S", "--defined-only", str(linked)],
                                   capture_output=True, text=True, check=True).stdout
        addresses = [(int(line.split()[0], 16), int(line.split()[1], 16))
                     for line in nm_linked.splitlines() if "modify_sub_account" in line]
        assert len(addresses) == 1 and addresses[0][1] == len(body), addresses
        _, calls, pads = decode_fde(linked_data, addresses[0][0])
        relative_pads = [pad - addresses[0][0] for pad in pads]
        return {"body": body, "insns": insns, "dis": "\n".join(dis) + "\n",
                "relocations": relocations, "calls": calls, "pads": relative_pads}
    finally:
        shutil.rmtree(tmp)


def metrics(candidate, target):
    a = [norm(x) for x in candidate["insns"]]
    b = [norm(x[1]) for x in target]
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    equal = sum(block.size for block in matcher.get_matching_blocks())
    groups = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            groups.append({"op": tag, "candidate": a[i1:i2], "target": b[j1:j2]})
    return {"candidate_instructions": len(a), "target_instructions": len(b),
            "normalized_equal_instructions": equal, "non_equal_opcode_groups": groups}


def print_result(name, result, target):
    result_metrics = metrics(result, target)
    print(name, "body", len(result["body"]), "B; sha256", digest(result["body"]))
    print(name, "insns", result_metrics["candidate_instructions"], "target", result_metrics["target_instructions"],
          "normalized equal", result_metrics["normalized_equal_instructions"])
    print(name, "0x158 residual offsets:", err_sites([(0, x) for x in result["insns"]]))
    print(name, "distinct landing pads:", len(result["pads"]), [hex(x) for x in result["pads"]])
    print(name, "relocations:", len(result["relocations"]))
    print(name, "non-equal opcode groups:", len(result_metrics["non_equal_opcode_groups"]))
    for group in result_metrics["non_equal_opcode_groups"]:
        print(" ", group["op"], group["candidate"][:6], "||", group["target"][:6])
    return result_metrics


def registry_check():
    from vaults_registry_i3925 import load
    windows = load()["windows"]
    overlapping = []
    for item in windows:
        if item.get("target") != "node115":
            continue
        start, end = item["start"], item["end"]
        if start < VA + SIZE and VA < end:
            overlapping.append(item["id"])
    # The later exact rebuild (RE-010-i3925-vaults-rename-exits) holds the only window.
    assert overlapping == ["node115-i3925-vaults-rename-366b0d0"], overlapping
    print("registry windows overlapping 0x366b0d0..0x366b350:", overlapping)


EXPECTED_OFFLINE_LOG_EXACT = ['node sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'target 0x366b0d0 640 B, 157 insns; body sha256 6e3cbb2b1cf0f9b405ee1a77401e228b18912a763e4e019ab307321d253e9fc3', "target 0x158 residual offsets: [['0x18', '0x8'], ['0x8']]", "target LSDA calls: [('0x366b0f8', 11, '0x366b329'), ('0x366b1dc', 16, '0x366b324'), ('0x366b1ec', 356, 0)]", "target distinct landing pads: 2 ['0x366b324', '0x366b329']", "registry windows overlapping 0x366b0d0..0x366b350: ['node115-i3925-vaults-rename-366b0d0']", '$ RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR=<fresh> cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu --manifest-path <packet>/harness/Cargo.toml', '$ RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR=<fresh> cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu --manifest-path <packet>/harness/Cargo.toml', 'two fresh candidate builds: byte-identical body and relocation records', 'candidate body 573 B; sha256 c627fad2d5145b8de677c0f0ee274092234504ae0f773cf6bc4b25f0f13e90fb', 'candidate insns 145 target 157 normalized equal 134', "candidate 0x158 residual offsets: [['0x18', '0x8'], ['0x10', '0x8']]", "candidate distinct landing pads: 2 ['0x211', '0x216']", 'candidate relocations: 7', 'candidate non-equal opcode groups: 6', "  delete ['mov rcx,[r15+0x8]'] || []", "  replace ['mov[r14+0x8],rcx', 'mov[r14+0x10],r8'] || ['mov[r14+0x8],r15']", "  insert [] || ['mov rcx,[r15+0x8]']", "  replace ['lea rax,[r15+0x18]'] || ['mov rax,rbx', 'neg rax', 'mov eax,[r15+0x28]', 'mov[r14+0x26],eax', 'movups xmm0,[r15+0x18]', 'movups[r14+0x16],xmm0']", "  replace ['test rbx,rbx', 'je X', 'mov rdi,[r15+0x8]', 'mov rsi,rbx', 'xor edx,edx', 'call[rip]'] || ['jb X']", "  replace ['jne X'] || ['je X', 'mov rdi,[r15+0x8]', 'mov rsi,rbx', 'xor edx,edx', 'call[rip]']", '$ RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR=<fresh> cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu --manifest-path <packet>/harness/Cargo.toml (original-source control)', 'control body 541 B; sha256 faeb219cdc5c8a3ff4e463f507b10c94dab5e2bff4d6ef9a4b9c1adf263e6ee9', 'control insns 139 target 157 normalized equal 96', "control 0x158 residual offsets: [['0x18', '0x8'], ['0x8']]", "control distinct landing pads: 1 ['0x1fe']", 'control relocations: 7', 'control non-equal opcode groups: 23', "  replace ['mov rbx,rdi', 'mov r14,[rcx]', 'mov rax,r14'] || ['mov r14,rdi', 'mov rbx,[rcx]', 'mov rax,rbx']", "  replace ['mov rax,r14'] || ['mov rax,rbx']", "  replace ['test r14,r14'] || ['test rbx,rbx']", "  replace ['mov rsi,r14'] || ['mov rsi,rbx']", "  replace ['mov[rbx+0x8],r14', 'mov[rbx+0x18],r15', 'mov[rbx],0x158'] || ['mov[r14+0x8],rbx', 'mov[r14+0x18],r15', 'mov[r14],0x158']", "  replace ['mov[rbx],0x158', 'mov[rbx+0x8],r15', 'test r14,r14'] || ['mov[r14],0x158', 'mov[r14+0x8],r15', 'test rbx,rbx']", "  insert [] || ['mov rcx,[r15+0x8]']", "  delete ['mov rcx,[r15+0x8]'] || []", "  replace ['lea rax,[r15+0x18]', 'mov rcx,r14'] || ['mov rax,rbx', 'neg rax', 'mov eax,[r15+0x28]', 'mov[r14+0x26],eax', 'movups xmm0,[r15+0x18]', 'movups[r14+0x16],xmm0']", "  replace ['mov[rbx+0x26],ecx'] || ['mov[r14+0x26],ecx']", "  replace ['movups[rbx+0x16],xmm0'] || ['movups[r14+0x16],xmm0']", "  replace ['movdqu[rbx+0x2],xmm0'] || ['movdqu[r14+0x2],xmm0']", "  replace ['mov[rbx+0x12],eax', 'mov[rbx],0xeb'] || ['mov[r14+0x12],eax', 'mov[r14],0xeb']", "  replace ['test r14,r14', 'je X', 'mov rdi,[r15+0x8]', 'mov rsi,r14', 'xor edx,edx', 'call[rip]'] || ['jb X']", "  replace ['movaps[rbx+0x60],xmm0'] || ['movaps[r14+0x60],xmm0']", "  replace ['movaps[rbx+0x50],xmm0'] || ['movaps[r14+0x50],xmm0']", "  replace ['movaps[rbx+0x40],xmm0'] || ['movaps[r14+0x40],xmm0']", "  replace ['movaps[rbx+0x30],xmm3', 'movdqa[rbx+0x20],xmm2', 'movdqa[rbx+0x10],xmm1', 'movdqa[rbx],xmm0', 'test r14,r14', 'jne X'] || ['movaps[r14+0x30],xmm3', 'movdqa[r14+0x20],xmm2', 'movdqa[r14+0x10],xmm1', 'movdqa[r14],xmm0', 'test rbx,rbx', 'je X']", "  replace ['mov[r13-0x58],r14'] || ['mov[r13-0x58],rbx']", "  replace ['mov[rbx],0x1a2', 'mov rax,rbx'] || ['mov[r14],0x1a2', 'mov rax,r14']", "  replace ['mov rbx,rax', 'test r14,r14', 'jle X'] || ['mov r14,rax', 'jmp X', 'mov r14,rax', 'mov rax,rbx', 'neg rax', 'jo X']", "  replace ['mov rsi,r14'] || ['mov rsi,rbx']", "  replace ['mov rdi,rbx'] || ['mov rdi,r14']"]

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    _, _, target = target_facts()
    registry_check()
    if "--rebuild" not in sys.argv:
        return
    first = build()
    second = build()
    assert first["body"] == second["body"]
    assert first["relocations"] == second["relocations"]
    print("two fresh candidate builds: byte-identical body and relocation records")
    result_metrics = print_result("candidate", first, target)
    assert len(first["body"]) == 573
    assert result_metrics["candidate_instructions"] == 145
    assert result_metrics["normalized_equal_instructions"] == 134
    assert len(result_metrics["non_equal_opcode_groups"]) == 6
    assert first["pads"] == [0x211, 0x216]
    assert len(first["relocations"]) == 7
    control = build(control=True)
    control_metrics = print_result("control", control, target)
    assert len(control["body"]) == 541
    assert control_metrics["candidate_instructions"] == 139
    assert control_metrics["normalized_equal_instructions"] == 96
    assert len(control["pads"]) == 1
    if "--write" in sys.argv:
        (PACKET / "candidate.bin").write_bytes(first["body"])
        (PACKET / "candidate.dis").write_text(first["dis"])
        target_dis = objdump([f"--start-address={VA}", f"--stop-address={VA + SIZE}", str(NODE)])
        (PACKET / "target.dis").write_text("\n".join(target_dis) + "\n")
        records = {
            "schema_version": 1,
            "target": {"sha256": SHA, "start": VA, "end": VA + SIZE, "bytes": SIZE,
                       "body_sha256": digest((PACKET / "target.bin").read_bytes()), "instructions": 157,
                       "landing_pads": [0x366B324, 0x366B329]},
            "candidate": {"source": "harness/l1/src/sub_account.rs", "bytes": len(first["body"]),
                          "body_sha256": digest(first["body"]), "instructions": 145,
                          "normalized_equal_instructions": 134, "non_equal_opcode_groups": 6,
                          "landing_pad_offsets": first["pads"], "relocations": first["relocations"],
                          "residual_offsets": err_sites([(0, x) for x in first["insns"]])},
            "control": {"change": "Replace action.name.as_deref() with &action.name",
                        "bytes": len(control["body"]), "instructions": 139,
                        "normalized_equal_instructions": 96, "landing_pad_offsets": control["pads"]},
            "status": "unmatched extent and six normalized opcode groups; no registry or gate credit",
        }
        (PACKET / "records.json").write_text(json.dumps(records, indent=2) + "\n")
    else:
        assert first["body"] == (PACKET / "candidate.bin").read_bytes()
        assert first["dis"] == (PACKET / "candidate.dis").read_text()
        records = json.loads((PACKET / "records.json").read_text())
        assert records["candidate"]["body_sha256"] == digest(first["body"])
        assert records["candidate"]["relocations"] == first["relocations"]
        assert records["control"]["landing_pad_offsets"] == control["pads"]
        print("committed candidate bytes, disassembly, records and controls: OK")


if __name__ == "__main__":
    main()
