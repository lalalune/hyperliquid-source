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
    if not (len(matches) == 1):
        raise AssertionError((hex(address), len(matches)))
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
    if not (len(data) == 105896032 and digest(data) == SHA):
        raise AssertionError()
    text = [s for s in sections(data) if s["name"] == ".text"]
    if not (len(text) == 1 and text[0]["address"] <= VA and VA + SIZE <= text[0]["address"] + text[0]["size"]):
        raise AssertionError()
    offset = text[0]["offset"] + VA - text[0]["address"]
    body = data[offset:offset + SIZE]
    if not (len(body) == SIZE and body == (PACKET / "target.bin").read_bytes()):
        raise AssertionError()
    insns = target_insns()
    if not (len(insns) == 157):
        raise AssertionError()
    fde, calls, pads = decode_fde(data, VA)
    if not (fde["range"] == SIZE):
        raise AssertionError()
    if not (pads == [0x366B324, 0x366B329]):
        raise AssertionError()
    print("node sha256", SHA)
    print("target", hex(VA), SIZE, "B,", len(insns), "insns; body sha256", digest(body))
    print("target 0x158 residual offsets:", err_sites(insns))
    print("target LSDA calls:", [(hex(a), length, hex(pad) if pad else 0) for a, length, pad in calls])
    print("target distinct landing pads:", len(pads), [hex(pad) for pad in pads])
    return data, body, insns


def symbol_section(obj):
    lines = subprocess.run(["objdump", "-h", obj], capture_output=True, text=True, check=True).stdout.splitlines()
    found = [line.split()[1] for line in lines if "modify_sub_account" in line and line.split()[1].startswith(".text.")]
    if not (len(found) <= 1):
        raise AssertionError(found)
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
            if not (text.count(old) == 1):
                raise AssertionError()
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
        if not (len(selected) == 1):
            raise AssertionError(selected)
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
        if not (sizes == [len(body)]):
            raise AssertionError((sizes, len(body)))
        reloc_lines = subprocess.run(["objdump", "-r", "--section=" + section, obj],
                                     capture_output=True, text=True, check=True).stdout.splitlines()
        relocations = []
        for line in reloc_lines:
            match = re.match(r"^([0-9a-f]+)\s+(R_X86_64_(?:PLT32|GOTPCREL))\s+(\S+)$", line)
            if match:
                offset, kind, symbol = match.groups()
                if not (re.search(r"-0x0*4$", symbol)):
                    raise AssertionError(symbol)
                symbol = re.sub(r"-0x0*4$", "", symbol)
                relocations.append({"offset": int(offset, 16), "kind": kind, "symbol": symbol, "addend": -4})
        linked = target_dir / "x86_64-unknown-linux-gnu/release/hl_i3925_b1_bin"
        linked_data = linked.read_bytes()
        nm_linked = subprocess.run(["nm", "-S", "--defined-only", str(linked)],
                                   capture_output=True, text=True, check=True).stdout
        addresses = [(int(line.split()[0], 16), int(line.split()[1], 16))
                     for line in nm_linked.splitlines() if "modify_sub_account" in line]
        if not (len(addresses) == 1 and addresses[0][1] == len(body)):
            raise AssertionError(addresses)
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
    if not (overlapping == ["node115-i3925-vaults-rename-366b0d0"]):
        raise AssertionError(overlapping)
    print("registry windows overlapping 0x366b0d0..0x366b350:", overlapping)


def main():
    _, _, target = target_facts()
    registry_check()
    if "--rebuild" not in sys.argv:
        return
    first = build()
    second = build()
    if not (first["body"] == second["body"]):
        raise AssertionError()
    if not (first["relocations"] == second["relocations"]):
        raise AssertionError()
    print("two fresh candidate builds: byte-identical body and relocation records")
    result_metrics = print_result("candidate", first, target)
    if not (len(first["body"]) == 573):
        raise AssertionError()
    if not (result_metrics["candidate_instructions"] == 145):
        raise AssertionError()
    if not (result_metrics["normalized_equal_instructions"] == 134):
        raise AssertionError()
    if not (len(result_metrics["non_equal_opcode_groups"]) == 6):
        raise AssertionError()
    if not (first["pads"] == [0x211, 0x216]):
        raise AssertionError()
    if not (len(first["relocations"]) == 7):
        raise AssertionError()
    control = build(control=True)
    control_metrics = print_result("control", control, target)
    if not (len(control["body"]) == 541):
        raise AssertionError()
    if not (control_metrics["candidate_instructions"] == 139):
        raise AssertionError()
    if not (control_metrics["normalized_equal_instructions"] == 96):
        raise AssertionError()
    if not (len(control["pads"]) == 1):
        raise AssertionError()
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
        if not (first["body"] == (PACKET / "candidate.bin").read_bytes()):
            raise AssertionError()
        if not (first["dis"] == (PACKET / "candidate.dis").read_text()):
            raise AssertionError()
        records = json.loads((PACKET / "records.json").read_text())
        if not (records["candidate"]["body_sha256"] == digest(first["body"])):
            raise AssertionError()
        if not (records["candidate"]["relocations"] == first["relocations"]):
            raise AssertionError()
        if not (records["control"]["landing_pad_offsets"] == control["pads"]):
            raise AssertionError()
        print("committed candidate bytes, disassembly, records and controls: OK")


if __name__ == "__main__":
    main()
