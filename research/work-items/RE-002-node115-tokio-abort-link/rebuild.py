"""Rebuild #115 Tokio drop_abort_handle from disjoint task vtable callbacks."""
from collections import defaultdict
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SCHEDULER = "a2a823408e94775c49d0fbbb20fb71c82db4d4c8db6f3914fa95c0e444460736"
DRIVER = "431f7532ab1cb37fce3a9d7b21bb2480cf0afa725d7ba0a038f1168344eec247"
REGISTRY = "f675fbcda6cbadb1e9be5dd024e6d79175cb7189e8df359bb9d87f93352e8165"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def section(deps, unit, index):
    path, = deps.glob(f"driverprobe-*.tokio-*-cgu.{unit:02d}.rcgu.o.rcgu.o")
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    source = elf.get_section(index)
    reloc, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
    syms = elf.get_section(reloc["sh_link"])
    fields = [(r["r_offset"], r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name, r["r_addend"])
              for r in reloc.iter_relocations()]
    return source.name, source.data(), fields


def anchors(deps, frames, read):
    # Keep full symbol hashes. A separate worker method references the
    # identical two data symbols and panic GOT entry in the same build.
    name, raw, fields = section(deps, 3, 48)
    other, body, refs = section(deps, 4, 101)
    table, data, layout = section(deps, 13, 117)
    require("raw17drop_abort_handle" in name and len(raw) == 58 and
            [(p, k, a) for p, k, _, a in fields] == [(22, 4, -4), (36, 2, -4), (43, 2, -4), (54, 9, -4)],
            "compiler template")
    require("drop_in_place" in fields[0][2] and "task..core..Cell" in fields[0][2], "task drop")
    roles = ("poll", "schedule", "dealloc", "try_read_output", "drop_join_handle_slow",
             "drop_abort_handle", "shutdown")
    require(len(layout) == len(roles) and len(data) == 80 and not any(data[:56]), "task vtable")
    for j, (p, k, s, add) in enumerate(layout):
        require((p, k, add) == (8*j, 1, 0) and roles[j] in s, "slot role")
    require(name == ".text."+layout[5][2], "abort callback")
    proof = HERE.parent/"RE-002-node115-tokio-scheduler-link/linked-comparison.json"
    report = json.loads(checked(proof, SCHEDULER))
    anchor = 0x5ce3d00
    row, = [r for r in report["records"] if r["start"] == anchor]
    code = read(anchor)
    require(row["end"] == frames[anchor][0] and digest(code) == row["sha256"]
            and digest(body) == row["unlinked_sha256"], "scheduler witness")
    bindings = []
    for p, k, s, add in fields[1:]:
        q, = [q for q, kind, symbol, a in refs if (kind, symbol, a) == (k, s, add)]
        dst = anchor+q-add+struct.unpack_from("<i", code, q)[0]
        require([d for build in row["builds"] for off, kind, _, d, a in build["fields"]
                 if (off, kind, a) == (q, k, add)] == [dst], "scheduler operand")
        bindings.append([p, k, s, dst, add])
    return name, raw, fields[0], bindings, dict(caller=anchor, method=other, input=digest(body),
                                                linked=digest(code), table=table, data=data.hex(), fields=layout)


def direct(code, va, frames, decoder):
    calls = []
    length = 0
    for ins in decoder.disasm(code, va):
        length += ins.size
        if ins.mnemonic not in ("jmp", "call") or ins.operands[0].type != X86_OP_IMM:
            continue
        target = ins.operands[0].imm
        if target in frames and target != va:
            calls.append([ins.address, ins.mnemonic, target])
    require(length == len(code), "partial decode")
    return calls


def resolve(va, slots, pointers, frames, read, exclude, decoder):
    # No direct branch or displacement from the measured body is read here.
    slot, = slots[va]
    table = [pointers[slot+i*8-40] for i in range(7)]
    require(table[5] == va and all(addr in frames for addr in table), "task vtable extent")
    refs = []
    common = []
    for i in (0, 4, 6):
        entry = table[i]
        require(entry not in exclude, "separate callback")
        first = read(entry)
        target = entry
        if len(first) == 5 and first[0] == 0xe9:
            (_, op, target), = direct(first, entry, frames, decoder)
            require(target not in exclude and op == "jmp", "callback thunk")
        body = read(target)
        calls = direct(body, target, frames, decoder)
        common.append({d for _, _, d in calls})
        refs.append([i, entry, digest(first), target, digest(body), calls])
    shared = set.intersection(*common)
    tails = {d for _, op, d in refs[-1][-1] if op == "jmp"}
    drop, = shared & tails
    other, = shared-{drop}
    require(drop not in exclude and other not in exclude, "task helper")
    return drop, other, dict(vtable=slot-40, methods=table, callbacks=refs, common=sorted(shared),
                             tails=sorted(tails), predicted=drop, alternate=other)


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(k in (2, 4, 9) and not any(image[p:p+4]), "PC-relative operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def rebuild(args):
    node = ROOT/"artifacts/node/115/hl-node"
    data = checked(node, TARGET)
    elf = ELFFile(io.BytesIO(data))
    text, eh = [elf.get_section_by_name(n) for n in (".text", ".eh_frame")]
    base = text["sh_addr"]-text["sh_offset"]
    frames = {}
    pattern = re.compile(rb"^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)")
    with subprocess.Popen(["readelf", "--debug-dump=frames", node], stdout=subprocess.PIPE) as child:
        for line in child.stdout:
            found = pattern.search(line)
            if not found:
                continue
            offset, a, b = (int(x, 16) for x in found.groups())
            if text["sh_addr"] <= a < b <= text["sh_addr"]+text["sh_size"]:
                require(a not in frames, "duplicate FDE")
                frames[a] = b, eh["sh_offset"]+offset
        require(child.wait() == 0, "readelf")

    def read(addr):
        return data[addr-base:frames[addr][0]-base]

    checked(HERE.parent/"RE-002-node115-tokio-driver-link/probe/Cargo.lock", DRIVER)
    name, raw, first, bindings, source = anchors(args.target_dir/"x86_64-unknown-linux-gnu/release/deps",
                                                  frames, read)
    ledger = json.loads(checked(args.registry, REGISTRY))
    rows = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"
            and r["source"]["body_sha256"] == digest(raw) and "drop_abort_handle" in r["label"]}
    require(len(rows) == 51 and source["caller"] not in rows, "abort cohort")
    pointers = {}
    slots = defaultdict(list)
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] != 8:
            continue
        src, dst = r["r_offset"], r["r_addend"]
        pointers[src] = dst
        if dst in rows:
            slots[dst].append(src)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    records, evidence, alternatives, packed = [], [], [], bytearray()
    for va, row in sorted(rows.items()):
        drop, other, witness = resolve(va, slots, pointers, frames, read, rows, decoder)
        evidence.append(witness)
        p, k, symbol, add = first
        fields = [[p, k, symbol, drop, add], *bindings]
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(end == row["end"] and digest(image) == row["target_body_sha256"] and image == target,
                "unmasked mismatch "+hex(va))
        controls = []
        for j, field in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[j][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        wrong = apply(raw, va, [[p, k, symbol, other, add], *bindings])
        require(wrong != target, "other common branch")
        alternatives.append([va, other, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        build = dict(unit="driver-tokio-03", section_index=48, symbol=name.removeprefix(".text."),
                     fields=fields, controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
        records.append(dict(id=row["id"], status="upgrade", start=va, end=end, length=end-va, fde=fde,
                            component=row["component"], dependency=row["dependency"], builds=[build],
                            unlinked_sha256=digest(raw), prior_sha256=digest(raw), sha256=digest(image),
                            offset=len(packed), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target))))
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, scheduler_sha256=SCHEDULER, lock=DRIVER,
                  proof=source, records=records, predictions=evidence, alternatives=alternatives,
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("registry", "target-dir"):
        parser.add_argument("--"+arg, type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
