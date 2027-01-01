"""RE-001 #3906. Linux #115 client loop. Static decoding and compiler comparisons only."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')
prior = HERE.with_name("RE-001-i3906-foundation-dec24-wave24")
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-readers")/"replay.py"))
uc, require = lib["uc"], lib["require"]
BUILDER, START, MONITOR = 0x1564B30, 0x1565460, 0x1565F40
EXTENTS = {BUILDER: 2085, START: 2533, MONITOR: 6334}
CALLS = {0x1565F92: 0, 0x1566F0A: 3, 0x1566FAD: 2, 0x156703C: 1}
CLOCKS = [0x1566094, 0x156649C, 0x1566621, 0x1566954]
# Inclusive first and last instruction addresses, always decoded from the FDE start.
SPANS = [
    (0x1565083, 0x15650D6), (0x1565471, 0x1565476), (0x1565526, 0x15655BE),
    (0x15655C4, 0x156567B), (0x15656CB, 0x15656D7), (0x1565724, 0x1565736),
    (0x15658D0, 0x15658D9), (0x1565A13, 0x1565A13), (0x1565A9C, 0x1565A9C),
    (0x1565B48, 0x1565B60), (0x1565F51, 0x1566021),
    (0x1566023, 0x1566036), (0x1566076, 0x156609A), (0x156627F, 0x1566284),
    (0x1566343, 0x1566343), (0x15663C4, 0x1566441), (0x1566497, 0x15664A2),
    (0x156661C, 0x1566621), (0x156681A, 0x1566881), (0x156690B, 0x156691F),
    (0x156694B, 0x1566954), (0x1566B53, 0x1566B58), (0x1566CEE, 0x1566D56),
    (0x1566DC7, 0x1566E03), (0x1566F00, 0x1566F12), (0x1566FA3, 0x1566FBB),
    (0x1567032, 0x1567041), (0x15670D8, 0x1567157),
]


def decode(raw, a):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(raw, a))
    require(ins and ins[-1].address+ins[-1].size == a+len(raw), "incomplete disassembly")
    return ins


def rip(ins):
    require(ins.operands[-1].mem.base == capstone.x86.X86_REG_RIP and "[rip" in ins.op_str, "RIP-relative field")
    return ins.address+ins.size+ins.disp


def observe(image):
    ops = {}
    for a, n in EXTENTS.items():
        require(image.frame(a)["range"] == n, "FDE range")
        ops.update({ins.address: ins for ins in decode(image.body(a, n), a)})
    for pc, d, expected in [(0x1565096, 0x450E80, (1e6, 1e6)), (0x156563A, 0x4593E0, (0.1,)),
                            (0x1566418, 0x458D50, (1e9,)), (0x156642C, 0x459010, (float("inf"),))]:
        require(rip(ops[pc]) == d and
                struct.unpack_from("<"+"d"*len(expected), image.data, image._offset(".rodata", d)) == expected,
                "floating point constant")
    for pc, target in [(0x156552B, 0x1629690), (0x1565566, 0x1629690), (0x15655AF, 0x1629690),
                       (0x1566DE0, 0x1567C10)]:
        require(ops[pc].mnemonic == "call" and image.slots.get(rip(ops[pc])) == hex(target), "GOT call")
    monitor = [x for pc, x in ops.items() if pc >= MONITOR and x.mnemonic == "call"]
    require([x.address for x in monitor if x.op_str == hex(START)] == list(CALLS), "restart calls")
    require([x.address for x in monitor if "[rip" in x.op_str and rip(x) == 0x64E1248] == CLOCKS,
            "clock sites")
    for pc, reason in CALLS.items():
        prev = ops[pc-(5 if reason else 2)]
        require((prev.mnemonic, prev.op_str) == (("mov", f"esi, {reason}") if reason else ("xor", "esi, esi")),
                "restart reason")
    for pc, name, dest in [(0x1565634, "jbe", 0x1565736), (0x1566441, "jbe", 0x156661C),
                           (0x1566866, "jb", 0x15670D8), (0x1566DD1, "ja", 0x1566E09),
                           (0x1566DEE, "je", 0x1566F29), (0x1566E03, "ja", 0x1566FC0)]:
        require((ops[pc].mnemonic, ops[pc].op_str) == (name, hex(dest)), "decision branch")
    require(ops[0x156643A].op_str == "xmm1, qword ptr [r12 + 0x68]" and
            ops[0x156567B].op_str == "qword ptr [rbx + 0x68], xmm2", "delay field")
    lines = ["pc\tbytes\tinstruction"]
    for lo, hi in SPANS:
        require(lo in ops and hi in ops, f"span boundary {lo:#x}..{hi:#x}")
        for pc, x in ops.items():
            if lo <= pc <= hi:
                lines.append(f"{pc:#x}\t{x.bytes.hex()}\t{x.mnemonic} {x.op_str}".rstrip())
    return "\n".join(lines)+"\n"


def collect(directory):
    result = {}
    for path in sorted(directory.glob("probe-*.rcgu.o")):
        buf = path.read_bytes()
        if not buf.startswith(b"\x7fELF") or b"3ren" not in buf:
            continue
        obj = uc.Object(buf)
        for names, s, i, size in obj.functions():
            if size <= 1000:
                continue
            if "3ren5Entry5start" in names[0]:
                key = "start"
            elif "3ren7monitor" in names[0]:
                key = "monitor"
            else:
                continue
            require(key not in result, "duplicate probe")
            raw, fields = obj.body(s, i, size)
            frame = obj.frame(s, i)
            reloc = [(p-i, k, obj.symbol(j), add)
                     for p, (k, j, add) in sorted(obj.relocations(s).items()) if i <= p < i+size]
            require(fields == tuple((p, 4) for p, *_ in reloc), "unexpected field")
            result[key] = dict(symbol=names[0], raw=raw.hex(), digest=sha256(raw).hexdigest(),
                               fields=[p for p, *_ in reloc],
                               calls=[list(r) for r in reloc if r[2].startswith("_ZN4base3ren5Entry5start17h")],
                               frame={k: v.hex() if isinstance(v, bytes) else v
                                      for k, v in frame.items() if k in uc.FIELDS})
    require(set(result) == {"start", "monitor"}, "missing probe")
    return result


def check_calls(row, start, wildcard):
    ins = decode(bytes.fromhex(row["raw"]), 0)
    indices = {x.address: i for i, x in enumerate(ins)}
    reasons = []
    for p, kind, name, add in row["calls"]:
        require(p in row["fields"] and (kind, name, add) == (4, start, -4), "start relocation")
        i = indices[p-1]
        require(ins[i].bytes == b"\xe8\0\0\0\0", "direct call")
        before = ins[i-1]
        if before.mnemonic == "xor" and before.op_str == "esi, esi":
            reason = 0
        elif before.mnemonic == "mov" and before.op_str.startswith("esi, "):
            reason = int(before.op_str.split(", ")[1])
        else:
            require(wildcard and (ins[i-2].mnemonic, ins[i-2].op_str) == ("movzx", "esi, bl")
                    and before.op_str == "rdi, qword ptr [rsp + 0x28]", "merged argument")
            require([x.op_str for x in ins[:i] if x.mnemonic == "mov" and x.op_str.startswith("bl, ")]
                    == ["bl, 2", "bl, 1"], "shared call inputs")
            reason = "bl"
        reasons.append((hex(p-1), reason))
    require([r for _, r in reasons] == ([0, 3, "bl"] if wildcard else [0, 3, 2, 1]), "call order")
    return reasons


def compare(image, records):
    require(records["target_sha256"] == uc.SHA256, "node digest")
    summary = {}
    for mode in ("bound", "wildcard"):
        rows = records[mode]
        result = {}
        for key, va in (("start", START), ("monitor", MONITOR)):
            row = rows[key]
            raw = bytes.fromhex(row["raw"])
            require(sha256(raw).hexdigest() == row["digest"], "compiler body")
            frame = lib["decode"](row["frame"])
            require(frame["range"] == len(raw), "compiler extent")
            fields = tuple((p, 4) for p in row["fields"])
            masked = {p+i for p, w in fields for i in range(w)}
            require(len(masked) == 4*len(fields) and 0 <= min(masked) and max(masked) < len(raw),
                    "relocation bounds")
            target = image.body(va, EXTENTS[va])
            same = uc.same_code(raw, fields, target)
            diff = uc.differences(frame, image.frame(va))
            first = next((hex(i) for i, (x, y) in enumerate(zip(raw, target))
                          if x != y and i not in masked), None)
            result[key] = dict(pc=hex(va), object_size=len(raw), node_size=len(target),
                               fields=len(fields), same_code=same, first_difference=first, unwind_diff=diff)
            if key == "start":
                require(raw == (prior/"bodies.bin").read_bytes() and same and not diff, "start control")
            else:
                result["start_calls"] = check_calls(row, rows["start"]["symbol"], mode == "wildcard")
                require(not same and first == "0x11" and diff == ["range", "lsda"], "monitor negative")
        summary[mode] = result
    return summary


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.objects:
        parser.error("writing requires new objects")
    image = uc.load_target()
    target = observe(image)
    if args.objects:
        records = {"target_sha256": uc.SHA256}
        for mode in ("bound", "wildcard"):
            records[mode] = collect(args.objects/mode/"target/x86_64-unknown-linux-gnu/release/deps")
    else:
        records = json.loads((HERE/"records.json").read_text())
    report = json.dumps(compare(image, records), indent=2, sort_keys=True)+"\n"
    for name, content in [("target.tsv", target), ("records.json", json.dumps(records, sort_keys=True)+"\n"),
                          ("comparison.json", report)]:
        if args.write:
            (HERE/name).write_text(content)
        else:
            require((HERE/name).read_text() == content, name)
    print(uc.SHA256, capstone.__version__, len(target.splitlines())-1, "target instructions")
    for mode, row in json.loads(report).items():
        print(mode, row)


if __name__ == "__main__":
    main()
