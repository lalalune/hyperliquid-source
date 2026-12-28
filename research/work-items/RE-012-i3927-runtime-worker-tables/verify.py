"""RE-012 #3927. Last six data extents in the #115 runtime trait table inventory."""
import argparse
import json
from pathlib import Path
import runpy
import struct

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

PROBE = runpy.run_path(str(HERE / "compile.py"))
ROOT, ITEMS, require = PROBE["ROOT"], PROBE["ITEMS"], PROBE["require"]
VT = runpy.run_path(str(ITEMS / "RE-012-i3927-debug-vtables/verify.py"))
Trace = runpy.run_path(str(ITEMS / "RE-012-i3927-gossip-dispatch/verify.py"))["Trace"]
from unwind_compare_115 import SHA256, load_target
import byte_progress as bp

SHARD = ROOT / "research/data-windows/fp-node-runtime-worker-tables.json"
# Table, allocation, drop FDE, poll FDE, producer, mov edi offset, table LEAs, compiler fields.
CASES = {
    "server": (0x6447230, 640, 0x2A98D90, 0x2AE1360, 0x2A911A0, 0x14, [0x42, 0xB0], [98]),
    "listen": (0x64B8500, 2640, 0x5A5C3F0, 0x5A5E290, 0x5A62220, 0x3D8, [0x41A, 0x56D], [85]),
    "status": (0x64B8580, 208, 0x5A56FA0, 0x5A61E40, 0x5A62220, 0x32C, [0x36E, 0x587], [86, 194]),
    "forward": (0x64B8C40, 264, 0x5A3EDE0, 0x5A71040, 0x5A7C7D0, 0x45F, [0x48C], [1082, 1123, 1454]),
    "view": (0x64B9188, 96, 0x5A5C580, 0x5A820D0, 0x5A81ED0, 0x6D, [0xC6], [102]),
    "follow": (0x64B91A8, 11648, 0x5A5C610, 0x5A82670, 0x5A81ED0, 0x10E, [0x145], [140]),
}
SHORT = {"listen": 2600, "follow": 4696}
# Explicit negative results of the joint builds, in bytes.
GAPS = {0x5A3EDE0: (355, 350), 0x5A5E290: (1275, 10163), 0x5A82670: (4514, 28357)}


def launch(trace, role):
    addr, size, _, _, parent, site, leas, _ = CASES[role]
    at = trace.at
    at(parent, site, f"mov edi, {size:#x}", "call qword [0x64df480]")
    direct = len(leas) == 2
    at(parent, leas[0], f"lea {'r8' if direct else 'rcx'}, [{addr:#x}]")
    info = dict(producer=parent, allocation=site, loads=leas)
    if direct:
        at(parent, leas[1], f"lea rsi, [{addr:#x}]")
        at(parent, leas[1] + 10, "call 0x15dacd0")
        if role == "server":
            at(parent, 0x57, "call 0x15d6730")
            at(0x2AEAEF0, 0x32C1, "mov edi, 0x280", "call qword [0x64df480]")
            at(0x2AEAEF0, 0x3311, "lea rax, [0x6447230]", "mov qword [rsp+0x1f68], rax")
            info["second_producer"] = 0x2AEAEF0
        else:
            name, va = (("gossip rpc status", 0x93AB71) if role == "status"
                        else ("gossip rpc request handler", 0x93AB05))
            at(parent, leas[0]-7, f"lea rdi, [{va:#x}]", f"lea r8, [{addr:#x}]",
               f"mov esi, {len(name):#x}", "mov edx, 1", "mov rcx, rbp", "call 0x15d6730")
            pos = trace.image._offset(".rodata", va)
            require(trace.image.data[pos:pos+len(name)] == name.encode(), "task name")
            info.update(label=name, literal=va)
    else:
        op, insn = {"forward": (0x49C, "call"), "view": (0xD5, "call"),
                    "follow": (0x166, "jmp")}[role]
        at(parent, op, insn + " qword [0x64e1758]")
        trace.slot(0x64E1758, 0x15D6EF0)
        if role == "view":
            at(parent, 0x81, "lea rcx, [0x93b963]", "xor edi, edi", "test bpl, bpl", "cmovne rdi, rcx")
            at(parent, 0xCD, "mov esi, 0x1f", "mov rdx, rax")
            info.update(label="nv_stream_apply_execution_state", literal=0x93B963)
        if role == "follow":
            at(parent, 0x121, "lea rax, [0x93b982]", "xor r14d, r14d", "test bpl, bpl", "cmovne r14, rax")
            at(parent, 0x14C, "mov esi, 0x1f", "mov rdi, r14", "mov rdx, rbx")
            info.update(label="nv_stream_forward_client_blocks", literal=0x93B982)
        if role in ("view", "follow"):
            pos = trace.image._offset(".rodata", info["literal"])
            require(trace.image.data[pos:pos+31] == info["label"].encode(), "optional name")
    info["frame"] = trace.frames[hex(parent)]
    return info


def storage(trace):
    # The highest live byte or word bounds each boxed allocation independently
    # of the type size inferred from the drop. Check the indexes against #115.
    at = trace.at
    at(0x5A5C3F0, 0x47, "lea rdi, [rbx+0x890]", "call 0x5a3a360")
    at(0x5A5E290, 0x37F, "movzx eax, byte [rbx+0xa48]")
    at(0x5A5E290, 0x13EC, "mov byte [rbx+0xa48], 0")
    at(0x5A82670, 0x13A, "movzx eax, byte [rbx+0x223]", "lea rcx, [rbx+0x1b8]")
    at(0x5A5C610, 0x177, "lea rdi, [rbx+0x1b8]", "call 0x5a49fd0")
    at(0x5A49FD0, 8, "movzx eax, byte [rdi+0x6b]")
    at(0x5A82670, 0x4C49, "mov qword [rbx+0x2d70], rax", "mov qword [rbx+0x2d78], rcx")
    return {hex(p): dict(bytes=b, instruction=s) for p, (_, b, s) in trace.used.items()}


def code(image, item, va):
    body = bytes.fromhex(item["body"])
    size = image.fdes[va]["end"] - va
    target = image.body(va, size)
    unwind = PROBE["BASE"]["SOURCE"]["unwind"](image.frame(va))
    diff = [k for k in unwind if unwind[k] != item["unwind"][k]]
    result = dict(address=va, compiled=len(body), size=size, target_sha256=VT["digest"](target),
                  unwind_differences=diff)
    if va in GAPS:
        require((len(body), size) == GAPS[va], "changed extent gap")
        return dict(result, result="extent mismatch")
    require(len(body) == size, "method extent")
    fields = []
    for f in item["fields"]:
        if f["kind"] == 22:
            require("7CONTEXT" in f["symbol"] and f["addend"] == -4 and
                    struct.unpack_from("<i", target, f["offset"])[0] == -0x1130, "TLS")
            f = dict(f, relaxation="gottpoff-ie-le")
        fields.append(f)
    score = bp.compare(body, target, fields)
    require(score["relocation_qualified"], "method instructions")
    require(diff == (["lsda"] if va == 0x5A71040 else []), "method unwind")
    if diff:
        result["target_lsda"] = unwind["lsda"]
    return dict(result, comparison=score, result="LSDA mismatch" if diff else "matched")


def compare(image, builds):
    trace = Trace(image)
    bounds = storage(trace)
    rows = []
    for role, (addr, size, drop, poll, _, _, _, fields) in CASES.items():
        obj = builds[role]
        require(obj["fields"] == fields, "compiler coercion sites")
        parent = obj["parent"]
        refs = [r for r in parent["fields"] if r["offset"] in fields]
        require(len(refs) == len(fields) and len({r["symbol"] for r in refs}) == 1, "table symbol")
        for ref in refs:
            at = ref["offset"]
            inst = bytes.fromhex(parent["body"])[at-3:at+4]
            require((ref["kind"], ref["addend"]) == (2, -4) and
                    inst[:3].hex() in ("488d15", "4c8d05", "488d35") and inst[3:] == bytes(4), "LEA")
        require(bytes.fromhex(obj["body"]) == struct.pack("<4Q", 0, size, 8, 0), "allocation size")
        d, p = obj["methods"]
        require([(m["offset"], m["kind"], m["addend"]) for m in (d, p)] ==
                [(0, 1, 0), (24, 1, 0)] and "drop_in_place" in d["name"] and "closure" in p["name"],
                "method slots")
        row = dict(address=addr, role=role, body=obj["body"], launch=launch(trace, role),
                   relocations=[dict(offset=o, width=8, kind=8, addend=a) for o, a in ((0, drop), (24, poll))],
                   drop=code(image, d, drop), poll=code(image, p, poll))
        if role in SHORT:
            short = builds[role + "_short"]
            require(bytes.fromhex(short["body"]) == struct.pack("<4Q", 0, SHORT[role], 8, 0),
                    "short control")
            row["short_layout"] = SHORT[role]
            row["short_drop_bytes_equal"] = short["methods"][0]["body"] == d["body"]
            require(row["short_drop_bytes_equal"], "short model changed the drop")
        rows.append(row)
    data, shard = VT["compare_tables"](image, rows)
    evidence = str((HERE / "records.json").relative_to(ROOT))
    for row, w in zip(rows, shard["data_windows"], strict=True):
        w.update(id=f"node115-worker-future-{row['address']:x}", label=f"Runtime {row['role']} task table",
                 source_kind="Rust 1.95.0 ThinLTO Future table with #115 RELATIVE addends", evidence=evidence)
        w["source"]["path"] = str((HERE / "tables.bin").relative_to(ROOT))
        w["relocations"]["path"] = evidence
    return rows, data, shard, bounds


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_target()
    path = HERE / "compiler.json"
    builds = PROBE["rebuild"]() if args.rebuild else json.loads(path.read_bytes())
    rows, blob, shard, bounds = compare(image, builds)
    controls = VT["controls"](rows, VT["dynamic"](image))
    rec = dict(target_sha256=SHA256, tables=rows, controls=controls, storage=bounds)
    for file, doc in [(path, builds), (HERE/"tables.bin", blob), (HERE/"records.json", rec), (SHARD, shard)]:
        raw = doc if isinstance(doc, bytes) else (json.dumps(doc, indent=2)+"\n").encode()
        if args.write:
            file.write_bytes(raw)
        require(file.read_bytes() == raw, file.name)
    print("RE-012 #3927 Linux x86-64 #115", SHA256)
    print(len(rows), "tables", len(blob), "raw-equal bytes")
    for row in rows:
        print(hex(row["address"]), row["role"], "short control", row.get("short_layout", "-"))
        for key in ("drop", "poll"):
            r = row[key]
            print(key, hex(r["address"]), r["compiled"], "/", r["size"], r["result"], r["unwind_differences"])
    print("Rejected mutations", controls)


if __name__ == "__main__":
    main()
