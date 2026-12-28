"""RE-001 #3906. Node #115 alert retry transitions and suspended cleanup."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct


MANIFEST_EXTERNAL = frozenset(set())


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
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
OLD = HERE.with_name("RE-001-node115-foundation-slack-alert-futures")
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap") / "replay.py"))
shared, uc, require = (lib[k] for k in ("shared", "uc", "require"))
resume = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-map-visitors") / "replay.py"))["resume"]
FORMAT = b"\x1aasync_sleep_retry retried \xc0\x11 for sleep times \xc0\x0a last err \xc0\x00"
# The two copies use distinct drop helpers and jump tables.
COPIES = (
    (0x1589E80, 0x1589FF0, 0x158C120, 0x467DBC, 0x158C3A0, 0x158BDD0, 0x158AB60, 0x1589630),
    (0x15AACA0, 0x15AAF10, 0x15AD750, 0x4686F8, 0x15ADFB0, 0x15ACD10, 0x15ABAD0, 0x15A9AD0),
)
TAGS = {234: "timeout$", 305: "alert_retry..retry$", 393: "alert..", 311: "alert_retry..retry$"}
GOT = {0x64DF4A0: (0x635DE30, "_rjem_sdallocx"), 0x64DF4C0: (0x1680CAB, "16panic_in_cleanup"),
       0x64DFDC8: (0x5CE8DA0, "9drop_slow"), 0x64DFDB8: (0x5CE86D0, "9drop_slow")}


def data(image, addr, size):
    offset = image._offset(".rodata", addr)
    return image.data[offset:offset+size]


def table(image, addr):
    return [addr+x for x in struct.unpack("<6i", data(image, addr, 24))]


def extract(root):
    found = {n: [] for n in TAGS}
    tables = []
    formats = set()
    for mode in ("compare", "object-only"):
        for f in sorted((root / mode).glob("slack_alert_futures*.rcgu.o")):
            buf = f.read_bytes()
            if b"slack_alert_futures" not in buf:
                continue
            obj = uc.Object(buf)
            for sec in range(len(obj.sh)):
                if mode == "compare" and obj.sh[sec][1] == 1:
                    block = obj.section(sec)
                    pos = block.find(b"async_sleep_retry retried ")
                    if pos > 0:
                        formats.add(block[pos-1:pos-1+len(FORMAT)])
            for names, sec, offset, n in obj.functions():
                if n not in TAGS or (n == 311) != (mode == "object-only"):
                    continue
                if "drop_in_place$LT$slack_alert_futures.."+TAGS[n] not in names[0]:
                    continue
                name, = names
                name = lib["label"](name)
                found[n].append((obj, sec, offset, n, name, [name]))
                if n == 305:
                    k, sym, add = obj.relocations(sec)[offset + 27]
                    tab = obj.syms[sym][2]
                    require((k, add) == (2, -4) and len(obj.section(tab)) == 24, "drop table reference")
                    offsets = []
                    for i, (at, (kind, dest, delta)) in enumerate(sorted(obj.relocations(tab).items())):
                        require(at == 4*i and kind == 2 and obj.syms[dest][2] == sec, "drop table relocation")
                        offsets.append(delta-at-offset)
                    tables.append(offsets)
    require(tables and all(t == tables[0] for t in tables), "inconsistent tables")
    require(formats == {FORMAT}, "compiler error format")
    rows = []
    for n, items in found.items():
        mode = "object-only" if n == 311 else "compare"
        start = COPIES[0][{234: 0, 305: 1, 393: 2, 311: 1}[n]]
        rows.append(dict(lib["record"](start, mode, items), packet=HERE.name))
    return dict(target_sha256=uc.SHA256, template=FORMAT.hex(), dispatch=tables[0], rows=rows)


def verify_drops(doc, image):
    source = json.loads((OLD/"records.json").read_bytes())
    require(source["target_sha256"] == doc["target_sha256"] == uc.SHA256, "target digest")
    prior = {r["start"]: r for r in source["records"]}
    require(doc["dispatch"] == [180, 211, 211, 40, 63, 114], "compiled states")
    require(len(doc["rows"]) == 4, "source count")
    unwind = resume(image)
    for row, n in zip(doc["rows"], TAGS, strict=True):
        frame = shared["decode"](row["frame"])
        require(row["packet"] == HERE.name and TAGS[n] in row["symbol"] and
                frame["range"] == len(bytes.fromhex(row["body"])) == n and
                shared["ledger"].frame_digest(frame) == row["record"], "compiler record")
    control = doc["rows"][-1]
    require(control["model"] == "object-only" and sum("6anyhow5error" in s for s in control["names"]) == 2
            and uc.differences(shared["decode"](control["frame"]), image.frame(0x1589FF0)) ==
            ["range", "cfa", "lsda"], "object-only control")
    report = {}
    for timeout, retry, sender, tab, timer, sleep, value, client in COPIES:
        require(table(image, tab) == [retry+i for i in doc["dispatch"]], "drop states")
        roles = {timer: "time..timeout..Timeout", timeout: "slack_alert_futures..timeout",
                 sleep: "option..Option$LT$tokio", retry: "alert_retry..retry",
                 value: "serde_json..value..Value", client: "slack_alert_futures..Client",
                 unwind: "_Unwind_Resume", tab: ".rodata."}
        for a, row in zip((timeout, retry, sender), doc["rows"][:3], strict=True):
            raw = bytearray.fromhex(row["body"])
            orig = prior[a]
            require(row["model"] == "compare" and sha256(raw).hexdigest() == orig["source_body_sha256"],
                    "unplaced body")
            target = image.body(a, len(raw))
            refs = lib["references"](lib["decoder"](), target, a)
            require(list(refs) == [i for i, _ in row["relocations"]], "target operands")
            fields = zip(row["relocations"], row["names"], row["addends"], orig["relocations"], strict=True)
            for (i, k), name, add, field in fields:
                require((i, k, add, 4) == (field["offset"], field["kind"], field["addend"], field["width"])
                        and add == -4 and raw[i:i+4] == bytes(4), "field")
                dest = refs[i]
                if k == 9:
                    resolved, role = GOT[dest]
                    require(image.slots.get(dest) == hex(resolved), "GOT")
                else:
                    require(k == (2 if dest == tab else 4), "relocation kind")
                    role = roles[dest]
                require(role in name, "drop role")
                struct.pack_into("<i", raw, i, dest-(a+i+4))
            require(raw == target, "placed body")
            require(not uc.differences(shared["decode"](row["frame"]), image.frame(a)), "cleanup frame")
            report[hex(a)] = dict(size=len(raw), placed=sha256(raw).hexdigest(), fields=len(refs))
    return report


def poll(image, inline):
    start, n, request, jump, label = (
        (0x158CDC0, 9378, 0x1585050, 0x467F18, 0x468378) if inline else
        (0x15A6680, 8235, 0x15A0890, 0x4686A4, 0x4689F7))
    body = image.body(start, n)
    require(image.frame(start)["range"] == n, "poll extent")
    dis = lib["decoder"]()
    ins = {a: op+" "+args for a, _, op, args in dis.disasm_lite(body, start)}
    refs = {start+i: v for i, v in lib["references"](dis, body, start).items()}
    states = table(image, jump)
    require(states == ([0x158D148, 0x158EA93, 0x158EAA5, 0x158DEBF, 0x158D18A, 0x158E37B] if inline else
                       [0x15A6BDD, 0x15A7C3D, 0x15A7C25, 0x15A773D, 0x15A6BF0, 0x15A81F1]),
            "resume states")
    # Absolute operand addresses in each copy. The formatting code and
    # timer occur in a different order in the standalone poll.
    positions = ((0x158D13B, 0x158DDB9, 0x158DDC3, 0x158DE1E, 0x158E251, 0x158E2BE,
                  0x158E414, 0x158E433, 0x158E452, 0x158E461, 0x158E4A4, 0x158E4D5) if inline else
                 (0x15A6BD0, 0x15A7639, 0x15A7643, 0x15A7695, 0x15A8447, 0x15A8502,
                  0x15A7878, 0x15A788F, 0x15A78A6, 0x15A78B5, 0x15A78F3, 0x15A792F))
    expected = (jump, 0x4529E0, 0x451F50, label, 0x64E13A0, 0x64E0858, 0x15EBBA0, 0x153D7A0,
                0x64DFC28, 0x44C67F, 0x43B857, 0x14CBDD0)
    require(tuple(refs[pos] for pos in positions) == expected, "poll operands")
    require(data(image, label, 11) == b"slack alert", "alert name")
    for slot, addr in ((0x64E13A0, 0x5CF2150), (0x64E0858, 0x5CF2D30), (0x64DFC28, 0x1457050)):
        require(image.slots.get(slot) == hex(addr), "timer and formatter slots")
    calls = [a for a, op in ins.items() if op == f"call {request:#x}"]
    require(calls == ([0x158DECF, 0x158E38B] if inline else [0x15A7748, 0x15A81FF]), "request calls")
    # Check both orderings of the repeat edge. On failure the old
    # error is destroyed immediately before installing the new one.
    evidence = {
        0x158D130: "movzx eax, byte ptr [rsp + 0x448]",
        0x158DDCB: "mov qword ptr [rsp + 0x3a8], 4", 0x158DDDF: "mov qword ptr [rsp + 0x3b8], 4",
        0x158DE2A: "mov qword ptr [rsp + 0x3e0], 0xb",
        0x158DED4: "cmp rax, 1", 0x158DEDE: "mov byte ptr [rsp + 0x448], 3",
        0x158E04E: "je 0x158e508", 0x158E054: "mov qword ptr [rsp + 0x428], rbx",
        0x158E06C: "lea rcx, [rax + rcx*8]", 0x158E089: "lea rcx, [rax + 8]",
        0x158E08D: "mov qword ptr [rsp + 0x430], rcx", 0x158E095: "movsd xmm0, qword ptr [rax]",
        0x158E0C6: "jnp 0x158e349", 0x158E2D6: "mov byte ptr [rsp + 0x448], 4",
        0x158E390: "cmp rax, 1", 0x158E396: "mov byte ptr [rsp + 0x448], 5",
        0x158E3CD: "je 0x158e4fb", 0x158E3D3: "mov rdi, qword ptr [rsp + 0x428]",
        0x158E3DE: "call qword ptr [rax]", 0x158E3E0: "mov qword ptr [rsp + 0x428], rbx",
        0x158E3FB: "jne 0x158e089", 0x158E401: "lea rax, [rsp + 0x400]",
        0x158E420: "lea rax, [rsp + 0x410]", 0x158E43F: "lea rax, [rsp + 0x428]",
        0x158E4E7: "call qword ptr [rax]", 0x158E506: "call qword ptr [rax]",
        0x158E533: "mov byte ptr [rsp + 0x448], 1", 0x158EDA1: "mov byte ptr [rsp + 0x448], 2",
    } if inline else {
        0x15A6BBF: "movzx eax, byte ptr [rbx + 0x290]",
        0x15A7652: "mov qword ptr [rbx + 0x1f0], 4", 0x15A7664: "mov qword ptr [rbx + 0x200], 4",
        0x15A76A0: "mov qword ptr [rbx + 0x228], 0xb", 0x15A76AB: "lea rcx, [rbx + 0x290]",
        0x15A76B2: "mov qword ptr [rsp + 0x18], rcx",
        0x15A7750: "cmp rax, 1", 0x15A775F: "mov byte ptr [rax], 3",
        0x15A7822: "je 0x15a85d0", 0x15A7828: "mov qword ptr [rbx + 0x270], rdx",
        0x15A783D: "lea rcx, [rax + rcx*8]", 0x15A7858: "lea rax, [rbx + 0x248]",
        0x15A785F: "lea r15, [rbx + 0x258]", 0x15A7866: "lea r12, [rbx + 0x270]",
        0x15A793D: "call qword ptr [rax]", 0x15A8165: "mov byte ptr [rax], 1",
        0x15A81C7: "mov byte ptr [rax], 2", 0x15A8204: "cmp rax, 1",
        0x15A8229: "je 0x15a85c4", 0x15A822F: "mov rdi, qword ptr [rbx + 0x270]",
        0x15A8239: "call qword ptr [rax]", 0x15A823B: "mov qword ptr [rbx + 0x270], r14",
        0x15A8253: "je 0x15a7858", 0x15A825C: "lea rcx, [rax + 8]",
        0x15A8260: "mov qword ptr [rbx + 0x278], rcx", 0x15A8267: "movsd xmm0, qword ptr [rax]",
        0x15A82AF: "jnp 0x15a8553", 0x15A857F: "jmp 0x15a81f1",
        0x15A8592: "mov byte ptr [rax], 4", 0x15A85AF: "mov byte ptr [rax], 5",
        0x15A85CE: "call qword ptr [rax]",
    }
    for pc, expected in evidence.items():
        require(ins[pc] == expected, f"retry instruction {pc:#x}")
    return dict(start=hex(start), sha256=sha256(body).hexdigest(), request_calls=list(map(hex, calls)),
                resume=list(map(hex, states)), operands={hex(pos): hex(refs[pos]) for pos in positions})


def compare(doc, image):
    delays = struct.unpack("<4d", data(image, 0x4529E0, 16)+data(image, 0x451F50, 16))
    require(delays == (1., 2., 4., 8.), "delays")
    require(bytes.fromhex(doc["template"]) == FORMAT == data(image, 0x44C67F, len(FORMAT))
            and data(image, 0x43B857, 2) == b"\xc0\0", "exhaustion template")
    polls = [poll(image, inline) for inline in (True, False)]
    return dict(target_sha256=uc.SHA256, delays=list(delays), polls=polls, drops=verify_drops(doc, image))


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "write needs compiler objects")
    path = HERE / "records.json"
    doc = extract(args.objects) if args.objects else json.loads(path.read_bytes())
    report = compare(doc, uc.load_target())
    for file, value in ((path, doc), (HERE/"comparison.json", report)):
        text = json.dumps(value, indent=2)+"\n"
        if args.write:
            file.write_text(text)
        require(file.read_text() == text, file.name)
    print("Linux x86-64 #115", uc.SHA256)
    for result in report["polls"]:
        print(result["start"], "request calls", *result["request_calls"], "resume", *result["resume"])
    print("Delays", report["delays"], "error template", FORMAT.hex())
    drops = list(report["drops"].values())
    print("Fresh objects" if args.objects else "Saved records", len(drops), "drop functions,",
          sum(d["size"] for d in drops), "bytes,", sum(d["fields"] for d in drops), "fields, six exact frames")
    print("Object-only retry control is 311 bytes. Both full poll functions remain open.")


if __name__ == "__main__":
    main()
