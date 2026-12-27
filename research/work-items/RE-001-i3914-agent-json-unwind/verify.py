"""RE-001 #3914. Reproduce AgentTracker's second JSON reader data and unwind record."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/data-windows/l1-shared-agent-json-unwind.json"
READER = HERE.parent / "RE-001-json-agent-1ed1180"
UNWIND = HERE.parent / "RE-002-node115-unwind-data-windows"
EX = runpy.run_path(str(UNWIND / "extract.py"))
REG = runpy.run_path(str(UNWIND / "register.py"))
UC = EX["unwind"]
START, END = 0x40B9CD0, 0x40BCB47
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
KEYS = ("user_to_main_agent", "user_to_extra_agents", "agent_to_user",
        "address_to_nonce_set", "user_to_pending_agent_removals")


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(blob):
    return sha256(blob).hexdigest()


def reader(target):
    report = json.loads((READER / "census.json").read_bytes())
    w, = [w for w in report["windows"] if w["start"] == START]
    body = (READER / "bodies.bin").read_bytes()[w["offset"]:w["offset"] + END - START]
    code = target.body(START, END - START)
    require(w["end"] == target.fdes[START]["end"] == END, "reader extent")
    require(digest(body) == w["body_sha256"] and digest(code) == w["target_body_sha256"],
            "reader hash")
    return body, code, w["relocations"]


def extract(folder, target):
    body, code, fields = reader(target)
    matches = []
    for path in folder.glob("seq_bin.libseq.*.rcgu.o.rcgu.o"):
        obj = UC.Object(path.read_bytes())
        for names, section, start, n in obj.functions():
            if n == len(body) and any("AgentTracker" in s and "serde_json" in s for s in names):
                matches.append((obj, section, start))
    (obj, section, start), = matches
    raw, masks = obj.body(section, start, len(body))
    require(raw == body and UC.same_code(raw, masks, code)
            and obj.relaxed(section, start, raw, code), "compiled reader")
    rels = {at - start: r for at, r in obj.relocations(section).items()
            if start <= at < start + len(body)}
    require({at: (k, add) for at, (k, _, add) in rels.items()} ==
            {r["offset"]: (r["type"], r["addend"]) for r in fields}, "relocations")
    keys = {}
    for at, (kind, sym, add) in sorted(rels.items()):
        if kind != 2 or add != -4:
            continue
        _, _, index, value, _ = obj.syms[sym]
        if not index or value or not obj.section_name(index).startswith(".rodata."):
            continue
        data = obj.section(index)
        if data in [s.encode() for s in KEYS]:
            require(not obj.relocations(index), "relocated string")
            keys.setdefault(data.decode(), []).append(at)
    frame = obj.frame(section, start)
    require(all(frame[k] == target.frame(START)[k] for k in (*UC.FIELDS, "sites", "filters")),
            "compiled frame")
    record = EX["records"]([obj.data], {EX["compare"].digest(frame): [START]}, target)[START]
    # Symbol disambiguators and the LSDA section name vary between builds.
    # Keep the original relocation names in the first build's record.
    return {"target": DIGEST, "body_sha256": digest(body), "fields": keys, "frame": json.loads(json.dumps(record))}


def compare_builds(a, b):
    for record in (a, b):
        frame = record["frame"]
        require("AgentTracker" in frame["symbol"] and "serde_json" in frame["symbol"],
                "reader symbol")
        require([r[:2] + r[3:] for r in frame["fde_relocations"]] == [[8, 2, 0], [17, 2, 0]],
                "frame relocation shape")
    def stable(row):
        frame = row["frame"]
        return {**row, "frame": {**frame, "symbol": None, "fde_relocations": None}}
    require(stable(a) == stable(b), "rebuild drift")


def check_keys(row, target, layout, code):
    body, _, rels = reader(target)
    offsets = {r["offset"] for r in rels if r["type"] == 2 and r["addend"] == -4}
    keys = row["fields"]
    require(set(keys) == set(KEYS) and sum(map(len, keys.values())) == 7, "key count")
    seen = set()
    va = 0x7C299A
    for key in KEYS:
        data = key.encode()
        require(layout.bytes(".rodata", va, len(data)) == data, "key content")
        require(keys[key], "unreferenced key")
        for at in keys[key]:
            require(at in offsets and at not in seen and
                    code[at-3:at] == body[at-3:at] == b"\x48\x8d\x05", "key operand")
            seen.add(at)
            require(START + at + 4 + struct.unpack_from("<i", code, at)[0] == va, "key target")
        yield ".rodata", va, data, key, "Complete field-name section of the compiled JSON reader"
        va += len(data)


def unwind(row, layout):
    frame = row["frame"]
    require(frame["start"] == START and
            frame["record"] == EX["compare"].digest(layout.target.frame(START)), "record identity")
    made = REG["from_object"](frame, layout)
    require(isinstance(made, dict), str(made))
    lines = REG["lines_for"](START, made, ("l1-shared", None), layout)
    require(isinstance(lines, list), str(lines))
    require([(s, len(b)) for s, _, b, *_ in lines] ==
            [(".eh_frame", 84), (".gcc_except_table", 436)], "record extents")
    for section, va, data, _, _, fields in lines:
        yield section, va, data, section, "Complete compiled record with link fields " + repr(fields)


def outputs(row, target, layout):
    body, code, _ = reader(target)
    require(row["target"] == DIGEST and row["body_sha256"] == digest(body), "reader identity")
    windows, blob = [], bytearray()
    for section, va, data, label, basis in [*check_keys(row, target, layout, code), *unwind(row, layout)]:
        windows.append(dict(id=f"node115-agent-json-{va:x}", target="node115", component="l1-shared",
            label=f"AgentTracker JSON reader 0x40b9cd0 {label}", section=section, address=va,
            size=len(data), target_body_sha256=digest(data),
            source=dict(path=REL + "/data.bin", encoding="binary", offset=len(blob), length=len(data),
                        body_sha256=digest(data)), source_kind="Rust 1.95.0 ThinLTO object, measured link addresses",
            boundary_basis=basis, evidence=REL + "/records.json", relocations=None))
        blob.extend(data)
    shard = dict(schema_version=1, windows=[], data_windows=windows)
    result = "start\tbytes\tresult\trecord\tfde_bytes\tlsda_bytes\n"
    result += f"0x{START:x}\t{len(code)}\tequal\t{row['frame']['record']}\t84\t436\n"
    return {SHARD: (json.dumps(shard, indent=2) + "\n").encode(),
            HERE / "data.bin": bytes(blob), HERE / "results.tsv": result.encode()}


def controls(row, target, layout):
    _, code, _ = reader(target)
    for at in sum(row["fields"].values(), []):
        changed = bytearray(code)
        changed[at] ^= 1
        try:
            list(check_keys(row, target, layout, changed))
        except ValueError as e:
            require(str(e) == "key target", str(e))
        else:
            raise ValueError("accepted a changed displacement")
    for key, at in (("fde", 22), ("lsda", 9), ("cie", 12)):
        altered = json.loads(json.dumps(row))
        blob = bytearray.fromhex(altered["frame"][key])
        blob[at] ^= 1
        altered["frame"][key] = blob.hex()
        try:
            list(unwind(altered, layout))
        except ValueError as e:
            print(f"rejected {key}+{at}: {e}")
        else:
            raise ValueError("accepted a changed " + key)
    print("rejected all seven individual field displacement changes")


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001-i3914-agent-json-unwind node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'two builds match the 11895-byte unlinked reader, 196 fields and unwind record', 'l1-shared-agent-json-unwind.json 6394 84058c904f282164a5235539bf9257cfd9f84c25593f5280f5391f97686138ed', 'data.bin 621 f42cfc2f60f7c5d19e095661f2cb7fddc61947e5334d5b9c1ac587013998ae18', 'results.tsv 93 8093375e21d55830414be586a0d0129995b66a09c647e27cc8a802d26f1b952d', 'rejected fde+22: FDE differs after filling', 'rejected lsda+9: table differs after filling', 'rejected cie+12: CIE augmentation length mismatch', 'rejected all seven individual field displacement changes']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = UC.load_target()
    require(UC.SHA256 == DIGEST, "target digest")
    print(HERE.name, "node #115", DIGEST)
    layout = REG["Layout"](target)
    path = HERE / "records.json"
    if args.builds:
        require(args.builds[0].resolve() != args.builds[1].resolve(), "distinct builds required")
        a, b = (extract(folder, target) for folder in args.builds)
        compare_builds(a, b)
        print("two builds match the 11895-byte unlinked reader, 196 fields and unwind record")
        if args.write:
            path.write_text(json.dumps(a, indent=2) + "\n")
        else:
            compare_builds(a, json.loads(path.read_bytes()))
    else:
        require(not args.write, "--write needs two builds")
    row = json.loads(path.read_bytes())
    for output, data in outputs(row, target, layout).items():
        if args.write:
            output.write_bytes(data)
        require(output.read_bytes() == data, output.name)
        print(output.name, len(data), digest(data))
    controls(row, target, layout)


if __name__ == "__main__":
    main()
