#!/usr/bin/env python3
"""Static link and compare the 25 #3910 dependency functions and their exception records."""
from argparse import ArgumentParser
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import struct

from export import HERE, ROWS, digest, encode, require
from frames import render, unhex
from predict import MD, Model, predict, withheld
from unwind_compare_115 import SHA256, cause, differences, load_target

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def compare(source, native):
    require(len(source) == len(native), "size")
    return dict(sha256=digest(source), equal=sum(x == y for x, y in zip(source, native)),
                different=[i for i, (x, y) in enumerate(zip(source, native)) if x != y])


def corruptions(blob, target):
    require(blob == target and len(blob) > 0, "byte equality")
    require(blob[:-1] != target and blob[1:] != target, "truncation")
    for pos in range(len(blob)):
        bad = bytearray(blob)
        bad[pos] ^= 1
        require(bad != target, f"accepted byte mutation {pos}")


def reject(call, why):
    try:
        call()
    except ValueError:
        return
    raise ValueError(f"unexpected success: {why}")


def place(start, obj, fields):
    # Validate full decoded extents and RELA fields BEFORE resolving them.
    insns = list(MD.disasm(obj, start))
    require(sum(i.size for i in insns) == len(obj), "partial compiler disassembly")
    boundaries = {i.address + i.size - 4 - start: i for i in insns}
    body = bytearray(obj)
    last = 0
    for f in fields:
        off, kind, add, dest = f["offset"], f["kind"], f["addend"], f["resolved"]
        require(off in boundaries and last <= off <= len(obj) - 4 and add == -4
                and obj[off:off+4] == bytes(4), f"RELA position {start:#x}+{off}")
        ins = boundaries[off]
        require(ins.size >= 5 and kind in (2, 4, 9, 22), "unexpected RELA kind")
        if kind == 4:
            require(ins.mnemonic in ("call", "jmp") and ins.imm_size == 4, "PLT32")
        else:
            require("rip" in ins.op_str and ins.disp_offset + 4 == ins.size, "RIP displacement")
        if kind == 22:
            require(ins.bytes[:3] == b"\x4c\x8b\x3d" and ins.size == 7 and dest < 0, "IE to LE")
            # Preserve r15 while replacing the GOT load with a signed TLS offset.
            body[off-3:off] = b"\x49\xc7\xc7"
            value = dest
        else:
            require(dest > 0, "negative non-TLS binding")
            value = dest + add - (start + off)
        struct.pack_into("<i", body, off, value)
        last = off + 4
    placed = list(MD.disasm(bytes(body), start))
    require([(i.address, i.size) for i in placed] == [(i.address, i.size) for i in insns], "instruction drift")
    return bytes(body), len(insns)


def artifact(r, version):
    item = r[version]
    s = item["source"]
    data = Path(s["path"]).read_bytes()
    require(s["encoding"] in ("binary", "hex"), "source encoding")
    if s["encoding"] == "hex":
        data = bytes.fromhex(data.decode())
    n, p = r["end"] - r["start"], s.get("offset", 0)
    data = data[p:p+n]
    require(len(data) == s.get("length", n) == n and digest(data) == s["body_sha256"], "source identity")
    # Older records can contain target operands. Read only the *shape* of
    # compiler fields, after all predictions and counterexamples are frozen.
    ref = item["relocations"]
    record = json.loads(Path(ref["path"]).read_bytes())
    for part in ref["pointer"][:-1]:
        record = record[part]
    fields = record[ref["pointer"][-1]]
    shape = []
    for f in fields:
        require(f.get("width", 4) == 4, "operand width")
        shape.append([f["offset"], f.get("kind", f.get("type")), f["addend"]])
    return data, shape, record


def plans(compiler, fill, repeat=None):
    # Hold out the text in all runs. On replay also remove each proposed
    # header, FDE and LSDA and erase the corresponding parsed FDE metadata.
    image = withheld(fill)
    if repeat is not None:
        buf = bytearray(image.data)
        for _, sec, a, blob in repeat:
            pos = image._offset(sec, a)
            buf[pos:pos + len(blob)] = bytes([fill]) * len(blob)
        image.data = bytes(buf)
        for r in ROWS:
            image.fdes.pop(r["start"])
    model = Model(image)
    for r in ROWS:
        if repeat is None:
            reject(lambda: model.body(r["start"]), "withheld text read")
    placement = predict(model, compiler)
    linked = [place(r["start"], obj, fields) for r, (obj, fields) in zip(ROWS, placement)]
    auxiliary = render(image, compiler)
    # Negative trial, using the outer owner rather than the vector's own
    # two release edges, and the visitor's nearby OOM edge instead of free.
    wrong = {}
    for i, owner in ((4, 0x2AC6D10), (5, 0x2CA9D90), (6, 0x5A5A3E0), (17, 0x2689540)):
        off = 0x226 if i == 17 else 0xB1
        bad = model.edge(owner, off)
        obj, fields = deepcopy(placement[i])
        for f in fields:
            if f["offset"] in ((584,) if i == 17 else (94, 237)):
                f["resolved"] = bad
        wrong[i] = place(ROWS[i]["start"], obj, fields)[0]
    return placement, linked, auxiliary, model.evidence, wrong


def verify(compiler):
    require(SHA256 == SHA, "target identity")
    first = plans(compiler, 0xCC)
    placement, linked, aux, evidence, wrong = first
    require(first == plans(compiler, 0, aux), "withheld-byte dependence")
    # This is the first use of unredacted text for comparison.
    image = load_target()
    records = []
    text, data = bytearray(), bytearray()
    counter = Counter()
    kinds = Counter()
    frames = Counter()
    windows = []
    for i, (raw, fields) in enumerate(placement):
        row, compiled = ROWS[i], compiler["functions"][i]
        a, end = row["start"], row["end"]
        body, ninsn = linked[i]
        target = image.body(a, end-a)
        corruptions(body, target)
        require(body != image.body(a + 1, end-a) and body != image.body(a - 1, end-a), "shifted window")
        old, remaining, _ = artifact(row, "prior")
        src, original, _ = artifact(row, "object")
        shape = [[f["offset"], f["kind"], f["addend"]] for f in fields]
        require(shape == original and remaining == [q for q, f in zip(shape, fields) if f["role"] == "new"],
                "historical field extents")
        # The prior Rayon source is linked. Everything outside its three
        # reported offsets must still be identical to the new object.
        projected = bytearray(src)
        if i == 22:
            for pos, kind, _ in original:
                projected[pos:pos+4] = bytes(4)
        require(projected == raw, "unlinked baseline")
        prior_replay = bytearray(body)
        changed = set()
        for field in fields:
            pos, kind, add, dest = [field[k] for k in ("offset", "kind", "addend", "resolved")]
            lo = pos - (3 if kind == 22 else 0)
            changed.update(range(lo, pos + 4))
            if field["role"] == "new":
                prior_replay[lo:pos+4] = src[lo:pos+4]
            alt = bytearray(body)
            value = struct.unpack_from("<i", alt, pos)[0]
            struct.pack_into("<i", alt, pos, value + 1)
            require(alt != target, "shifted binding")
            require((value if kind == 22 else value + a + pos - add) == dest, "installed displacement")
            counter[field["role"]] += 1
            kinds[str(kind)] += 1
        require(prior_replay == old, "earlier non-selected bytes changed")
        require(all(v == target[j] for j, v in enumerate(raw) if j not in changed), "non-field change")
        if fields:
            reject(lambda: place(a, raw, [dict(fields[0], addend=0)]), "zero addend")
            reject(lambda: place(a, raw, [dict(fields[0], offset=0)]), "misaligned operand")
        built, native = unhex(compiled["frame"]), image.frame(a)
        status = cause(built, native)
        require(status in ("equal", "padding") and built["sites"] == native["sites"]
                and built["filters"] == native["filters"], "unwind drift")
        frames[status] += 1
        unwind = dict(cause=status, diff=differences(built, native), native=native)
        before, initial = compare(old, target), compare(raw, target)
        negative = compare(wrong.get(i, body), target)
        require((negative["equal"] < len(target)) == (i in wrong), "counterexample")
        rec = dict(id=row["id"], start=a, end=end, dependency=row["dependency"],
                   instructions=ninsn, size=end-a, source_offset=len(text),
                   target_body_sha256=digest(target), placed_sha256=digest(body),
                   raw=initial, prior=before, fields=fields, unwind=unwind,
                   negative=negative if i in wrong else None)
        records.append(rec)
        text.extend(body)
        counter.update(raw=initial["equal"], prior=before["equal"], placed=len(body),
                       instructions=ninsn, outside=len(body)-len(changed), negative=negative["equal"])
    for meta, sec, a, blob in aux:
        p = image._offset(sec, a)
        actual = image.data[p:p+len(blob)]
        corruptions(blob, actual)
        require(blob != image.data[p+1:p+1+len(blob)], "shifted data")
        windows.append(dict(**meta, address=a, size=len(blob), section=sec, source_offset=len(data),
                            body_sha256=digest(blob), target_body_sha256=digest(actual)))
        data.extend(blob)
    require(counter["new"] == 103 and counter["recomputed"] == 116
            and counter["placed"] == 5814 and counter["prior"] == 5414 and counter["negative"] == 5791,
            "comparison totals")
    result = dict(target_sha256=SHA, records=records, data_windows=windows, summary=dict(
        **counter, fields=dict(kinds), unwind=dict(frames), data_bytes=len(data), data_records=len(windows)),
        controls=dict(fill=["cc", "00"], data_held_out=True, shifted_bindings=sum(kinds.values()),
                      flipped_text_bytes=len(text), flipped_data_bytes=len(data)),
        witnesses=evidence)
    return {"records.json": encode(result), "placed.bin": bytes(text), "unwind.bin": bytes(data)}


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--write", type=Path, help="save a new comparison in a separate directory")
    args = parser.parse_args()
    compiler = json.loads((HERE / "compiler.json").read_bytes())
    result = verify(compiler)
    for name, blob in result.items():
        if args.write:
            (args.write / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, f"non-reproducible {name}")
        print(name, len(blob), digest(blob))
    print(SHA, json.dumps(json.loads(result["records.json"])["summary"], sort_keys=True))
