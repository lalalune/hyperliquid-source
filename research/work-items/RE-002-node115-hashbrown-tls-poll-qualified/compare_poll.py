"""Recover the TLS poll_read, poll_write and poll_flush from unmodified compiler sections."""
from pathlib import Path
import argparse
from io import BytesIO
import json
import re
import struct
import sys

PACKET = Path(__file__).resolve().parent
SIBLING = PACKET.parent / "RE-002-node115-hashbrown-async-write-raw"
sys.path.insert(0, str(SIBLING))
import rebuild as dispatch
from rebuild import digest, require, TARGET, ROOT, ELFFile, compare, fde_extents

FAMILY = "MaybeHttpsStream"
BASES = (0x64008b8, 0x640f598, 0x64523e8)
SLOTS = {24: ("poll_write", [5, 33]), 32: ("poll_flush", [18]), 88: ("poll_read", [5, 22])}


def targets(objects, sources):
    result = {}
    for path in objects:
        elf = ELFFile(BytesIO(path.read_bytes()))
        syms = elf.get_section_by_name(".symtab")
        for s in elf.iter_sections():
            if s["sh_type"] != "SHT_RELA":
                continue
            name = elf.get_section(s["sh_info"]).name.removeprefix(".text.")
            for k, (role, offsets) in SLOTS.items():
                if not name.startswith(sources[k][1]["symbol"]+"17h"):
                    continue
                fields = list(s.iter_relocations())
                names = [re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$", "",
                                syms.get_symbol(r["r_info_sym"]).name) for r in fields]
                require(k not in result and [r["r_offset"] for r in fields] == offsets, "call fields")
                require("tokio_native_tls18TlsStream" in names[-1] and names[-1].endswith("with_context"),
                        "compiler TLS call")
                if len(names) == 2:
                    require("poll_evented20PollEvented" in names[0] and names[0].endswith(role),
                            "compiler evented branch")
                result[k] = names
    require(result.keys() == SLOTS.keys(), "call coverage")
    return result


def analyze(build):
    data = (SIBLING / "records.json").read_bytes()
    require(digest(data) == "dfe956c7c0db336f2d2284e6c499092d9161379a0b50c29e71c108996986557d",
            "dispatch records")
    prior = json.loads(data)
    objects = sorted(build.glob("node115_async.node115_async.*.rcgu.o"))
    sources = dispatch.identify(objects, FAMILY)
    require(all(meta == prior["methods"][FAMILY][str(k)] for k, (_, meta) in sources.items()),
            "complete compiler sections")
    helpers = targets(objects, sources)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == prior["target_sha256"] == TARGET, "target digest")
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    bias = text["sh_offset"] - text["sh_addr"]
    ro = elf.get_section_by_name(".data.rel.ro")
    delta = ro["sh_offset"] - ro["sh_addr"]
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    slots = {q: v for q, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if kind == 8 and ro["sh_addr"] <= q < ro["sh_addr"]+ro["sh_size"]}

    def native(v):
        return image[bias+v:bias+frames[v]["end"]]

    chosen = {}
    for base in BASES:
        peer, = [p for p in prior["peers"] if p["family"] == FAMILY and p["table"] == base]
        for t in (base, base+64):
            require(struct.unpack_from("<QQ", image, delta+t+8) == (32, 8), "descriptor layout")
        require(slots[base] == slots[base+64] and slots[base+136] == base and
                all(slots[base+k] == slots[base+k+72] for k in dispatch.SLOTS if k), "table pair")
        for key, ref in peer["slots"].items():
            require(slots[base+int(key)] == ref["start"] and digest(native(ref["start"])) == ref["sha256"],
                    "dispatch neighbor")
        require(native(slots[base+56]) == sources[56][0], "raw is_write_vectored")
        require(len(native(slots[base+40])) == 98 and len(sources[40][0]) == 79, "shutdown length miss")
        for k in SLOTS:
            v = slots[base+k]
            require(v not in chosen, "duplicate extent")
            chosen[v] = base, k, peer["slots"][str(k)]["comparison"]
    bodies, records = bytearray(), []
    alternatives = {}
    for v, (base, k, expected) in sorted(chosen.items()):
        role, offsets = SLOTS[k]
        code, origin = sources[k]
        rels = origin["relocations"]
        require(rels == [dict(offset=o, kind=4, width=4, addend=-4) for o in offsets], "PLT32 fields")
        body = native(v)
        score = compare(code, body, rels)
        require(score == expected and score["relocation_qualified"] and not score["raw_equal"],
                "partial comparison")
        calls = []
        for i, o in enumerate(offsets):
            require(code[o:o+4] == bytes(4), "compiler input altered")
            require(body[o-2:o] == b"\x0f\x85" if o == 5 else body[o-1] == 0xe8, "jne or call")
            child = v+o+4+struct.unpack_from("<i", body, o)[0]
            calls.append(dict(offset=o, compiler_symbol=helpers[k][i], native_destination=child,
                              bytes=len(native(child)), target_sha256=digest(native(child))))
            require(not compare(code, body, rels[:i]+rels[i+1:])["relocation_qualified"], "missing field")
        require(not compare(code, body, [])["relocation_qualified"], "unmasked control")
        for i in range(len(code)):
            corrupt = bytearray(code)
            corrupt[i] ^= 1
            covered = any(o <= i < o+4 for o in offsets)
            require(compare(corrupt, body, rels)["relocation_qualified"] == covered, "mask control")
        for wrong in (code[:-1], code+b"\0"):
            try:
                compare(wrong, body, rels)
            except ValueError:
                pass
            else:
                raise ValueError("invalid extent accepted")
        if role not in alternatives:
            tested = []
            for addr, frame in sorted(frames.items()):
                if frame["end"] != addr+len(code):
                    continue
                other = compare(code, native(addr), rels)
                tested.append([addr, other["raw_equal_bytes"], other["equal_non_relocation_bytes"],
                               other["relocation_qualified"]])
            successes = [a for a, _, _, ok in tested if ok]
            require(successes == sorted(a for a, (_, j, _) in chosen.items() if j == k), "extent census")
            alternatives[role] = dict(total=len(tested), qualified=successes, failed=len(tested)-len(successes),
                                      best_failed=max(outside for _, _, outside, ok in tested if not ok),
                                      scores_sha256=digest(json.dumps(tested, separators=(",", ":")).encode()))
        frame = frames[v]
        row = dict(id=f"node115-tls-poll-qualified-{v:x}", start=v, end=frame["end"],
                   fde=frame["fde"], lsda=frame["lsda"], bytes=len(code), source_offset=len(bodies),
                   source_body_sha256=digest(code), target_body_sha256=digest(body),
                   symbol=origin["symbol"], role=role, dispatch_slot=base+k,
                   dependency="vendored-crates", comparison=score, relocations=rels, calls=calls)
        records.append(row)
        bodies.extend(code)
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    outside = sum(r["comparison"]["equal_non_relocation_bytes"] for r in records)
    fields = sum(len(r["relocations"]) for r in records)
    require((len(records), raw, len(bodies), outside, fields) == (9, 237, 291, 231, 15), "scope")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records,
                  sibling_records_sha256=digest(data), equal_extents=alternatives)
    print("9 FDEs, 237/291 raw, 231/231 outside 15 unresolved compiler fields")
    print("291 byte controls, 15 single-field deletions, 9 unmasked, 18 extent controls")
    print("same-extent alternatives", alternatives)
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="fresh output directory produced by the dispatch replay")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args.build).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require(data == (PACKET / name).read_bytes(), "different "+name)
        print(digest(data), name)
