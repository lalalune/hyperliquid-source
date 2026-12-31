"""Static #3926 link of Wave 8 and 9 consensus Encode bodies."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = HERE.parents[2]
W = runpy.run_path(str(ITEMS / "RE-008-alt-consensus-writers/replay.py"))
ELF, DIGEST = W["ELF"], W["DIGEST"]
require, sha = W["require"], W["sha"]
REPORT = f"research/work-items/{HERE.name}/linked-comparison.json"
CODE = f"research/work-items/{HERE.name}/linked.bin"
ENC = ITEMS / "RE-008-node115-consensus-bincode-encode-byte-matches"
AUX = ITEMS / "RE-008-node115-consensus-bincode-decode-and-staking-byte-matches"
MODES = ("refsize", "size", "vec")


def one(matches):
    require(len(matches) == 1, "missing or ambiguous helper")
    return matches[0]


def classify(t, low, high, patterns):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls = {}
    for a in t.fde_starts:
        if low <= a < high:
            _, b = t.fde_extent(a)
            instructions = list(decoder.disasm_lite(t.read(a, b-a), a))
            require(sum(row[1] for row in instructions) == b-a, "incomplete disassembly")
            calls[a] = tuple(int(op, 16) for _, _, ins, op in instructions
                             if ins == "call" and op.startswith("0x"))
    return [one([a for a, got in calls.items() if got == wanted]) for wanted in patterns]


def helpers(t, idx):
    # Writer mode order throughout is borrowed size, owned size, byte buffer.
    u, n, v = 0x5822850, 0x5822b90, 0x5822910
    a, b = 0x58223a0, 0x58221e0
    s, k, z = 0x59680a0, 0x5967f70, 0x59681d0
    reserve = W["unanimous"]([W["peer"](t, x, off, b"\xe8") for x, off in
                              [(0x5822910, 273), (0x58221e0, 99), (0x5821f30, 203)]])
    tree = classify(t, 0x51ff410, 0x52014f0, [
        (u, 0x58222e0, 0x58222e0), (n, a, 0x58223d0, 0x58223d0), (v, b, z),
        (u, 0x542cb90), (n, a, 0x542c7d0), (v, b, v, z)])
    timed = classify(t, 0x58263c0, 0x5827e70, [
        (u, u, s), (n, n, k), (v, v, z, reserve)])
    loc, overflow = W["panic_pair"](t, [(0x5826b20, 325), (0x5826c70, 325)],
                                    b"z_forks/bincode-fork/src/enc/write.rs", 78, 9)
    tags = []
    for value, offsets in enumerate(((36, 41), (198, 326))):
        addr = W["unanimous"]([W["peer"](t, x, off, b"\x48\x8d\x35")
                               for x, off in zip((0x4fb5ae0, 0x4fb5ce0), offsets)])
        require(t.read(addr, 4) == struct.pack("<I", value), "variant tag")
        tags.append(addr)
    roles = {
        "compact": (u, n, v), "address": (None, a, b),
        "hash": (0x5822460, 0x5822370, 0x5822260),
        "timestamp": (0x4ecaa90, 0x4ecacb0, 0x4ecaba0),
        "word": (0x5822160, 0x58220e0, 0x5821f30),
        "signature": (s, k, z), "block": (0x5966e40, 0x5967290, 0x5967060),
        "signed": (0x5829040, 0x58292c0, 0x5829210),
        "qc": (0x5966770, 0x59668d0, 0x5966a30),
        "qc_queue": (0x5827400, 0x58275b0, 0x58265d0),
        "optional": (0x4e05940, 0x4e05550, 0x4e05700),
        "timed": (0x4de6640, 0x4de6670, 0x4de66a0),
        "map_tree": (None, 0x5200190, 0x51ff790),
        "map_queue": (None, 0x5826b20, 0x5826dc0),
        "set": (None, 0x542d860, 0x542d2c0),
        "ring": (None, None, 0x5827e70), "inner": (None, None, 0x59cdf40),
        "opt_map": (None, None, 0x4e057e0), "reserve": (None, None, reserve),
    }
    for role, group in roles.items():
        for x in group:
            if x is not None:
                require(t.fde_extent(x) == (x, idx[x]["end"]), "ABI anchor " + role)
    roles.update(qc_tree=tree[:3], timed_tree=tree[3:], timed_queue=timed,
                 add=[loc]*3, overflow=[overflow]*3, zero=[tags[0]]*3, one=[tags[1]]*3)
    return roles


# Rust merges some stand-ins with identical machine code. Assign roles by the
# field order of each monomorphization, even when two relocations name w_htail.
def layout(key, mode):
    vec = mode == "vec"
    tail = ["reserve"]*2 if vec else ["add", "overflow"]
    header = ["address", "compact", "hash"]
    block = (header[1:] if mode == "refsize" else header) + [
        "timestamp", "zero", "word", "qc", "one", "word", "compact", "qc", "timed", "optional"]
    return {
        "qc": ["compact"]*5 + ["hash", "qc_tree", "qc_queue"],
        "bh": ["address"] + ["compact"]*5 + ["hash"], "blk": block + (tail if mode == "refsize" else []),
        "sig": ["compact"]*8 + tail,
        "opt_qc": ["qc"] + tail,
        "opt_bq": ["signed", "qc"] + tail,
        "tcv": ["address"] + ["compact"]*3 + ["qc"], "to": ["address"] + ["compact"]*4,
        "opt_hmt": ["map_tree", "map_queue", "set"] + tail,
        "opt_hs": ["inner", "map_tree", "ring"] + tail,
        "hinner": ["opt_map", "set"] + tail,
        "l1map": ["timed_tree", "timed_queue"], "signed_block": ["signature", "block"],
    }[key]


def compile_inputs():
    compiler = ["rustc", "+1.95.0"]
    require(subprocess.check_output(compiler + ["--version"], text=True).strip() == ELF["RUSTC_VERSION"],
            "rustc version")
    objects = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build:
        for wave, packet, name in [(8, ENC, "cs_bincode_enc"), (9, AUX, "cs_encode")]:
            obj = Path(build) / "unit.o"
            subprocess.run(compiler + ["--edition=2021", "--crate-type=rlib", "--crate-name", name,
                           "-Copt-level=3", "-Coverflow-checks=yes", "-Crelocation-model=pie",
                           "-Clto=off", "--emit=obj", "-o", obj, packet / "consensus_encode.rs"], check=True)
            objects[wave] = ELFFile(io.BytesIO(obj.read_bytes()))
    return objects


def place(start, obj, section, roles, catalogue, mode, destinations):
    body = bytearray(section.data())
    rels = obj.get_section_by_name(".rela" + section.name)
    fields = []
    for rel, role, rule in zip(rels.iter_relocations(), roles, catalogue, strict=True):
        off = rel["r_offset"]
        kind = {"zero": 2, "one": 2, "add": 2, "overflow": 9}.get(role, 4)
        require(rule == dict(offset=off, kind=kind, width=4, addend=-4)
                and rel["r_info_type"] == kind and rel["r_addend"] == -4, "relocation mismatch")
        require(body[off:off+4] == bytes(4), "occupied slot")
        address = destinations[role][MODES.index(mode)]
        require(address is not None, "invalid encoder mode")
        if role in ("zero", "one"):
            sym = obj.get_section(rels["sh_link"]).get_symbol(rel["r_info_sym"])
            pos = sym["st_value"]
            data = obj.get_section(sym["st_shndx"]).data()
            require(struct.unpack_from("<I", data, pos)[0] == int(role == "one"), "tag order")
        struct.pack_into("<i", body, off, address-start-off-4)
        fields.append(dict(offset=off, role=role, destination=address))
    return body, fields


def replay(write=False):
    image = (ROOT / ELF["TARGET_REL"]).read_bytes()
    require(sha(image) == DIGEST, "wrong target")
    t = ELF["Target"](image)
    path = ROOT / "research/byte-windows.json"
    registry = json.loads(path.read_bytes())
    shards = {name: json.loads((ROOT / name).read_bytes()) for name in registry.get("shards", [])}
    slots = [(doc["windows"], j, name) for name, doc in shards.items() for j in range(len(doc["windows"]))]
    slots += [(registry.get("windows", []), j, None) for j in range(len(registry.get("windows", [])))]
    rows = [lst[j] for lst, j, _ in slots]
    dirty = set()
    dest = helpers(t, {r["start"]: r for r in rows})
    objects = compile_inputs()
    sections = {x["wrapper_symbol"]: x["compiled_section"] for x in
                json.loads((ENC / "records.json").read_bytes())["windows"]}
    plans = []
    for i, current in enumerate(rows):
        old = current["prior_candidate"] if current["evidence"] == REPORT else current
        if old.get("dependency") or old["component"] != "consensus":
            continue
        if old["id"].startswith("node115-fp-w8-"):
            wave = 8
        elif old["id"].startswith("node115-fp-w9-") and any(
                frag in old["label"] for frag in ("SignedBlock as Encode", "L1Map<Validator,")):
            wave = 9
        else:
            continue
        a, b = old["start"], old["end"]
        require(t.fde_extent(a) == (a, b), "not an exact FDE")
        ref = old["relocations"]
        data = (ROOT / ref["path"]).read_bytes()
        require(sha(data) == registry["evidence_sha256"][ref["path"]], "census drift")
        record = json.loads(data)
        for key in ref["pointer"][:-1]:
            record = record[key]
        require(record["start"] == a and record["end"] == b, "census bounds")
        obj = objects[wave]
        symbol = record["symbol"]
        if wave == 8:
            key, mode = symbol.removeprefix("call_").rsplit("_", 1)
            section = obj.get_section_by_name(sections[symbol])
        else:
            key = "l1map" if "l1map_encode" in symbol else "signed_block"
            mode = one([m for m in MODES if "_encode_" + m in symbol])
            sym = one(obj.get_section_by_name(".symtab").get_symbol_by_name(symbol))
            section = obj.get_section(sym["st_shndx"])
        raw = section.data()
        require(len(raw) == b-a and sha(raw) == old["source"]["body_sha256"]
                == record["source_body_sha256"], "rebuild mismatch")
        body, fields = place(a, obj, section, layout(key, mode), record["relocations"], mode, dest)
        plans.append((i, current, old, raw, body, fields, key, mode))
    require(len(plans) == 29, f"expected 29 encoders, found {len(plans)}")
    records, linked = [], bytearray()
    for i, current, old, raw, body, fields, key, mode in plans:
        a = old["start"]
        target = t.read(a, len(body))
        require(body == target and sha(body) == old["target_body_sha256"], hex(a))
        reverse = body.copy()
        for field in fields:
            off = field["offset"]
            bad = body.copy()
            bad[off] ^= 8
            require(bad != target, "shift control")
            reverse[off:off+4] = bytes(4)
        require(reverse == raw, "reversal")
        bad = body.copy()
        bad[0] ^= 1
        require(bad != target, "opcode control")
        src = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        records.append(dict(id=old["id"], start=a, end=old["end"], writer=key, mode=mode,
                            fields=fields, source=src, prior_sha256=sha(raw),
                            gain=sum(x != y for x, y in zip(body, raw, strict=True))))
        new = dict(old, prior_candidate=old, source=src, evidence=REPORT, relocations=None)
        if write:
            rows[i] = new
            lst, j, name = slots[i]
            lst[j] = new
            dirty.add(name)
        else:
            require(current == new, "registry drift")
        linked.extend(body)
    stats = dict(windows=len(records), bytes=len(linked), gain=sum(r["gain"] for r in records),
                 fields=sum(len(r["fields"]) for r in records))
    result = dict(target_sha256=DIGEST, rustc=ELF["RUSTC_VERSION"], stats=stats, records=records)
    for name, data in [(REPORT, (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / name).write_bytes(data)
            registry["evidence_sha256"][name] = sha(data)
        else:
            require((ROOT / name).read_bytes() == data and registry["evidence_sha256"][name] == sha(data), name)
    if write:
        for name in sorted(n for n in dirty if n is not None):
            (ROOT / name).write_text(json.dumps(shards[name], separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
        path.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(HERE.name, DIGEST, stats, "shift, opcode and reversal controls passed")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    replay(parser.parse_args().write)
