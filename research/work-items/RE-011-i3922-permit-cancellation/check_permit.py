"""RE-011 #3922. Timed permit cancellation in the poll's actual ThinLTO CGU. MIT."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
PREV = Path("research/work-items/RE-011-i3922-permit-wait")
sys.path.insert(0, "research/work-items/RE-011-i3922-call-result")
from check_result import (PANIC, RESUME, byte_progress, check_plt, digest, direct,
                          measure, readers, registry, require, rpc, unwind)

BIN, DOC = HERE / "permit.bin", HERE / "records.json"
ROOT, POLL, LIMIT, TIMED = 0x29e1a70, 0x2a04070, 0x29ead60, 0x29ea4e0
WAIT, ACQUIRE, SLEEP, TIMER = 0x29e4430, 0x29f5390, 0x29ed250, 0x29f0e60
KEYS = {ROOT: "permit..acquire..", LIMIT: "permit..lu..timeout", TIMED: "permit..lu..timed",
        WAIT: "tokio..time..timeout..Timeout", ACQUIRE: "tokio..sync..semaphore..Semaphore..acquire_owned",
        SLEEP: "tokio..time..sleep..Sleep", TIMER: "core..option..Option$LT$tokio..runtime..Timer"}
GOT = {0x64e6f28: (0x5ce6750, "batch_semaphore..Acquire"), PANIC: (0x1680cab, "panic_in_cleanup"),
       0x64e21f8: (0x5ce88c0, "9drop_slow"), 0x64dfdc8: (0x5ce8da0, "9drop_slow"),
       0x64dfdb8: (0x5ce86d0, "9drop_slow")}
EDGES = {ROOT: [ACQUIRE, WAIT, RESUME, RESUME], LIMIT: [ACQUIRE, ACQUIRE, WAIT, RESUME],
         TIMED: [WAIT, ACQUIRE, RESUME],
         WAIT: [ACQUIRE, 0x64dfdc8, 0x64dfdb8, TIMER, TIMER, PANIC, SLEEP, RESUME, PANIC],
         ACQUIRE: [0x64e6f28, 0x64e21f8, 0x64e21f8, RESUME, PANIC, PANIC],
         SLEEP: [0x64dfdc8, 0x64dfdb8, TIMER, TIMER, RESUME, PANIC]}


def compare(folder, image, target):
    prior = runpy.run_path(str(PREV / "verify.py"))
    code, proof = prior["validate"](prior["extract"](folder))
    require(code == (PREV/"bodies.bin").read_bytes(), "poll")
    # Keep the exact object that defines the poll, excluding imported copies in other CGUs.
    found = []
    for p in folder.glob("release/deps/permit-*.permit*.rcgu.o"):
        obj = unwind.Object(p.read_bytes())
        for f in obj.functions():
            if f[0][0].startswith("_ZN6permit7acquire28_"):
                found.append((obj, f))
    obj, poll = found[0]
    require(len(found) == 1 and obj.body(*poll[1:])[0] == code, "ambiguous poll")
    funcs = {}
    for a, key in KEYS.items():
        funcs[a], = [f for f in obj.functions() if "drop_in_place$LT$"+key in f[0][0]]
    forward, reverse = {}, {}
    for entry in proof["relocation_map"]:
        dest = int(entry["symbol_base"], 16)
        if dest in funcs:
            require(entry["symbol"].removeprefix(".text.") in funcs[dest][0], "poll target")
            forward[funcs[dest][0][0]] = dest
            reverse[dest] = funcs[dest][0][0]
    require(set(reverse) == {WAIT, ACQUIRE, TIMED, LIMIT}, "poll children")
    elf = rpc.ELFFile(io.BytesIO(obj.data))
    rows = []
    for a, edges in EDGES.items():
        ns, sec, pos, n = funcs[a]
        row, body, code = measure((obj, *funcs[a]), a, image, target)
        row["symbol"] = ns[0]
        lsda = elf.get_section_by_name(".gcc_except_table."+ns[0]).data()
        require(lsda == image.read(row["lsda"], len(lsda), ".gcc_except_table"), "LSDA")
        row["lsda_hex"] = lsda.hex()
        out = bytearray(body)
        for field, dest in zip(row["relocations"], edges, strict=True):
            x = field["offset"]
            k, j, add = obj.relocations(sec)[pos+x]
            text, _, sh, val, _ = obj.syms[j]
            sym = obj.text(text)
            require(add == -4 and body[x:x+4] == bytes(4), "RELA")
            if dest in funcs:
                require(k == 4 and (sh, val) == funcs[dest][1:3], "local destination")
                sym = funcs[dest][0][0]
            elif dest == RESUME:
                require(k == 4 and sym == "_Unwind_Resume", "resume")
            else:
                expected, key = GOT[dest]
                require(k == 9 and image.relative[dest] == expected and key in sym, "GOT")
            require(forward.setdefault(sym, dest) == dest and reverse.setdefault(dest, sym) == sym,
                    "split symbol binding")
            struct.pack_into("<i", out, x, dest-a-x-4)
            field.update(reference=dest, symbol=sym, destination=image.relative[dest] if k == 9 else dest)
        require(out == code, "target-informed placement")
        if a == ROOT:
            source = body
            mask = row["relocations"]
            require(not byte_progress.compare(body, code, mask[1:])["relocation_qualified"], "missing field")
            swapped = bytearray(code)
            off = mask[0]["offset"]
            struct.pack_into("<i", swapped, off, WAIT-a-off-4)
            require(byte_progress.compare(body, swapped, mask)["relocation_qualified"]
                    and out != swapped, "redirected cleanup")
        rows.append(row)
    ns, sec, pos, size = funcs[TIMER]
    timer = obj.body(sec, pos, size)[0]
    length = image.fdes[TIMER]-TIMER
    require((size, length) == (207, 136), "revisit Timer")
    gap = dict(symbol=ns[0], start=TIMER, compiled=size, target=length, sha256=digest(timer),
               target_sha256=digest(image.read(TIMER, length, ".text")))
    prefix = image.read(TIMER, 18, ".text")
    slot = TIMER+18+struct.unpack_from("<i", prefix, 14)[0]
    require(prefix[4:7] == bytes.fromhex("833f02") and prefix[12:14] == b"\xff\x15" and
            slot == 0x64dfe40 and image.relative[slot] == 0x5ceafd0, "Timer target prefix")
    k, j, add = obj.relocations(sec)[pos+58]
    helper = obj.text(obj.syms[j][0])
    require((k, add) == (4, -4) and "11clear_entry" in helper and
            timer[4:11] == bytes.fromhex("488b074883f802"), "Timer source prefix")
    gap.update(target_prefix=prefix.hex(), target_slot=slot, target_callee=image.relative[slot],
               compiled_prefix=timer[:62].hex(), compiled_symbol=helper)
    calls = [dict(caller=a, poll=direct(image, a, POLL, 1), drop=direct(image, a, ROOT, 1))
             for a in [0x2a225c0, 0x2a2a0e0, 0x2a2cb70]]
    return dict(target_sha256=readers.SHA, calls=calls, resume=check_plt(image), gap=gap,
                records=rows[:1], witnesses=rows[1:], poll_sha256=proof["source_body_sha256"],
                lockfile=digest((PREV/"harness/Cargo.lock").read_bytes())), source


def register(row):
    key = "node115-i3922-permit-cancel-29e1a70"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and ROOT < w["end"]:
            require(w["id"] == key and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    window = dict(id=key, target="node115", component="evm-rpc", start=ROOT, end=row["end"],
                  label="Timed EVM RPC permit future drop (0x29e1a70)",
                  target_body_sha256=row["target_body_sha256"],
                  source=dict(path=source, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
                  source_kind="Unplaced Rust ThinLTO object from locked permit-wait harness",
                  boundary_basis="Whole #115 FDE, CFA, LSDA and three handler poll sites in check_permit.py",
                  evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([window], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), "distinct builds")
    print("RE-011 #3922 node #115", readers.SHA, "rustc 1.95.0 permit-wait")
    image, target = readers.Image(), unwind.load_target()
    doc, body = compare(args.first, image, target)
    require((doc, body) == compare(args.second, image, target), "build drift")
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    for call in doc["calls"]:
        print(hex(call["caller"]), "poll", hex(call["poll"][0]), "drop", hex(call["drop"][0]))
    print("start end bytes raw non-reloc fields LSDA-rows LSDA-bytes source-sha256")
    for r in doc["records"]+doc["witnesses"]:
        print(hex(r["start"]), hex(r["end"]), r["bytes"], r["raw_equal_bytes"],
              r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"]),
              len(r["lsda_hex"])//2, r["source_body_sha256"])
    print("unmatched Timer", hex(TIMER), doc["gap"]["compiled"], doc["gap"]["target"])
    print("two builds equal, placement verified, corruption controls rejected")
    if args.register:
        register(doc["records"][0])
