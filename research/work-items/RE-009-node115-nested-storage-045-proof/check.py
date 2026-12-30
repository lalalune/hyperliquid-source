"""Offline relocation predictions and returning CFG paths for #115."""
import hashlib
import itertools
import json
import struct
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

BASE = 0x44681e0
END = BASE + 2434
ROOT = Path("research/work-items")
WAVE = ROOT / "RE-009-i3910-storage-relocations-wave4"
OLD = ROOT / "RE-009-node115-restore-mode-dispatch"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def one(items):
    item, = items
    return item


def fde(elf, row, index):
    start = row["start"]
    va, cie = index[start]
    eh = elf.get_section_by_name(".eh_frame")
    data = eh.data()
    off = va - eh["sh_addr"]
    size, back, delta, span = struct.unpack_from("<IIiI", data, off)
    require(12 <= size <= len(data)-off-4 and va+4-back == cie, "FDE link")
    pos = cie - eh["sh_addr"]
    require(data[pos+4:pos+9] == bytes(4)+b"\x01", "CIE version")
    aug = data[pos+9:data.index(0, pos+9)]
    require(aug in (b"zPLR", b"zR"), "CIE augmentation")
    p = pos+10+len(aug)
    require(data[p:p+3] == b"\x01\x78\x10" and data[p+3+data[p+3]] == 0x1b,
            "pcrel sdata4")
    require(va+8+delta == start and span == row["end"]-start, "FDE extent")
    print(f"FDE {va:#x} {start:#x}+{span} {row['id']}")


def template(path):
    return bytes([0xc0, len(path)]) + path + b"\0"


def predict(rows, relas, got, ro, symbols, fields):
    # Only compiler names and field metadata enter here, no caller text or xrefs.
    rules = [
        ("6is_dir17", 9, "foundation is_dir ("),
        ("7is_file17", 9, "foundation is_file ("),
        ("RocksDbShard", 9, "storage <RocksDbShard as Display>"),
        ("6marker17", 4, "Storage RocksDbShard::checkpoint_marker ("),
        ("12write_height17", 4, "Write restore height by extension ("),
        ("hub_ownership..Owned", 4, "Release EVM descriptor after restore panic ("),
        ("_RNvXsd_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3impyNtB9_7Display3fmt", 9, None),
    ]
    plans = {}
    peers = {}
    for f, sym in zip(fields, symbols, strict=True):
        off = f["offset"]
        for token, kind, label in rules:
            if token not in sym:
                continue
            peer = one(x for x in rows if (label or sym) in x["label"]
                       and "twin" not in x["label"].lower())
            addr = peer["start"]
            require(peer["end"] <= BASE or addr >= END, "overlap")
            if kind == 9:
                slots = [o for o, info, a in relas if info == 8 and a == addr
                           and o in got and o % 8 == 0]
                if label is None:
                    require(len(slots) > 1, "review numeric formatter")
                    print("unresolved numeric formatter slots", *map(hex, slots))
                    continue
                addr = one(slots)
            peers[peer["start"]] = peer
            plans[off] = kind, addr, token
        for name, path in [(".2770bdfc5b599c84d03140e949b83da8.15", b"/checkpoint"),
                           (".777d482f3d3fe29f7430aed1e8b6dc0f.7.llvm.", b"/lt_hashes.json")]:
            if name in sym:
                record = template(path)
                require(ro.data().count(record) == 1, "format ambiguity")
                plans[off] = 2, ro["sh_addr"]+ro.data().index(record), path.decode()
        if off in plans:
            require((f["kind"], f["width"], f["addend"]) == (plans[off][0], 4, -4),
                    "ELF field")
    return plans, peers


def routes(ins, events):
    for mode, marker, side in itertools.product(range(2), repeat=3):
        flags = {0x44682e9: mode, 0x44684b4: marker, 0x44685ae: side}
        todo = [(BASE, "")]
        seen, returns = set(), set()
        while todo:
            pc, trace = todo.pop()
            if (pc, trace) in seen:
                continue
            seen.add((pc, trace))
            i = ins[pc]
            trace += events.get(pc, "")
            require(len(trace) < 12, "event loop")
            if i.mnemonic == "ret":
                returns.add(trace)
            elif i.group(cs.CS_GRP_JUMP):
                require(i.operands[0].type == cs.CS_OP_IMM, "indirect branch")
                if pc in flags:
                    taken = bool(flags[pc]) == (i.mnemonic == "jne")
                    todo.append((i.operands[0].imm if taken else pc+i.size, trace))
                else:
                    todo.append((i.operands[0].imm, trace))
                    if i.mnemonic != "jmp":
                        todo.append((pc+i.size, trace))
            elif i.mnemonic != "ud2":
                todo.append((pc+i.size, trace))
        expected = "C" + ("MF" if mode else "")
        if mode and not marker:
            expected += "CMF" + ("S" if side else "")
        require(returns == {expected+"HP"}, f"route {returns}")
        print(f"mode,marker,side={mode}{marker}{side} {one(returns)}")


def compare(actual, predictions):
    for off, value in predictions.items():
        require(actual[off:off+4] == value, f"field +{off}")


def main():
    stream = open("artifacts/node/115/hl-node", "rb")
    require(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST, "digest")
    print(DIGEST, sys.version.split()[0], cs.__version__, elftools.__version__)
    elf = ELFFile(stream)
    rows = json.loads(Path("research/catalogue/byte-coverage.json").read_text(encoding="utf-8"))["windows"]
    caller = one(x for x in rows if x["start"] == BASE)
    saved = (OLD/"records.json").read_bytes()
    require(sha(saved) == "922b1e94cdbb82c9fd412172a2d347da738accb3a3991e89a2762e423da33b87",
            "saved compiler records")
    old = json.loads(saved)["records"][0]
    wave = one(x for x in json.loads((WAVE/"comparison.json").read_text(encoding="utf-8"))["records"]
               if x["start"] == BASE)
    pos = wave["source_offset"]
    src = (WAVE/"placed.bin").read_bytes()[pos:pos+2434]
    require(sha(src) == wave["source_body_sha256"] ==
            "e9b9104b5db9253020c5a04dfe4200d93c3931a565baba1cfb746e08d89a87e4", "source")
    symbols = [x["symbol"] for x in old["references"]]
    fields = old["relocations"]
    pending = {f["offset"]: f for f in wave["relocations"]}
    got = elf.get_section_by_name(".got")
    lo = got["sh_addr"]
    plans, peers = predict(rows, list(struct.iter_unpack("<QQq", elf.get_section_by_name(
        ".rela.dyn").data())), range(lo, lo+got["sh_size"]), elf.get_section_by_name(".rodata"),
        symbols, fields)
    slash_count = elf.get_section_by_name(".rodata").data().count(b"\xc0\x01/\xc0\0")
    print("unresolved slash templates", slash_count)
    index = {}
    for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        parts = line.split()
        index[int(parts[0], 16)] = tuple(int(x, 16) for x in parts[4:6])
    for row in [caller, *peers.values()]:
        fde(elf, row, index)
    predicted = {o: struct.pack("<i", addr-4-(BASE+o)) for o, (_, addr, _) in plans.items()}
    text = elf.get_section_by_name(".text")
    def body(r):
        stream.seek(text["sh_offset"]+r["start"]-text["sh_addr"])
        data = stream.read(r["end"]-r["start"])
        require(sha(data) == r["target_body_sha256"], "registered extent")
        return data
    for peer in peers.values():
        body(peer)
    target = body(caller)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(target, BASE)}
    require(len(ins) == 513 and sum(i.size for i in ins.values()) == len(src), "decode")
    events = {0x44687c2: "P"}
    for f, sym in zip(fields, symbols, strict=True):
        off = f["offset"]
        i = one(i for i in ins.values() if i.address+i.size == BASE+off+4)
        if off in plans:
            kind, addr, token = plans[off]
            require(pending[off] == f and src[off:off+4] == bytes(4), "pending field")
            require((i.mnemonic == "call" and i.imm_size == 4) if kind == 4 else
                    (i.disp_size == 4 and "rip" in i.op_str), "encoding")
            print(f"{i.address:#x} +{off} type={kind} A=-4 {token} {addr:#x} "
                  f"predict={predicted[off].hex()} actual={target[off:off+4].hex()}")
        for tag, event in [("4copy17","C"), ("6marker17","M"), ("7is_file17","F"),
                           ("9copy_file17","S"), ("12write_height17","H")]:
            if tag in sym:
                require(i.mnemonic == "call", "event")
                events[i.address] = event
    require(len(predicted) == 13 and len(pending) == 74, "field count")
    compare(target, predicted)
    diff = {i for i,(a,b) in enumerate(zip(src,target,strict=True)) if a != b}
    covered = {o+j for o in predicted for j in range(4)}
    require(len(src)-len(diff) == caller["raw_equal_bytes"] and len(diff) == 293 and
            diff <= {o+j for o in pending for j in range(4)}, "baseline")
    print(f"fields={len(predicted)}/{len(pending)} equal=2141->{2434-len(diff-covered)} "
          f"remaining={len(diff-covered)}")
    for site, reg in [(0x44682e6,"bpl"), (0x44684b1,"bpl"), (0x44685ac,"al")]:
        i = ins[site]
        require(i.mnemonic == "test" and i.op_str == f"{reg}, {reg}" and
                ins[site+i.size].mnemonic in ("je","jne"), "predicate")
    routes(ins, events)
    for off in predicted:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            compare(bad, predicted)
        except ValueError as error:
            require(str(error) == f"field +{off}", "wrong rejection")
        else:
            raise ValueError("corruption accepted")
    print("rejected single-bit displacement corruptions", len(predicted))


if __name__ == "__main__":
    main()
