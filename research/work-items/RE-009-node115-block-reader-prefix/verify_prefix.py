"""Node #115. Follow the range key's prefix call into concatenation and cleanup."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-block-table-keys"))
from verify_keys import (CONCAT, DROP, KEY, PREFIX, SHA256, Object, at, check, compare,
                         import_name, inventory, load_image, require, sha, signed)

FREE = 0x64df4a0
SLOTS = {0x64df480: ("_rjem_malloc", 0x6355830), FREE: ("_rjem_sdallocx", 0x635de30),
         0x64df498: ("handle_error", 0x141e264), 0x64df508: ("memcpy", None)}
DIRECT = {CONCAT: "6concat17", DROP: "drop_in_place", 0x63f0a50: "_Unwind_Resume"}
FIELDS = {PREFIX: {32: 0x64df480, 69: 0x64df508, 154: CONCAT, 173: FREE,
                   199: 0x64df498, 212: DROP, 220: 0x63f0a50},
          DROP: {20: FREE, 42: FREE}}


def find_objects(root):
    deps = root / "release/deps"
    exe = deps.parent / "block-reader-prefix"
    stem, = [p.name for p in deps.glob("block_reader_prefix-*") if p.samefile(exe)]
    live = {}
    for line in subprocess.check_output(["nm", "-S", "--defined-only", exe], text=True).splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ("T", "t"):
            live[parts[3]] = int(parts[1], 16)
    refs = {}
    for file in sorted(deps.glob(stem+".*block_reader_prefix-*.o")):
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for section, (symbol, body, _) in obj.functions.items():
            if live.get(symbol) == len(body):
                require(symbol not in refs, "ambiguous live function")
                refs[symbol] = obj, section

    def follow(ref, needle):
        obj, section = ref
        (name, local, pos), = [r for _, kind, add, r in obj.edges(section)
                               if kind == 4 and add == -4 and needle in r[0]]
        require(pos == 0, "interior call")
        if local:
            name = obj.functions[local][0]
            require(refs[name] == (obj, local), "local body")
        return refs[name]

    key, = [r for name, r in refs.items() if "BlockTable3key17" in name]
    prefix = follow(key, "10key_prefix17")
    result = {KEY: key, PREFIX: prefix}
    for start in (CONCAT, DROP):
        result[start] = follow(prefix, DIRECT[start])
        require(result[start] == follow(key, DIRECT[start]), "shared child")
    return result


def verify(im, directory):
    check(im)
    fdes = inventory(im)
    objects = find_objects(directory)
    rel = im.relative()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    records, bodies = [], bytearray()
    for va, (obj, section) in objects.items():
        name, code, relas = obj.functions[section]
        _, end = im.exact_fde(va)
        raw = at(im, va, end-va)
        masks = [dict(offset=o, kind=k, width=4, addend=a) for o, k, a in relas]
        refs = []
        comparison = None
        if va in FIELDS:
            require(len(raw) == len(code) and code == obj.data[section], "extent")
            ops = {i.address+i.size-va-4: i for i in md.disasm(raw, va)
                   if i.mnemonic in ("call", "jmp") and 4 in (i.imm_size, i.disp_size)}
            require(list(ops) == list(FIELDS[va]) == [m["offset"] for m in masks], "fields")
            for mask, (off, kind, add, (label, _, _)) in zip(masks, obj.edges(section), strict=True):
                dest = FIELDS[va][off]
                ins = ops[off]
                require((off, kind, add) == (mask["offset"], mask["kind"], -4), "RELA")
                require(code[off:off+4] == bytes(4) and va+off+4+signed(raw, off) == dest, "operand")
                if dest in SLOTS:
                    tag, callee = SLOTS[dest]
                    require(kind == 9 and ins.disp_size == 4 and tag in label, "GOT call")
                    if callee is None:
                        require(import_name(im, dest) == tag, "import")
                    else:
                        require(rel[dest] == callee, "GOT destination")
                else:
                    require(kind == 4 and ins.imm_size == 4 and DIRECT[dest] in label, "PLT32")
                refs.append(dict(site=ins.address, destination=dest, symbol=label))
            comparison = compare(code, raw, masks)
            require(comparison["relocation_qualified"], "non-relocation delta")
            for i in range(len(raw)):
                bad = bytearray(raw)
                bad[i] ^= 1
                covered = [off for off in ops if off <= i < off+4]
                require(compare(code, bad, masks)["relocation_qualified"] == bool(covered), "mask")
                if covered:
                    off, = covered
                    require(va+off+4+signed(bad, off) != FIELDS[va][off], "redirection")
        else:
            require(len(code) != len(raw), "revisit differing extent")
        records.append(dict(start=va, end=end, symbol=name, target_hex=raw.hex(),
                            target_body_sha256=sha(raw), source_offset=len(bodies),
                            source_size=len(code), source_body_sha256=sha(code),
                            relocations=masks, references=refs, comparison=comparison))
        bodies.extend(code)
    return dict(target_sha256=SHA256, fdes=fdes, slots=SLOTS, capstone=cs.__version__,
                records=records), bodies.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = verify(load_image(), args.directory)
    print(SHA256, "Capstone", cs.__version__, len(report["fdes"]), "FDEs")
    for r in report["records"]:
        result = r["comparison"]
        print(hex(r["start"]), r["source_size"], r["end"]-r["start"],
              (result["raw_equal_bytes"], "raw equal, all byte mutations rejected")
              if result else "extent differs")
    for name, text in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", bodies)]:
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name)


if __name__ == "__main__":
    main()
