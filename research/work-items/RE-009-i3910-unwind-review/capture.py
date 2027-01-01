"""Compare the unlinked text and capture compiler metadata from Rust ET_RELs."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
import subprocess

from scope import NODE, require, scope
import unwind_compare_115 as uc


def archive(path):
    raw, at = path.read_bytes(), 8
    require(raw[:8] == b"!<arch>\n", "archive")
    while at < len(raw):
        size = int(raw[at + 48:at + 58])
        yield raw[at + 60:at + 60 + size]
        at += 60 + size + size % 2


def objects(folder):
    if str(folder) == "sysroot":
        root = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True)
        for crate in ["core", "alloc", "proc_macro", "std"]:
            lib, = sorted(Path(root.strip()).glob(f"lib{crate}-*.rlib"))
            yield from archive(lib)
        return
    if folder.is_file():
        if folder.suffix in (".rlib", ".a"):
            yield from archive(folder)
        else:
            yield folder.read_bytes()
    else:
        for f in sorted(folder.rglob("*.o")):
            if "no-opt" not in f.name:
                yield f.read_bytes()


def compiler_record(obj, names, sec, off, raw, fields, frame):
    i, pos, end, (blob, cie), cie_at = obj._sites[sec, off]
    require(frame["range"] == len(raw), "text and FDE size differ")
    require(obj.section(i)[pos + 8:pos + 12] == bytes(4), "relocated start")
    slot, personality = uc.blank_personality(blob, cie["augmentation"])
    require(slot == blob == frame["cie"], "relocated CIE")
    table = b""
    if personality is not None:
        require(obj.relocations(i)[cie_at + personality][0] == 2, "personality relocation")
    if frame["lsda"] is not None:
        idx, at = obj.place(obj.relocations(i)[pos + 17])
        table = obj.section(idx)
        require(not at and not obj.relocations(idx), "shared or relocated exception section")
        require(obj.section(i)[pos + 17:pos + 21] == bytes(4), "relocated LSDA")
        require(table.startswith(frame["lsda"]) and len(table) - len(frame["lsda"]) <= 3, "exception suffix")
    require(frame["cfa"] == obj.section(i)[pos + 16:end], "relocated FDE tail")
    symbol = re.sub(r"(?:17h[0-9a-f]{16}E)?(?:\.llvm\.\d+)?$", "", sorted(names)[0])
    return dict(symbol=symbol, body=raw.hex(), fields=fields, size=len(raw), cie=blob.hex(),
                personality=frame["personality"], cfa=frame["cfa"].hex(), section=table.hex(),
                last=end == len(obj.section(i)))


def capture(image, rows, folders):
    code = {}
    sizes = defaultdict(list)
    for va, r in rows.items():
        n = int(r["end"], 16) - va
        code[va] = image.body(va, n)
        sizes[n].append(va)
    found = {}
    for path in folders:
        for blob in objects(path):
            if blob[:4] != b"\x7fELF" or struct.unpack_from("<HH", blob, 16) != (1, 62):
                continue
            obj = uc.Object(blob)
            for names, sec, off, length in obj.functions():
                if length not in sizes:
                    continue
                raw, masks = obj.body(sec, off, length)
                for va in sizes[length]:
                    if not uc.same_code(raw, masks, code[va]):
                        continue
                    fields = [[at - off, kind, add] for at, (kind, _, add) in sorted(obj.relocations(sec).items())
                              if off <= at < off + length]
                    if not obj.relaxed(sec, off, raw, code[va]):
                        continue
                    if any(kind not in (2, 4, 9, 22, 23) or raw[k:k + 4] != bytes(4) for k, kind, add in fields):
                        continue
                    frame = obj.frame(sec, off)
                    if not frame:
                        continue
                    row = compiler_record(obj, names, sec, off, raw, fields, frame)
                    reason = uc.cause(frame, image.frame(va))
                    key = (va, reason)
                    if key not in found or row["symbol"] < found[key]["symbol"]:
                        found[key] = row
    return [dict(start=hex(a), result=r, **found[a, r]) for a, r in sorted(found)]


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("destination", type=Path)
    cli.add_argument("folders", type=Path, nargs="+")
    args = cli.parse_args()
    image = uc.load_target()
    require(uc.SHA256 == NODE, "digest")
    rows = capture(image, scope(), args.folders)
    args.destination.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    from collections import Counter
    print(args.destination.name, Counter(r["result"] for r in rows))


if __name__ == "__main__":
    main()
