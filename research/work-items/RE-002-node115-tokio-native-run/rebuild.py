"""Re-link source records around the #115 Tokio and native intervals."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
A, B, C, D, E = 0x5caca20, 0x5cdbf20, 0x5cfeea0, 0x5d0ed60, 0x63f1ba0
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RECORDS = "bda0d1421daae861b400b77fe5224494d70e0e1c46d84a662edc4b3ae638aa66"
TOKIO = "470a6ac316eef9b90a157962f5b7b7b6968a1a03630937528d0b29dd2803276e"
NATIVE = "e6c65360065e333835d2defc3e55730ce7ad09207c1661ab8ca719e65c8b4482"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def frames(path, elf):
    section = elf.get_section_by_name(".eh_frame")
    pattern = re.compile(rb"^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)")
    result = {}
    with subprocess.Popen(["readelf", "--debug-dump=frames", path], stdout=subprocess.PIPE) as child:
        for line in child.stdout:
            match = pattern.search(line)
            if not match:
                continue
            offset, start, end = (int(x, 16) for x in match.groups())
            if A <= start < E:
                require(start not in result and start < end <= E, "unwind bounds")
                result[start] = (end, section["sh_offset"]+offset)
        require(child.wait() == 0, "readelf")
    return result


def link(rows, low, high, alignment, linker):
    image = bytearray()
    assembly = [".globl _start\n_start:\n"]
    for i, (start, data) in enumerate(rows):
        # A 51-byte cold helper follows its predecessor without alignment.
        size = 1 if start == 0x5d0d2bf else alignment
        assembly.append(f'.section .text.q{i},"ax",@progbits\n.balign {size}\n'
                        f'.incbin "input",{len(image)},{len(data)}\n')
        image.extend(data)
    assembly.append(f'.section .text.last,"ax",@progbits\n.balign {alignment}\n.byte 0\n')
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "input").write_bytes(image)
        subprocess.run(["as", "--64", "-no-pad-sections", "-o", "packed.o"], input="".join(assembly),
                       text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "--threads=2", "--section-start=.text="+hex(low),
                        "packed.o", "-o", "layout"], cwd=tmp, check=True)
        elf = ELFFile(io.BytesIO(Path(tmp, "layout").read_bytes()))
        code = elf.get_section_by_name(".text").data()[:-1]
    if alignment == 16:
        require(len(code) == high-low, "aligned size")
        for start, data in rows:
            require(code[start-low:start-low+len(data)] == data, "section placement")
    return code


def rebuild(root, native_path):
    node = root/"artifacts/node/115/hl-node"
    raw = checked(node, TARGET)
    elf = ELFFile(io.BytesIO(raw))
    text, plt = [elf.get_section_by_name(n) for n in (".text", ".plt")]
    bias = text["sh_addr"]-text["sh_offset"]
    require(bias == plt["sh_addr"]-plt["sh_offset"] and E == plt["sh_addr"]+plt["sh_size"], "ELF layout")
    fdes = frames(node, elf)
    packets = root/"research/work-items"
    prior = packets/"RE-002-node115-tokio-semaphore-link"
    tokio_report = json.loads(checked(prior/"linked-comparison.json", TOKIO))
    native_report = json.loads(checked(packets/"RE-002-node115-native-text-link/comparison.json", NATIVE))
    tokio = checked(prior/"linked-text.bin", tokio_report["text_sha256"])
    native = checked(native_path, native_report["sha256"])
    require((len(tokio), len(native)) == (C-B, E-D), "anchored spans")
    require([(v, *fdes[v]) for v in sorted(fdes) if B <= v < C] ==
            [tuple(r[:3]) for r in tokio_report["contiguous"]["sources"]], "Tokio FDE list")
    require(sum(D <= v < E for v in fdes) == native_report["fdes"], "native FDE count")
    records = json.loads((root/"research/byte-windows.json").read_bytes())["windows"]
    selected = sorted((r for r in records if r["target"] == "node115" and
                       (A <= r["start"] < B or C <= r["start"] < D)), key=lambda r: r["start"])
    fields = [[r["id"], r["start"], r["end"], r["source"]["path"], r["source"]["offset"],
               r["source"]["body_sha256"]] for r in selected]
    require(digest(json.dumps(fields, separators=(",", ":")).encode()) == RECORDS, "source projection")
    require([r["start"] for r in selected] == [v for v in sorted(fdes) if A <= v < B or C <= v < D],
            "all flanking FDEs")
    files = {}
    source = {}
    for row in selected:
        a, b, ref = row["start"], row["end"], row["source"]
        path, off = ref["path"], ref["offset"]
        require(fdes[a][0] == b and ref["encoding"] == "binary" and off >= 0 and
                (root/path).resolve().is_relative_to(packets.resolve()), "source geometry")
        if path not in files:
            files[path] = (root/path).read_bytes()
        body = files[path][off:off+b-a]
        require(len(body) == b-a and digest(body) == ref["body_sha256"] == row["target_body_sha256"],
                "source hash")
        source[a] = body
    sysroot = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
    linker = sysroot/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    report = dict(target_sha256=TARGET, records_sha256=RECORDS, tokio_report=TOKIO, native_report=NATIVE,
                  files={k: digest(v) for k, v in sorted(files.items())}, runs=[], combined=[])
    spans = []
    for low, high in ((A, B), (C, D)):
        rows = sorted((a, data) for a, data in source.items() if low <= a < high)
        for alignment in (16, 8):
            image = link(rows, low, high, alignment, linker)
            expected = raw[low-bias:high-bias]
            diff = sum(a != b for a, b in zip(image, expected))+abs(len(image)-len(expected))
            require((diff == 0) == (alignment == 16), "alignment test")
            if alignment == 16:
                spans.append(image)
            report["runs"].append(dict(first=low, stop=high, alignment=alignment, fdes=len(rows),
                                       body_bytes=sum(len(b) for _, b in rows), bytes=len(image),
                                       different=diff, sha256=digest(image)))
            print(hex(low), hex(high), "alignment", alignment, "FDEs", len(rows), "bytes", len(image),
                  "different", diff)
    prefix, suffix = spans
    for low, image in ((C, suffix+native), (B, tokio+suffix+native), (A, prefix+tokio+suffix+native)):
        require(image == raw[low-bias:E-bias], "combined image")
        count = sum(low <= v < E for v in fdes)
        report["combined"].append(dict(first=low, stop=E, bytes=len(image), fdes=count,
                                       different=0, sha256=digest(image)))
        print(hex(low), hex(E), len(image), "equal bytes", count, "FDEs", digest(image))
    return (json.dumps(report, indent=2)+"\n").encode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=HERE.parents[2])
    parser.add_argument("--native-image", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = rebuild(args.repository, args.native_image)
    if args.output:
        args.output.write_bytes(result)
    else:
        require((HERE/"comparison.json").read_bytes() == result, "comparison report")
    print(digest(result), "comparison.json")
