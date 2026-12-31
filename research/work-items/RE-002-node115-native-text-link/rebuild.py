"""Relink native code, the compiler tail, CRT and PLT of node #115 from authenticated source spans."""
import argparse
from collections import Counter
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRT = "1b764df21a242ec7fa77663b2b3eba9921a84f73b1e61075a7a34d3d5189fe97"
REPORT = "d7480c3e9126ed3192c7b20b1900b116914a192dcc9d4c73010d63f823c124e1"
START, TAIL, END = 0x5d0ed60, 0x63f0960, 0x63f1ba0
SUPPLEMENTS = (
    ("blst-portable-link/linked-code.bin", 0x5d20100, 51449,
     "c31144f5f3389c4ace5a09205a0c82c9db434ad0269e51615aa66d3acfc05419"),
    ("keccak-native-link/linked-text.bin", 0x633a000, 1613,
     "67a848a6862bf18c57ae3f6297156b3f6d6a2f5668a05130deafe1804c39b875"),
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, "checksum " + path.name)
    return data


def summary(items):
    return digest(json.dumps(items, separators=(",", ":"), sort_keys=True).encode())


def crt_tail(args, tmp, packets):
    path = packets / "RE-002-node115-crt-plt-source-link"
    checked(path / "rebuild.py", CRT)
    report = json.loads(checked(path / "comparison.json", REPORT))
    output = tmp / "crt.bin"
    subprocess.run([sys.executable, "-B", path / "rebuild.py", "--keyring", args.keyring,
                    "--cache", args.cache, "--output-code", output], check=True)
    data = checked(output, report["concatenated_sha256"])
    tail, = [r for r in report["regions"] if r["region"] == "tail"]
    code = data[tail["offset"]:tail["offset"]+tail["bytes"]]
    require((tail["start"], tail["end"]) == (TAIL, END) and digest(code) == tail["sha256"], "CRT tail")
    return code


def source_spans(root, packets, frames):
    registry = json.loads((root / "research/byte-windows.json").read_bytes())["windows"]
    rows = sorted((r for r in registry if r["target"] == "node115" and r["start"] < TAIL and r["end"] > START),
                  key=lambda r: (r["start"], r["end"], r["id"]))
    # Keep the merged baseline stable when its four embedded BLST helpers are also registered individually.
    packet = PACKET.parent / "RE-002-node115-blst-assembly-tail"
    report = json.loads(checked(packet / "linked-comparison.json",
                                "51728211a03af5a7a747c052635c5d580a76bea0d58074bd10c0f7e32e58f9c7"))
    supplemental = checked(packet / "linked-code.bin", report["code_sha256"])
    new = {r["start"]: r for r in report["records"]}
    for r in rows:
        if r["start"] in new:
            item = new[r["start"]]
            require(r["end"] == item["end"] and r["source"]["body_sha256"] ==
                    r["target_body_sha256"] == item["sha256"], "subsequent BLST registration")
    rows = [r for r in rows if r["start"] not in new]
    require(len(rows) == 12354 and len({r["id"] for r in rows}) == len(rows), "native registry cohort")
    files, projections, intervals = {}, [], {}
    dependency = Counter()
    for r in rows:
        start, end = r["start"], r["end"]
        source = r["source"]
        path = (root / source["path"]).resolve()
        require(path.is_relative_to(packets) and source["encoding"] == "binary" and
                START <= start < end <= TAIL and start not in intervals, "source range")
        if path not in files:
            files[path] = path.read_bytes()
        offset, length = source["offset"], end-start
        require(offset >= 0 and source.get("length", length) == length, "source length")
        data = files[path][offset:offset+length]
        require(len(data) == length and digest(data) == source["body_sha256"] == r["target_body_sha256"],
                "source mismatch " + r["id"])
        intervals[start] = data
        dependency[r["dependency"]] += 1
        projections.append([r["id"], start, end, source["path"], offset, digest(data)])
    total = sum(map(len, intervals.values()))
    ordered = sorted(intervals)
    require(all(a + len(intervals[a]) <= b for a, b in zip(ordered, ordered[1:])), "disjoint source intervals")
    exact_fdes = {v for v, data in intervals.items() if v in frames and frames[v]["end"] == v + len(data)}
    missing = sorted(v for v in frames if START <= v < TAIL and v not in exact_fdes)
    report = dict(rows=len(rows), bytes=total, projection_sha256=summary(projections),
                  dependencies=dict(sorted(dependency.items())), complete_fdes=len(exact_fdes),
                  other_assembly_spans=len(rows)-len(exact_fdes), file_count=len(files),
                  files={str(k.relative_to(root)): digest(v) for k, v in sorted(files.items())})
    extras = []
    for name, va, size, expected in SUPPLEMENTS:
        candidate = (packets / ("RE-002-node115-" + name)).read_bytes()[:size]
        require(len(candidate) == size and digest(candidate) == expected, "source assembly section")
        owned = [v for v, data in intervals.items() if va <= v < va+size]
        covered = 0
        for start in sorted(owned):
            data = intervals.pop(start)
            require(candidate[start-va:start-va+len(data)] == data, "assembly section overlap")
            covered += len(data)
        require(owned and min(owned) == va, "source assembly start")
        intervals[va] = candidate
        extras.append(dict(packet=name, start=va, bytes=size, sha256=expected, corroborated_rows=len(owned),
                           corroborated_bytes=covered, additional_bytes=size-covered))
    require(set(missing) == set(new) and len(new) == 4, "baseline assembly FDEs")
    for va in missing:
        base, = [a["start"] for a in extras if a["start"] <= va < frames[va]["end"] <= a["start"] + a["bytes"]]
        row = new[va]
        size = frames[va]["end"] - va
        body = supplemental[row["offset"]:row["offset"]+size]
        require(len(body) == size and body == intervals[base][va-base:va-base+size] and
                digest(body) == row["sha256"], "separate BLST source proof")
    report["fdes_inside_assembly_without_baseline_rows"] = missing
    return intervals, report, extras


def arrange(intervals, tmp):
    # Keep half-open source window boundaries. Infer the weakest alignment satisfying each next start.
    prefix = START % 64
    data = bytearray(prefix)
    slots = []
    cursor = START
    for start, code in sorted(intervals.items()):
        powers = [a for a in (1, 2, 4, 8, 16, 32, 64) if (cursor + a - 1) // a * a == start]
        require(powers, "alignment cannot explain " + hex(start))
        slots.append((len(data), len(code), powers[0]))
        data.extend(code)
        cursor = start + len(code)
    require(cursor == END, "end of PLT")
    (tmp / "source.bin").write_bytes(data)
    root = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(root) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    changed = next(i for i, s in enumerate(slots) if s[2] > 1)

    def link(control):
        assembly = [f".text\n.globl _start\n_start:\n.zero {prefix}\n"]
        for n, (off, size, alignment) in enumerate(slots):
            if control and n == changed:
                alignment //= 2
            assembly.append(f'.section .text.s{n},"ax",@progbits\n.balign {alignment}\n'
                            f'.incbin "source.bin",{off},{size}\n')
        subprocess.run(["as", "--64", "-no-pad-sections", "-o", "spans.o"], cwd=tmp,
                       text=True, input="".join(assembly), check=True)
        subprocess.run([lld, "-flavor", "gnu", "--threads=2", "--section-start=.text=" + hex(START-prefix),
                        "spans.o", "-o", "layout"], cwd=tmp, check=True)
        probe = ELFFile(io.BytesIO((tmp / "layout").read_bytes())).get_section_by_name(".text")
        require(probe["sh_addr"] == START-prefix, "linker base")
        return probe.data()[prefix:]

    linked, wrong = link(False), link(True)
    require(len(linked) == END-START, "linker size")
    for start, code in intervals.items():
        require(linked[start-START:start-START+len(code)] == code, "source displacement " + hex(start))
    first = sorted(intervals)[changed]
    report = dict(inputs=len(slots), placement_sha256=summary(slots),
                  alignments=dict(sorted(Counter(s[2] for s in slots).items())), prefix_removed=prefix,
                  padding_bytes=len(linked)-len(data)+prefix, changed_section=first, old_alignment=slots[changed][2],
                  control_bytes=len(wrong), control_sha256=digest(wrong))
    return linked, wrong, report


def rebuild(args, tmp):
    root = args.repository.resolve()
    packets = root / "research/work-items"
    tail = crt_tail(args, tmp, packets)
    node = checked(root / "artifacts/node/115/hl-node", TARGET)
    source = packets / "RE-002-node115-zstd-source-link/rebuild.py"
    checked(source, "0d06b22022a5b3fd31fd5d530df41d8a18f8584304d8cf4d98839fb0c457ac58")
    prior = SimpleNamespace(**runpy.run_path(str(source)))
    frames = {r["start"]: r for r in prior.fde_extents(node)[1] if r["section"] == ".text"}
    spans, rows, extras = source_spans(root, packets, frames)
    spans[TAIL] = tail
    linked, wrong, placement = arrange(spans, tmp)
    elf = ELFFile(io.BytesIO(node))
    text, plt = elf.get_section_by_name(".text"), elf.get_section_by_name(".plt")
    start = text["sh_offset"] + START - text["sh_addr"]
    end = plt["sh_offset"] + plt["sh_size"]
    require(plt["sh_addr"] + plt["sh_size"] == END and end - start == END - START, "ELF section geometry")
    target = node[start:end]
    require(linked == target and wrong != target, "complete raw interval or alignment control")
    placement["control_mismatches"] = sum(a != b for a, b in zip(wrong, target)) + abs(len(wrong)-len(target))
    report = dict(target_sha256=TARGET, start=START, end=END, bytes=len(linked), sha256=digest(linked),
                  fdes=sum(START <= v < END for v in frames), registry=rows, assembly_sections=extras,
                  crt_tail=dict(start=TAIL, bytes=len(tail), sha256=digest(tail), comparison_sha256=REPORT),
                  linker=placement)
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode(), linked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=PACKET.parents[2])
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--keyring", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--output-code", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        report, code = rebuild(args, Path(tmp))
    if args.output:
        args.output.write_bytes(report)
    else:
        require(report == (PACKET / "comparison.json").read_bytes(), "comparison changed")
    if args.output_code:
        args.output_code.write_bytes(code)
    print(len(code), "consecutive equal bytes", digest(code))
    print(digest(report), "native comparison.json")


if __name__ == "__main__":
    main()
