"""Replay the #3912 Rule H decisions against static #115 bytes and two pinned Git trees."""
import argparse
from collections import Counter
from functools import cache
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone

sys.path.insert(0, str(Path.cwd() / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
ISSUE = "e5abd0a601324a5734d58d7cc2b9580b6298b70d"
BASE = "979e2fa219541d989738686f494d3d5c00d0d557"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKETS = ("direct-action-serializers", "direct-action-decoders-wave2",
           "action-serializers-rmp0814", "action-traits-clone-debug")
SHARDS = ("dep-vendored-crates-06", "exact-copies-differing-callees", "exact-copies",
          "fp-abci", "fp-action-wire")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def read(rev, path):
    return subprocess.check_output(["git", "show", rev + ":" + path])


@cache
def document(path):
    return json.loads(read(BASE, path))


@cache
def binary(path):
    return read(BASE, path)


def read_source(source, size):
    offset = source["offset"]
    require(source.get("length", size) == size and source["encoding"] == "binary", "source extent")
    body = binary(source["path"])[offset:offset + size]
    require(len(body) == size and sha(body) == source["body_sha256"], "source digest")
    return body


class Node:
    def __init__(self):
        self.blob = Path("artifacts/node/115/hl-node").read_bytes()
        require(sha(self.blob) == SHA, "node identity")
        table = {s["name"]: s for s in sections(self.blob)}
        text = table[".text"]
        self.lo = text["address"]
        self.hi = self.lo + text["size"]
        self.bias = self.lo - text["offset"]
        self.size = {r["start"]: r["end"] - r["start"] for r in eh_frame_records(self.blob)[1]
                     if self.lo <= r["start"] < r["end"] <= self.hi}
        rela = table[".rela.dyn"]
        rows = struct.iter_unpack("<QQq", self.blob[rela["offset"]:rela["offset"] + rela["size"]])
        self.slots = {at: value for at, info, value in rows if info & 0xffffffff == 8}
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True

    def body(self, start):
        pos = start - self.bias
        return self.blob[pos:pos + self.size[start]]

    @cache
    def fields(self, start):
        """Rel32 branches and RIP displacements by field offset, with next IP and raw bytes."""
        body = self.body(start)
        out = {}
        end = start
        for ins in self.cs.disasm(body, start):
            end = ins.address + ins.size
            if ins.size == 5 and ins.bytes[0] in (0xe8, 0xe9):
                offset = 1
            elif ins.size == 6 and ins.bytes[0] == 0x0f and 0x80 <= ins.bytes[1] <= 0x8f:
                offset = 2
            elif ins.disp_size == 4 and ins.modrm & 0xc7 == 5:
                offset = ins.disp_offset
            else:
                continue
            key = ins.address - start + offset
            out[key] = (end + struct.unpack_from("<i", body, key)[0], ins.bytes.hex())
        require(end == start + len(body), f"incomplete decode {start:#x}")
        return out

    def dest(self, start, off):
        require(off in self.fields(start), f"missing operand {start:#x}+{off}")
        target, _ = self.fields(start)[off]
        return self.slots.get(target, target)

    @cache
    def normalized(self, start):
        body = bytearray(self.body(start))
        for off in self.fields(start):
            if self.fields(start)[off][1].startswith("0f8"):
                continue  # Historical callee mask leaves conditional branches intact.
            body[off:off + 4] = bytes(4)
        return bytes(body)

    def site(self, left, right, off):
        a, b = self.dest(left, off), self.dest(right, off)
        la, lb = self.size.get(a), self.size.get(b)
        if a == b:
            return None
        require(la and lb, f"missing callee FDE at {a:#x} or {b:#x}")
        diff = None
        if la != lb:
            verdict = "extent"
        elif self.body(a) == self.body(b):
            verdict = "same-bytes"
        elif self.normalized(a) == self.normalized(b):
            verdict = "displacements"
        else:
            verdict = "code"
            pos = next(i for i, (x, y) in enumerate(zip(self.normalized(a), self.normalized(b))) if x != y)
            diff = [pos, self.body(a)[pos:pos + 8].hex(), self.body(b)[pos:pos + 8].hex()]
        return [off, verdict, hex(a), la, hex(b), lb, self.fields(left)[off][1],
                self.fields(right)[off][1], diff]


def compare(target, source, fields):
    require(len(target) == len(source), "body length")
    offsets = [f["offset"] for f in fields]
    require(all(f.get("width", 4) == 4 and 0 <= f["offset"] <= len(target) - 4 for f in fields),
            "invalid field")
    masked = {i for o in offsets for i in range(o, o + 4)}
    require(len(masked) == 4 * len(fields), "overlapping fields")
    bad = {i for i, (x, y) in enumerate(zip(target, source)) if x != y}
    require(bad <= masked, "outside mask")
    return len(target) - len(bad)


def historical(node):
    # Read only the generated table of registered VA ranges from the issue snapshot.
    registered = {int(v, 16) for v in re.findall(rb"\| `(0x[0-9a-f]+)\.\.", read(ISSUE, "docs/PROGRESS.md"))}
    rows = []
    for packet in PACKETS:
        path = "research/work-items/RE-010-i3912-" + packet + "/"
        data = json.loads(read(ISSUE, path + "records.json"))
        require(data["target_sha256"] == SHA, "packet target")
        for w in data["rule_h_withheld"]:
            at = int(w["start"], 16)
            if at in registered:
                continue
            size = node.size[at]
            require(size == w["bytes"] == int(w["end"], 16) - at, "wrong FDE")
            # The original search ranks zero-mismatch nonempty callee signatures first.
            candidates = [(i, s) for i, s in enumerate(data["sources"])
                          if s["symbol"] == w["symbol"] and s["bytes"] == size
                          and all(node.size.get(node.dest(at, off)) == n for off, n in s["callee_sig"])]
            verified = [(i, s) for i, s in candidates if s["callee_sig"]]
            (idx, src), = verified or candidates
            first = min(r["start"] for r in data["records"] if r["source"] == idx)
            require(first < at and node.size[first] == size, "canonical")
            code = read_source(dict(src, path=path + "bodies.bin", encoding="binary"), size)
            fields = src["relocations"]
            require(all(f["offset"] in node.fields(at) for f in fields), "invalid historical mask")
            compare(node.body(first), code, fields)
            raw = compare(node.body(at), code, fields)
            offsets = [f["offset"] for f, ref in zip(fields, src["refers"], strict=True)
                       if ref[0] == "symbol"]
            changes = [site for off in offsets if (site := node.site(first, at, off))]
            failures = {s[1] for s in changes} & {"extent", "code"}
            require(failures, f"no failure {at:#x}")
            rows.append(dict(packet=packet, source=idx, start=hex(at), size=size, original=hex(first),
                             raw=raw, symbols=len(offsets), changes=changes,
                             reason="extent" if "extent" in failures else "code"))
    return rows


def replacements(node, entries):
    starts = {int(r["start"], 16) for r in entries}
    windows = {}
    for shard in SHARDS:
        for w in json.loads(read(BASE, "research/byte-windows/" + shard + ".json"))["windows"]:
            at = w["start"]
            if at not in starts:
                continue
            require(at not in windows and w["target"] == "node115", "duplicate or wrong target")
            body = node.body(at)
            require(sha(body) == w["target_body_sha256"] and at + len(body) == w["end"], "target body")
            rel = w["relocations"]
            record = document(rel["path"])
            for part in rel["pointer"][:-1]:
                record = record[part]
            fields = record[rel["pointer"][-1]]
            registered = read_source(w["source"], len(body))
            raw = compare(body, registered, fields)
            require(all(f["offset"] in node.fields(at) for f in fields), "invalid registered mask")
            compiled = read_source(record.get("compiled_source", w["source"]), len(body))
            pre = compare(body, compiled, fields)
            filled = record.get("filled_fields", [])
            require(all(i == j or any(o <= off < o + 4 for o in filled)
                        for off, (i, j) in enumerate(zip(registered, compiled))), "undeclared placement")
            row = dict(id=w["id"], shard=shard, size=len(body), raw=raw, compiled_raw=pre,
                       fields=len(fields), filled=len(filled), component=w["component"],
                       dependency=w.get("dependency"), target_sha256=sha(body), compiled_sha256=sha(compiled))
            if "twin_start" in record:
                twin = record["twin_start"]
                row["twin"] = hex(twin)
                compare(node.body(twin), compiled, fields)
                # Check the currently selected twin, independently of the historical pairing.
                calls = [f["offset"] for f in fields if f.get("kind", f.get("type")) in (4, 9)]
                changes = [s for off in calls if (s := node.site(twin, at, off))]
                row.update(symbol_fields=len(calls), changes=changes)
                if any(c[1] in {"extent", "code"} for c in changes):
                    row["decision"] = "different-callee"
                elif at == 0x5431bd0:
                    # The BTreeSet Debug pair only diverges in its grandchild.
                    a, b = node.dest(twin, 134), node.dest(at, 134)
                    require((a, b) == (0x50ede10, 0x50ee060), "nested call")
                    nested = node.site(a, b, 76)
                    require(nested and nested[1] == "extent", "missing nested mismatch")
                    row.update(decision="different-grandchild", nested=nested)
                else:
                    require(shard == "exact-copies", "unresolved differing twin")
                    row["decision"] = "alternate-twin"
            else:
                row["decision"] = "separate-source"
            windows[at] = row
    require(set(windows) == starts, "missing window")
    return {hex(a): windows[a] for a in sorted(windows)}


def controls(node):
    original, copy, field = 0x2616310, 0x261ac50, 460
    body = node.body(copy)
    require(node.site(original, copy, field)[1:6] == ["extent", "0x2553cc0", 1607,
                                                      "0x2559c60", 1723], "extent sentinel")
    require(node.site(0x2d57470, 0x3c6e7c0, 206)[1] == "code", "same length sentinel")
    require(node.site(copy, copy, field) is None, "same address control")
    mutations = [(body[:-1], [], "body length"), (bytes([body[0] ^ 1]) + body[1:], [], "outside mask"),
                 (body, [{"offset": len(body) - 3}], "invalid field"),
                 (body, [{"offset": field}, {"offset": field + 3}], "overlapping fields")]
    for source, mask, expected in mutations:
        try:
            compare(body, source, mask)
        except ValueError as e:
            require(str(e) == expected, "wrong rejection")
        else:
            raise ValueError(f"accepted {expected}")
    moved = bytearray(body)
    moved[field] ^= 1
    require(compare(body, moved, [{"offset": field}]) == len(body) - 1, "masked operand")
    require(node.dest(copy, field) != copy + field + 4 + struct.unpack_from("<i", moved, field)[0],
            "undetected operand corruption")
    print("controls OK: extent, same-length code, same address, shortened body, opcode flip, "
          "out-of-bounds field, overlap, masked displacement changes destination")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(HERE.name, "node115", SHA, "baseline", BASE)
    node = Node()
    controls(node)
    entries = historical(node)
    windows = replacements(node, entries)
    require((len(entries), sum(x["size"] for x in entries)) == (119, 60699), "issue population")
    require((len(windows), sum(x["size"] for x in windows.values())) == (109, 55315), "unique population")
    for name in PACKETS:
        rows = [x for x in entries if x["packet"] == name]
        print(name, len(rows), sum(x["size"] for x in rows), dict(Counter(x["reason"] for x in rows)))
    print("original candidate bytes", sum(x["raw"] for x in entries), "/ 60699",
          "symbol sites", sum(x["symbols"] for x in entries),
          "changes", dict(Counter(c[1] for x in entries for c in x["changes"])))
    for decision in sorted({w["decision"] for w in windows.values()}):
        rows = [w for w in windows.values() if w["decision"] == decision]
        print(decision, len(rows), sum(x["size"] for x in rows), "bytes")
    for segment in ("all", "action-wire"):
        selected = [x for x in windows.values() if segment == "all" or x["component"] == segment]
        print(segment, len(selected), dict(Counter(x["decision"] for x in selected)),
              {field: sum(x[field] for x in selected) for field in ("size", "raw", "compiled_raw", "fields", "filled")},
              "raw windows", sum(x["raw"] == x["size"] for x in selected), "non-field differences 0")
    result = dict(target_sha256=SHA, issue_revision=ISSUE, baseline=BASE, withheld=entries, registered=windows)
    blob = (json.dumps(result, separators=(",", ":"), sort_keys=True) + "\n").encode()
    path = HERE / "decisions.json"
    if args.write:
        path.write_bytes(blob)
    require(path.read_bytes() == blob, "decision drift")
    print("decisions.json verified", sha(blob))


if __name__ == "__main__":
    main()
