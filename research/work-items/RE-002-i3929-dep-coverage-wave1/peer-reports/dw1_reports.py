"""RE-002 #3929. Authenticate overlapping reader reports of live DW1 functions."""
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-node115-rmp-serde-any-inner-census/reader-overlap"))
from byte_progress import compare
from elf_index import sections
from packet_files import as_registered
from rmp_reader_evidence import ReaderEvidence, TARGET, digest

DECODER = "RE-010-alt-action-deserializers/comparison.json"
ACTIONS = "RE-002-node115-elf-rmp-action-readers/records.json"


class DW1Reports(ReaderEvidence):
    """Only the two pinned reader reports at active, direct DW1 records."""

    def repeats(self, path, raw, doc):
        if path.parent.name + "/" + path.name not in (DECODER, ACTIONS):
            return set()
        return super().repeats(path, raw, doc)

    def originals(self):
        self.mine = {}
        self.image = (self.root / "artifacts/node/115/hl-node").read_bytes()
        if digest(self.image) != TARGET:
            raise ValueError("wrong #115 ELF")
        self.areas = {s["name"]: s for s in sections(self.image)}
        rows = self.record(dict(path=self.base + "census.json", pointer=["records"]))
        self.mine = {(r["start"], r["end"]): (i, r) for i, r in enumerate(rows)}

    def owner(self, key):
        i, row = self.mine[key]
        live, = as_registered([self.active[key]], Path(self.base).name)
        start, end = key
        n = end - start
        target = self.read(".text", start, n)
        path = self.base + "census.json"
        off = row["source_offset"]
        identity = dict(id=row["id"], start=start, end=end, target="node115", component="foundation",
                        dependency="vendored-crates", dependency_identity="vendored-crates:rmp-serde",
                        target_body_sha256=digest(target))
        if (any(live[k] != v or row[k] != v for k, v in identity.items())
                or live["evidence"] != path or off < 0 or row["source_body_len"] != n
                or live["relocations"] != dict(path=path, pointer=["records", i, "relocations"])
                or live["source"] != dict(path=self.base + "bodies.bin", encoding="binary",
                                          offset=off, length=n, body_sha256=row["source_body_sha256"])):
            return None
        body = self.pinned(live["source"]["path"])[off:off+n]
        result = compare(body, target, row["relocations"])
        if (digest(body) != row["source_body_sha256"] or not result["relocation_qualified"]
                or result["raw_equal_bytes"] != row["raw_equal_bytes"]):
            return None
        return row, body, target

    def action_tables(self, start, target, original, fields):
        """Resolve table-symbol and section-relative PC32 expressions independently."""
        if len(original) != len(fields):
            return None
        tables = []
        for a, b in zip(original, fields):
            off = a["offset"]
            if (off, a["width"], a["kind"]) != (b["offset"], 4, b["kind"]):
                return None
            if "table" not in b:
                if a["addend"] != b["addend"]:
                    return None
                continue
            if b["kind"] != 2 or b["addend"] != -4 or not b["table"]:
                return None
            place = start + off
            disp = struct.unpack_from("<i", target, off)[0]
            table = place + disp - b["addend"]
            base = place + disp - a["addend"]
            if base != (tables[0][1] if tables else table):
                return None
            data = self.read(".rodata", table, 4 * len(b["table"]))
            jumps = [table + x - start for x, in struct.iter_unpack("<i", data)]
            if jumps != b["table"] or any(not 0 <= j < len(target) for j in jumps):
                return None
            tables.append((off, table, len(jumps)))
        return tables

    def same(self, name, doc, r, own, body, target):
        pack = self.pinned("research/work-items/" + name.split("/")[0] + "/bodies.bin")
        if name == DECODER:
            src = doc["sources"][r["source"]]
            off = src["source_offset"]
            return (r["basis"] == "literals" and off >= 0
                    and own["source_symbol"].startswith(src["symbol"] + "17h")
                    and src["source_body_sha256"] == digest(body)
                    and pack[off:off+len(body)] == body and src["relocations"] == own["relocations"])
        model = doc["models"][r["model"]]
        off = sum(len(m["body"]) // 2 for m in doc["models"][:r["model"]])
        return (r["own"] is True and r["sha256"] == digest(target)
                and r["raw_equal"] == own["raw_equal_bytes"]
                and r["outside"] == len(body) - 4 * len(model["fields"])
                and bytes.fromhex(model["body"]) == pack[off:off+len(body)] == body
                and bool(self.action_tables(r["start"], target, own["relocations"], model["fields"])))
