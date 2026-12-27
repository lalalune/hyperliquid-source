"""Follow a registry row that a later packet replaced back to the row a test pins.

A better body may replace a packet's row. The replacement counts only when it
keeps the replaced row as prior_candidate, over the same complete extent, target
body and owner (or the owner from which
RE-001-node115-four-list-owner-moves moved this window), and its own stored body passes the registry comparison: every
byte without a relocation mask, every byte outside it with one.
"""
import contextlib
import csv
import hashlib
import json
import re
import runpy
import sys
import tempfile
from pathlib import Path

NODE = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SAME = ("id", "target", "start", "end", "target_body_sha256", "component", "dependency")


OWNER = ("component", "dependency")
MOVES = Path(__file__).absolute().parents[1] / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"
_before = []
TAGS = Path(__file__).absolute().parents[1] / "research/work-items/RE-001-node115-function-owners/tag-moves.tsv"
_tags = {}
MOVED = TAGS.with_name("moved-windows.tsv")
_moved = {}


def owner_moved(prior, row):
    """Whether that packet, or a recorded owner or tag move, took this window from the owner of `prior` to the owner of `row`."""
    if not _tags:
        with TAGS.open() as table:
            _tags.update({r["window_id"]: r for r in csv.DictReader(table, delimiter="\t")})
    tag = _tags.get(row["id"])
    if (tag and tag["target_body_sha256"] == row["target_body_sha256"] and int(tag["start_va"], 16) == row["start"]
            and (tag["old_component"], tag["old_dependency"]) == (prior.get("component"), prior.get("dependency"))
            and (tag["owner"], None) == (row.get("component"), row.get("dependency"))):
        return True
    if not _moved:
        with MOVED.open() as table:
            for r in csv.DictReader(table, delimiter="\t"):
                _moved.setdefault((r["window_id"], int(r["start_va"], 16)), []).append(r)
    for r in _moved.get((row["id"], row["start"]), ()):
        if ((r["old_component"], r["old_dependency"] or None) == (prior.get("component"), prior.get("dependency"))
                and (r["new_component"], r["new_dependency"] or None) == (row.get("component"), row.get("dependency"))):
            return True
    if not _before:
        _before.append(runpy.run_path(str(MOVES))["before"])
    old, = _before[0]([row])
    return old is not row and all(prior.get(key) == old.get(key) for key in OWNER)


def require(ok, message):
    if not ok:
        raise AssertionError(message)


class ReplacedRows:
    def __init__(self, root, registry):
        self.root, self.pins = Path(root), registry["evidence_sha256"]
        self.files, self.docs, self.node = {}, {}, None
        sys.path.insert(0, str(self.root / "tools"))

    def evidence(self, path):
        if path not in self.files:
            data = (self.root / path).read_bytes()
            require(hashlib.sha256(data).hexdigest() == self.pins.get(path), "unpinned or changed evidence: " + path)
            self.files[path] = data
        return self.files[path]

    def record(self, ref):
        if ref["path"] not in self.docs:
            self.docs[ref["path"]] = json.loads(self.evidence(ref["path"]))
        value = self.docs[ref["path"]]
        for key in ref["pointer"]:
            value = value[key]
        return value

    def chain(self, row, same=SAME):
        """The row, then each row it replaced, newest first. Reads no target bytes.

        `same` names the fields every replacement must keep."""
        seen = set()
        while True:
            key = (row.get('id'), row.get('evidence'), row.get('start'), row.get('end'), row.get('component'), row.get('dependency'), row.get('target_body_sha256'), repr(row.get('source')))
            if key in seen:
                raise AssertionError(row["id"] + ": prior_candidate cycle")
            seen.add(key)
            yield row
            prior = row.get("prior_candidate")
            if prior is None:
                return
            if set(prior) == {"path", "pointer"}:
                prior = self.record(prior)
            # Some packets keep only the fields that changed.
            kept = {k: v for k, v in row.items() if k != "prior_candidate"}
            if prior.get("component", row["component"]) != row["component"]:
                kept.pop("dependency", None)  # the tag belongs to the new owner
            if all(key in prior for key in ("id", "start", "end", "source")):
                kept.pop("relocations", None)  # a complete row without this field equalled the target
            prior = {**kept, **prior}
            moved = owner_moved(prior, row)
            for key in same:
                require(prior.get(key) == row.get(key) or moved and key in OWNER, f"{row['id']}: replaced row has another {key}")
            row = prior

    def compare(self, row):
        """The registry comparison of one row's stored body with node #115."""
        from byte_progress import compare
        from elf_index import sections
        if self.node is None:
            node = (self.root / NODE).read_bytes()
            require(hashlib.sha256(node).hexdigest() == SHA256, "another node binary")
            self.text, = [s for s in sections(node) if s["name"] == ".text"]
            self.node = node
        name, start, end = row["id"], row["start"], row["end"]
        size, at = end - start, start - self.text["address"] + self.text["offset"]
        require(0 <= start - self.text["address"] < end - self.text["address"] <= self.text["size"], name + ": outside .text")
        target = self.node[at:at + size]
        require(hashlib.sha256(target).hexdigest() == row["target_body_sha256"], name + ": another target body or extent")
        source = row["source"]
        data = self.evidence(source["path"])
        if source["encoding"] == "hex":
            data = bytes.fromhex(data.decode("ascii"))
        offset = source.get("offset", 0)
        body = data[offset:offset + source.get("length", size)]
        require(len(body) == size, name + ": source body has another extent")
        require(hashlib.sha256(body).hexdigest() == source["body_sha256"], name + ": another source body")
        ref = row.get("relocations")
        fields = self.record(ref) if ref else []
        if ref and len(ref["pointer"]) == 3 and ref["pointer"][2] == "relocations":
            owner = self.record({**ref, "pointer": ref["pointer"][:2]})
            if isinstance(owner, dict) and "start" in owner and "end" in owner:
                require((owner["start"], owner["end"]) == (start, end),
                        name + ": relocation record of another window")
        result = compare(body, target, [fields] if isinstance(fields, dict) else fields)
        require(result["relocation_qualified"], name + ": body differs from the target")
        return result

    def pinned(self, row, matches, same=SAME):
        """The first row in the chain that matches; every row above it must pass the comparison."""
        for old in self.chain(row, same):
            if matches(old):
                return old
            self.compare(old)
        raise AssertionError(row["id"] + ": the pinned row is neither registered nor kept as a prior candidate")


DEPENDENCY_WAVES = r"RE-002-i1139\d-[a-z-]+-relocations-wave\d+/comparison\.json$"


def unfilled(row, pattern=None):
    """The row as it was before relocation packets filled its fields from node #115, or the row itself.

    A `-relocations-final` or `-relocations-waveN` packet changes nothing but the relocation fields of the registered body and keeps
    the row it replaced, over the same window, target body and owner. The packet's own test recomputes the filled body.
    """
    pattern = pattern or r"(-relocations-(final|wave\d+)/comparison\.json|-relocation-fields/records\.json)$"
    seen = set()
    while re.search(pattern, row.get("evidence", "")) and "prior_candidate" in row:
        key = (row.get('id'), row.get('evidence'), row.get('start'), row.get('end'), row.get('component'), row.get('dependency'), row.get('target_body_sha256'), repr(row.get('source')))
        if key in seen:
            raise AssertionError(row["id"] + ": prior_candidate cycle")
        seen.add(key)
        prior = row["prior_candidate"]
        if set(prior) == {"path", "pointer"}:
            raise AssertionError(row["id"] + ": prior candidate is a pointer unfilled cannot resolve")
        # Some packets keep only the fields that changed, as chain() allows;
        # the rest of the row is the one the relocation packet replaced.
        kept = {k: v for k, v in row.items() if k != "prior_candidate"}
        if prior.get("component", row["component"]) != row["component"]:
            kept.pop("dependency", None)  # the tag belongs to the new owner
        prior = {**kept, **prior}
        moved = owner_moved(prior, row)
        for key in SAME:
            require(prior.get(key) == row.get(key) or moved and key in OWNER, f"{row['id']}: replaced row has another {key}")
        row = prior
    return row


def packet_rows(root, rows, packet, same=SAME):
    """Each row as `packet` registered it. Every later replacement must equal node #115 outside its relocation fields."""
    chain = ReplacedRows(root, json.loads((Path(root) / "research/byte-windows.json").read_bytes()))
    prefix = f"research/work-items/{packet}/"
    return [chain.pinned(row, lambda old: old["evidence"].startswith(prefix), same) for row in rows]


def placed_rows(root, rows, packet, same=SAME):
    """Each row as it was while its stored body was `packet`'s placed.bin; the same check as packet_rows.

    A packet that only fills operands of an earlier body leaves `evidence` with the packet that compiled it."""
    chain = ReplacedRows(root, json.loads((Path(root) / "research/byte-windows.json").read_bytes()))
    path = f"research/work-items/{packet}/placed.bin"
    return [chain.pinned(row, lambda old: old["source"]["path"] == path, same) for row in rows]


FILLED = r"-relocation-fields(-w\d+)?/records\.json$"


@contextlib.contextmanager
def earlier_registry(root, packet, priors=None):
    """The path of a temporary registry without the improvements made after `packet`, for a rebuild that starts from registered rows.

    A window that `packet` registered has that row again. One in `priors` ({id: (evidence path, component)}) has the row with that
    evidence, under that owner if a recorded owner move took it away since. Of the others, only the ones whose operands a
    relocation-fields packet filled later are taken back, to the row it filled. Every row passed over must equal node #115
    outside its relocation fields."""
    sys.path.insert(0, str(Path(root) / "tools"))
    from byte_progress import load_registry
    from packet_files import replaced
    registry = load_registry(Path(root))
    chain = ReplacedRows(root, registry)
    own, priors, rows = f"research/work-items/{packet}/", priors or {}, []
    for live in registry["windows"]:
        history = [live]
        while (older := replaced(history[-1])) is not None:
            history.append(older)
        if live["id"] in priors:
            evidence, owner = priors[live["id"]]
            at = next(i for i, row in enumerate(history) if row["evidence"] == evidence)
            if history[at]["component"] != owner:
                before = {**history[at], "component": owner}
                require(owner_moved(before, history[at]), live["id"] + ": owner changed without a recorded move")
                history[at] = before
        else:
            at = next((i for i, row in enumerate(history) if row["evidence"].startswith(own)), None)
            if at is None:
                at = next((i for i, row in enumerate(history) if not re.search(FILLED, row["evidence"])), 0)
        for row in history[:at]:
            chain.compare(row)
        rows.append(history[at])
    folder = Path(root) / "work"
    folder.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder) as temporary:
        path = Path(temporary) / "registry.json"
        path.write_text(json.dumps({**registry, "windows": rows}, separators=(",", ":")))
        yield path
