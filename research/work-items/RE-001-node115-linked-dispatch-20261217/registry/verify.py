"""Check 23 unmasked Linux #115 comparisons and the superseded measurements."""
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(blob):
    return sha256(blob).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 · Which placements extend #115 coverage?', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Compare with registry revision `bd75a0ffd4b172f028afa2cc44395c2ab870f914`.', 'All addresses in [windows.tsv](windows.tsv) are half-open ELF VA ranges.', 'The excerpt column names the compiler output. The offset is measured in', 'bytes after hex decoding when applicable. The evidence column points to', 'the originating packet for object builds, negative findings, chosen', 'bindings and replay commands.', '', '## Evidence', '', 'Change types: non-ui', '', 'Proof of change: All 23 complete bodies in [the replay](offline.log)', 'match without masks at their specified addresses. Of 11,889 placed bytes,', '7,670 are first-party, 2,344 are rust-alloc, 696 are rust-core and', '1,179 are rust-std. First-party credit follows the existing attributions', 'and the wrapper evidence in [the parent](../README.md).', '', '| Effect | Bodies | Compared bytes added | Raw-equal bytes added |', '| --- | ---: | ---: | ---: |', '| Referral wrappers | 4 | 708 | 708 |', '| Shared filtered vector collectors | 2 | 738 | 738 |', '| Prior comparisons with placed operands | 17 | 0 | 932 |', '| Total | 23 | 1,446 | 2,378 |', '', 'Prior sources, displacements, evidence and any older candidates remain', 'under `prior_candidate`. The placement selection covers central and', 'multisig dispatch, EVM routing, two RPC writers, the TCP connector and', 'cleanup bodies, peer queue operations and hard-link path adapters.', 'The code totals exclude jump tables, associated data and helper code', 'outside the listed functions. This is conditional on the measured ELF', 'layout. No module or delivery gate changes.', '', '## Reproduce', '', 'From this registration revision, with Python 3.12.14 and the authenticated', 'file, run the following offline checks. The first verifier also checks', 'the underlying seven placements. The second checks the comparison', 'registry, target and source digests, FDE extents, historical differences', 'and non-overlap. The repository catalogue independently checks the full', 'registry. The target never executes.', '', '```sh', 'set -eu', 'p=research/work-items/RE-001-node115-linked-dispatch-20261217', 'python3 -B "$p/compare.py" | cmp - "$p/offline.log"', 'python3 -B "$p/registry/verify.py" | cmp - "$p/registry/offline.log"', '(cd "$p/registry" && shasum -a 256 -c MANIFEST.sha256)', 'make verify catalogue-check', '```', '', 'Test results: All 11,889 individual one-bit changes fail comparison.', 'The next question is whether the callers and helper data can be', 'predicted independently of the layout used for these placements.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    image = load_image()
    require(digest(image.blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
            "node #115 digest")
    doc = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    pins = doc["evidence_sha256"]
    windows = {w["start"]: w for w in doc["windows"] if w["target"] == "node115"}
    extent = set()
    totals = Counter()
    controls = 0
    delta = 0

    def pinned(path):
        raw = (ROOT / path).read_bytes()
        require(digest(raw) == pins[path], "changed evidence " + path)
        return raw

    def source_bytes(source, size):
        data = pinned(source["path"])
        if source["encoding"] == "hex":
            data = bytes.fromhex(data.decode("ascii"))
        else:
            require(source["encoding"] == "binary", "unknown encoding")
        offset = source.get("offset", 0)
        data = data[offset:offset+source.get("length", size)]
        require(len(data) == size and digest(data) == source["body_sha256"], "source extent or digest")
        return data

    with (HERE / "windows.tsv").open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            a, end = int(row["va"], 16), int(row["end"], 16)
            size = end-a
            require(size == int(row["placed_raw_equal"]), "truncated row")
            require(not extent.intersection(range(a, end)), "duplicate extent")
            extent.update(range(a, end))
            require(image.exact_fde(a) == (a, end), "unwind extent")
            off = image.offset(a)
            target = image.blob[off:off+size]
            reg = windows[a]
            require((reg["component"], reg.get("dependency", "first-party"), reg["end"]) ==
                    (row["component"], row["attribution"], end), "attribution or range")
            require(reg["target_body_sha256"] == row["sha256"] == digest(target), "target digest")
            require(reg["relocations"] is None, "mask remains")
            require(reg["source"]["offset"] == int(row["offset"])
                    and reg["source"]["path"] == row["excerpt"]
                    and reg["evidence"] == row["evidence"], "excerpt selection")
            pinned(reg["evidence"])
            data = source_bytes(reg["source"], size)
            require(data == target, "placed body differs")
            totals[row["attribution"]] += size
            if row["previous_raw_equal"] == "new":
                delta += size
                totals["new bodies"] += 1
                totals["new bytes"] += size
            else:
                prior = reg["prior_candidate"]
                require(prior["relocations"] is not None, "lost prior mask")
                pinned(prior["evidence"])
                prior_data = source_bytes(prior["source"], size)
                before = sum(u == v for u, v in zip(prior_data, target, strict=True))
                require(before == int(row["previous_raw_equal"]) < size, "prior comparison changed")
                delta += size - before
                totals["upgraded bodies"] += 1
            damaged = bytearray(data)
            for i in range(size):
                damaged[i] ^= 1
                require(damaged != target, "corruption accepted")
                damaged[i] ^= 1
                controls += 1
            print(hex(a), hex(end), row["attribution"], row["previous_raw_equal"], size, digest(data))

    print("attribution and changes", sorted(totals.items()))
    print("raw gain", delta, "bytes", len(extent), "corruptions rejected", controls)
    require(len(extent) == controls == 11889 and totals["first-party"] == 7670, "total extent")
    require(totals["new bodies"] == 6 and totals["upgraded bodies"] == 17 and delta == 2378,
            "unexpected comparison change")


if __name__ == "__main__":
    main()
