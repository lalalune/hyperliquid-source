"""Register just the generic serde_core pair. The five first-party writers already have windows."""
import json
from pathlib import Path
import sys

from check import BODY, DOC, N, PAIR, compare, require, sha, uc
from vaults_registry_i3925 import load, upsert_windows

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')


def register(write):
    root = Path(__file__).resolve().parents[3]
    docs, code = (str(path.relative_to(root)) for path in (DOC, BODY))
    doc = json.loads(DOC.read_bytes())
    require(doc == compare(uc.load_target(), doc["first"], doc["control"]), "comparison")
    require(sha(BODY.read_bytes()) == doc["source_sha256"], "pair bytes")
    row = dict(id="node115-tracker-pair-41c25b0", component="foundation", dependency="vendored-crates",
               target="node115", start=PAIR, end=PAIR+N, target_body_sha256=doc["node_sha256"],
               label="serde_core borrowed pair serializer for a 32-byte key and vote ValueState",
               evidence=docs, source_kind="Rust 1.95.0 ThinLTO serde_core 1.0.229 with rmp-serde 1.3.0",
               source=dict(path=code, encoding="binary", length=N, offset=0, body_sha256=doc["source_sha256"]),
               boundary_basis="Complete #115 FDE, matching CFI and LSDA, six sequence calls and equal Rust symbol",
               relocations=dict(path=docs, pointer=["relocations"]))
    pins = {docs: sha(DOC.read_bytes()), code: sha(BODY.read_bytes())}
    reg = load()
    hits = [w for w in reg["windows"] if w["target"] == "node115" and w["start"] < PAIR+N and PAIR < w["end"]]
    require(hits == [row] or (write and not hits), "overlap or missing pair")
    if write:
        upsert_windows([row], shard="research/byte-windows/dep-vendored-crates-05.json", evidence=pins)
    else:
        require(pins.items() <= reg["evidence_sha256"].items(), "registry digests")


if __name__ == "__main__":
    check_manifest()
    register(sys.argv[1:] == ["--write"])
