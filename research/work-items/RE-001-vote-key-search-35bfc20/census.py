"""RE-001 #3906: the B-tree key search of the validator vote map. census.py [DIR DIR [--write]]

Without build directories the stored bodies are compared with the node again."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE))
import objcheck  # noqa: E402

WINDOW_PREFIX = "node115-vote-key-search-"
SPECS = [dict(start=0x35bfc20, find="14find_key_index", id=WINDOW_PREFIX+"35bfc20",
              label="alloc (rustc 1.95.0) btree NodeRef::find_key_index, key ValidatorL1VoteAction with its derived "
                    "Ord inlined, 128-byte value (0x35bfc20)",
              component="foundation", dependency="rust-alloc", source_kind="Rust 1.95.0 sysroot alloc, typed key")]
SHARDS = {("foundation", "rust-alloc"): "research/byte-windows/dep-rust-alloc-02.json"}


def build_delta(records, bodies_sha, census_sha):
    return objcheck.delta(HERE, SPECS, records, bodies_sha, census_sha)


def extra(checker):
    """The layout facts that the search shows, read from the node."""
    target = checker.target
    body = target.body(0x35bfc20)
    assert bytes.fromhex("4c8db780050000") in body and bytes.fromhex("0fb7871a0d0000") in body
    assert bytes.fromhex("4869c0b0000000") in body
    calls = []
    for site in (0x3cc8947, 0x3cc8973):
        code = target.read(site, 5)
        assert code[0] == 0xe8 and site+5+int.from_bytes(code[1:], "little", signed=True) == 0x35bfc20
        calls.append(site)
    return dict(callers=calls, keys_offset=0x580, key_size=0xb0, length_offset=0xd1a)


def control(build):
    """Without a second user of `OutcomeSettlement::cmp` the comparison is inlined."""
    assert objcheck.sizes(build/"control/release/deps", "14find_key_index") == [3468]
    return "control without a second user of OutcomeSettlement::cmp: 3468 bytes, no match"


if __name__ == "__main__":
    objcheck.main(HERE, SPECS, SHARDS, "main/release/deps", extra, control)
