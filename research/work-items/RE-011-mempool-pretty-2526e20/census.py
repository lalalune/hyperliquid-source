"""RE-011 #3918: the pretty JSON sequence of the HyperEVM mempool map. census.py [DIR DIR [--write]] | --register

Without build directories the stored bodies are compared with the node again."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE))
import objcheck  # noqa: E402

FIND = r"10serde_json.*collect_seqINt.*14mempool_pretty4Iter"
WINDOW_PREFIX = "node115-mempool-pretty-"
STARTS = (0x2526e20, 0x462e6d0, 0x5051e60)
SPECS = [dict(start=a, find=FIND, id=f"{WINDOW_PREFIX}{a:x}",
              label="serde_json (1.0.154) pretty Serializer::collect_seq over the EvmMempool map: address to a vector "
                    f"of (NaiveDateTime, signed transaction written through its wire form) ({a:#x})",
              component="evm", dependency="vendored-crates",
              source_kind="serde_json 1.0.154 and serde 1.0.228, typed rows") for a in STARTS]
SHARDS = {("evm", "vendored-crates"): "research/byte-windows/dep-vendored-crates-06.json"}


def build_delta(records, bodies_sha, census_sha):
    return objcheck.delta(HERE, SPECS, records, bodies_sha, census_sha)


def extra(checker):
    """Layout facts of the three copies, read from the node."""
    target, copies = checker.target, []
    facts = dict(row_stride=("4869c060010000", "imul rax, rax, 0x160"),
                 wire_slot=("4c8d7c2470", "lea r15, [rsp+0x70]"),
                 clone_slot=("4c8db424a0010000", "lea r14, [rsp+0x1a0]"),
                 row_step=("480560010000", "add rax, 0x160"))
    for start in STARTS:
        body = target.body(start)
        for name, (code, _) in facts.items():
            assert bytes.fromhex(code) in body, name
        copies.append(start)
    return dict(copies=copies, facts={name: text for name, (_, text) in facts.items()})


def control(build):
    """Without the MessagePack user of the same record the clone and `next` are inlined."""
    assert objcheck.sizes(build/"control/release/deps", FIND) == [3961]
    return "control without the MessagePack user: 3961 bytes, no match"


if __name__ == "__main__":
    objcheck.main(HERE, SPECS, SHARDS, "main/release/deps", extra, control)
