"""Project the public request book, then compare with an independent enumeration."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VOTE = ROOT / "src/node115-consensus"
TIME = "2026-12-16T00:12:57"
REASONS = ("CertifiedTwoChain", "CommitTx", "CommitBlock", "VoteTx", "VoteBlock", "Propose")


def digest(data):
    return sha256(data).hexdigest()


def observe(out):
    deps = out / "app"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib",
                    "--manifest-path", VOTE / "Cargo.toml", "--target-dir", deps,
                    "--message-format=short", "-j2"], cwd=ROOT, check=True)
    folder = out / "trace"
    folder.mkdir()
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--error-format=short",
                    HERE / "observe.rs", "-Ldependency="+str(deps / "debug/deps"), "--extern",
                    "node115_consensus="+str(deps / "debug/libnode115_consensus.rlib"),
                    "-o", "request-test"], cwd=folder, check=True)
    subprocess.run([folder / "request-test"], cwd=folder, check=True)
    observations = (folder / "observed.tsv").read_bytes()
    print("request book", len(observations.splitlines()), "reports", len(observations), digest(observations))
    return observations


def key(n):
    return (bytes([n // 2])*31 + bytes([n])).hex()


def cases():
    """Return intended rows directly from the partition, independent of book state."""
    maximum = 2**64-1
    for mask in range(1, 64):
        reasons = [i for i in range(6) if mask & 2**i]
        yield "A", mask, key(mask), str(max(reasons))
        yield "A", maximum-mask, key(mask), "".join(map(str, reasons))
    for pattern in range(256):
        states = [pattern // (4**i) % 4 for i in range(4)]
        pairs = [(w, key(i)) for i, w in enumerate([0, 1, 2**32, maximum]) if states[i] == 1]
        yield "P", 4-states.count(0), states.count(3), listing(pairs)
    yield "P", 129, 0, listing([(maximum-n, key(n)) for n in range(129)])


def listing(pairs):
    return ",".join(f"{word}/{hash_text}" for word, hash_text in pairs) or "-"


def query(word, text):
    return {"after_round": int(word), "until_block_hash": "0x"+text}


def expected(observed):
    model = list(cases())
    golden = "".join("\t".join(map(str, row))+"\n" for row in model).encode()
    if observed != golden:
        raise ValueError("request book differs from partition")
    records = []
    for kind, a, b, text in model:
        if kind == "A":
            row = ["Making request", query(a, b), [REASONS[int(i)] for i in text]]
        else:
            ranges = [] if text == "-" else [query(*q.split("/")) for q in text.split(",")]
            row = ["Pruned rpc request throttle", a, b, ranges]
        records.append(json.dumps([TIME, row], separators=(",", ":"))+"\n")
    return "".join(records).encode()
