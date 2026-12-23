"""Bind historical and current channel source without conflating the two send implementations."""
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parents[2]
pinned = b"553ed5bd53ff40185d0e4e91bdd42fa242db8265c119a339e37d2b4e3f1e4b30"


def check(data):
    if sha256(data).hexdigest().encode() != pinned:
        raise ValueError("channel version")


def paths(text):
    return set(line.split(b"  ", 1)[1] for line in text.splitlines() if line)


def main():
    if sha256((root / "artifacts/node/115/hl-node").read_bytes()).hexdigest() != (
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise ValueError("node digest")
    old = (here / "channel-before-send.rs").read_bytes()
    check(old)
    new = (root / "src/net-utils/src/channel.rs").read_bytes()
    boundary = b"impl<T> Receiver<T> {"
    prefix = b"/// Result layout shared by the delayed workers"
    sender = b"impl<T> Sender<T> {"
    if old.split(sender)[0] != new.split(prefix)[0]:
        raise ValueError("channel prefix")
    if new.count(boundary) != 1 or old.count(boundary) != 1:
        raise ValueError("receiver boundary")
    check(old[:old.index(boundary)] + new[new.index(boundary):])
    for name in ("RE-012-node115-channels", "RE-012-i3911-b-blocking-recv", "RE-012-i3911-b-forward"):
        source = (here / (name + ".original.txt")).read_bytes()
        entry = pinned + b"  ../../../src/net-utils/src/channel.rs"
        updated = pinned + b"  ../RE-012-i3911-channel-send-history/channel-before-send.rs"
        current = (here.parent / name / "MANIFEST.sha256").read_bytes()
        if source.count(entry) != 1 or entry in current or current.count(updated) != 1:
            raise ValueError(name)
        if paths(source.replace(entry, updated)) - paths(current):
            raise ValueError(name + " dropped an originally pinned path")
    for altered in (new, old[:-1], old.replace(b"blocking_recv", b"replaced_recv", 1)):
        try:
            check(altered)
        except ValueError:
            continue
        raise AssertionError("accepted nonhistorical source")
    print("three original source hashes verified, receiver identical, three substitutions rejected, three manifests bound to the historical file")


if __name__ == "__main__":
    main()
