"""Isolated tamper inputs for the three node #115 LU caller verifiers."""

from pathlib import Path
import re
import shutil
import tempfile


def _relative_path(value, name):
    # packet_rel/verifier_rel are joined onto both the source root
    # and the isolated copy base. An absolute spelling would make
    # Path discard the base it is joined onto, and a ".." component
    # would walk out of it, so the copy would read from and write
    # to outside the isolation the helper exists to provide. Only
    # plain relative paths below the root are accepted.
    if type(value) is not str or not value:
        raise ValueError("%s must be a relative path string" % name)
    if re.match(r"[A-Za-z]:", value):
        raise ValueError("%s must be a relative path string" % name)
    path = Path(value)
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError("%s must stay below the root: %r" % (name, value))
    return path


def packet_copy(root, packet_rel, verifier_rel, tag):
    packet_rel = _relative_path(packet_rel, "packet_rel")
    verifier_rel = _relative_path(verifier_rel, "verifier_rel")
    # The tag becomes part of the mkdtemp prefix; a separator or
    # ".." spelling in it must not steer the isolated base either.
    if type(tag) is not str or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]*", tag):
        raise ValueError("tag must be a bare name: %r" % (tag,))
    root = Path(root)
    base = Path(tempfile.mkdtemp(prefix=f"node115-lu-{tag}-"))
    try:
        (base / verifier_rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / verifier_rel, base / verifier_rel)
        packet = root / packet_rel
        shutil.copytree(packet, base / packet_rel)
        # Keep every local overlay seen by prior_corpus.paths, including
        # unregistered records. Only the packet under test is mutated.
        for record in packet.parent.glob("*/records.json"):
            if record.parent != packet:
                (base / packet_rel).with_name(record.parent.name).symlink_to(
                    record.parent, target_is_directory=True
                )
        image = Path("artifacts/node/115/hl-node")
        (base / image).parent.mkdir(parents=True)
        (base / image).symlink_to((root / image).resolve(strict=True))
        return base
    except BaseException:
        shutil.rmtree(base)
        raise
