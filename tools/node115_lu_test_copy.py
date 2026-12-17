"""Isolated tamper inputs for the three node #115 LU caller verifiers."""

from pathlib import Path
import shutil
import tempfile


def packet_copy(root, packet_rel, verifier_rel, tag):
    root = Path(root)
    base = Path(tempfile.mkdtemp(prefix=f"node115-lu-{tag}-"))
    try:
        (base / verifier_rel).parent.mkdir()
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
