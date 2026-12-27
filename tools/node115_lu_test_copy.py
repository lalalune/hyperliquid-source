"""Isolated tamper inputs for the three node #115 LU caller verifiers."""

from pathlib import Path
import shutil
import tempfile
def _sorted_paths(paths):
    """Return filesystem enumeration results in deterministic order.

    glob/rglob/iterdir/listdir order is filesystem-dependent, so an
    unsorted scan can visit evidence in a different order on another
    machine and produce differently ordered reports or manifests.
    Sorting keeps the scan reproducible; the set of paths is unchanged.
    """
    return sorted(paths)




def _exact_path(name, value):
    # Only an exact str or the platform Path type spells a path
    # here: a str/Path subclass (or bytes/None/list) must not
    # decide which tree gets copied into the isolated base.
    if type(value) is not str and type(value) is not type(Path()):
        raise ValueError(f"{name} must be an exact str or Path")
    return Path(value)


def _relative_path(name, value):
    path = _exact_path(name, value)
    # packet_rel/verifier_rel name locations inside both the
    # source root and the isolated base. An absolute spelling
    # discards the base in ``base / rel`` and a ``..`` spelling
    # walks out of it, so the copy/mkdir side effects landed
    # outside the isolation (or crashed raw) instead of
    # refusing before anything was created.
    if not path.parts or path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{name} must be a relative path inside the root")
    return path


def packet_copy(root, packet_rel, verifier_rel, tag):
    root = _exact_path("root", root)
    packet_rel = _relative_path("packet_rel", packet_rel)
    verifier_rel = _relative_path("verifier_rel", verifier_rel)
    # tag becomes part of the mkdtemp prefix: a slash/dot
    # spelling escapes the temp directory naming, and a
    # non-str crashed raw in the f-string join.
    if type(tag) is not str or not tag or not all(
            "a" <= char <= "z" or "A" <= char <= "Z"
            or "0" <= char <= "9" or char in "-_" for char in tag):
        raise ValueError("tag must be an exact str of [A-Za-z0-9_-]")
    base = Path(tempfile.mkdtemp(prefix=f"node115-lu-{tag}-"))
    try:
        # The verifier may sit at the top of the tree (parent is
        # the fresh base itself) or nested deeper than one level:
        # a bare mkdir crashed with FileExistsError /
        # FileNotFoundError on those spellings, both of which
        # _relative_path accepts, and copied nothing.
        (base / verifier_rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / verifier_rel, base / verifier_rel)
        packet = root / packet_rel
        shutil.copytree(packet, base / packet_rel)
        # Keep every local overlay seen by prior_corpus.paths, including
        # unregistered records. Only the packet under test is mutated.
        for record in _sorted_paths(packet.parent.glob("*/records.json")):
            if record.parent != packet:
                # The overlay symlink lives inside the isolated
                # base, so a relative root spelling would make
                # its target resolve relative to the symlink's
                # directory in the base -- a dangling link to a
                # sibling packet that is not there. Resolve the
                # sibling packet to an absolute target first, as
                # the hl-node image link below already does.
                (base / packet_rel).with_name(record.parent.name).symlink_to(
                    record.parent.resolve(), target_is_directory=True
                )
        image = Path("artifacts/node/115/hl-node")
        (base / image).parent.mkdir(parents=True)
        (base / image).symlink_to((root / image).resolve(strict=True))
        return base
    except BaseException:
        shutil.rmtree(base)
        raise
