"""Earlier registry view of the windows whose owner this packet corrects.

Older packets and tests select windows by component and label. restore() and undo() give them the view they were written for.
"""
import csv
from pathlib import Path

TABLE = Path(__file__).resolve().parent / "windows.tsv"


def restore(windows):
    """The same windows in the same order, with the moved ones under their old component and label."""
    with TABLE.open() as handle:
        rows = dict((r["window_id"], r) for r in csv.DictReader(handle, delimiter="\t"))
    out = []
    for window in windows:
        row = rows.get(window["id"])
        if row and window["component"] == row["new_component"]:
            window = dict(window, component=row["old_component"], label=row["old_label"])
        out.append(window)
    return out


def undo(registry):
    return dict(registry, windows=restore(registry["windows"]))
