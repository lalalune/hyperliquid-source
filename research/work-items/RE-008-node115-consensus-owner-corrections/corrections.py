"""Earlier registry view of the windows whose owner this packet corrects.

Older packets rebuild their registry rows exactly, with the component and label
they had when those packets were written. undo() gives them that view.
"""
import csv
from pathlib import Path


def undo(registry):
    with (Path(__file__).resolve().parent / "windows.tsv").open() as handle:
        rows = {int(r["start"], 16): r for r in csv.DictReader(handle, delimiter="\t")}
    for window in registry["windows"]:
        row = rows.get(window["start"]) if window["target"] == "node115" else None
        if row and window["component"] == row["new_component"]:
            window["component"] = row["old_component"]
            window["label"] = row["old_label"]
    return registry
