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
        while row and isinstance(window, dict) and window.get("component") == row["new_component"]:
            window["component"] = row["old_component"]
            window["label"] = row["old_label"]
            if not window.get("evidence", "").endswith("-relocations-final/comparison.json"):
                break
            window = window.get("prior_candidate")  # a filled row holds the row it filled, with the same owner
    return registry
