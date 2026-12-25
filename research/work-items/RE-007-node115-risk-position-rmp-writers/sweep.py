"""Source controls for RE-007-node115-risk-position-rmp-writers: undo one disclosed edit of probe/l/src/exch.rs
at a time, rebuild, and print the Position MessagePack encoder lengths (target 1406 and 2034)."""
import shutil, sys, tempfile
from pathlib import Path
import verify
HERE = Path(__file__).resolve().parent
A = "#[serde(skip_serializing_if = \"is_table_20\")] pub M"
EDITS = {
    "M always written (no skip when 20)": (A, "pub M"),
    "CumFunding fields always written": ("rename = \"a\", skip_serializing_if = \"is_default\")", "rename = \"a\")"),
    "Leverage and CumFunding exercised by all::<T>()": ("    // all::<CumFunding>();", "    all::<CumFunding>(); all::<Leverage>(); //"),
}
for label, (old, new) in EDITS.items():
    # The probe manifests use repository-relative paths, so the copy sits next to probe/ and is removed after.
    dest = HERE / "sweep-probe"
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(HERE / "probe", dest)
    try:
        f = dest / "l/src/exch.rs"
        text = f.read_text()
        assert old in text, label
        if "rename" in old:
            for k in "oc":
                text = text.replace("rename = \"%s\", skip_serializing_if = \"is_default\")" % k, "rename = \"%s\")" % k)
        f.write_text(text.replace(old, new, 1))
        sys.stdout.flush()
        found = verify.build("sweep-probe")
        sizes = sorted({len(b) for n, b, _r in found if "exch..Position$GT$9serialize" in n})
        print(f"control {label}: Position encoder lengths {sizes}; 1406 present: {1406 in sizes}, 2034 present: {2034 in sizes}")
    finally:
        shutil.rmtree(dest, ignore_errors=True)
