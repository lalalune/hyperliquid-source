"""Connect the #115 holdings functions to the independent netting implementation."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
NETTING = HERE.parent / "RE-007-risk-netting-115"
sys.path.append(str(NETTING))
from create import create, once


def debit(root):
    src = create(root)
    model = root / "assets.rs"
    text = model.read_text(encoding="utf-8")
    # Preserve a full-width tag, including in the rejected-state fixture.
    text = text[:text.index("pub enum Leverage")] + """#[repr(C)]
pub struct Leverage {
    pub mode: u32,
    pub divisor: u32,
    pub raw_usd: i64,
}
""" + text[text.index("pub use perp_margin_table_"):]
    text = once(text, "Leverage::Cross(max_lev)", "Leverage { mode: 0, divisor: max_lev, raw_usd: 0 }")
    text = once(text, "Leverage::Isolated {", "Leverage { mode: 1,")
    model.write_text(once(text, "leverage: max_lev,", "divisor: max_lev,"), encoding="utf-8")
    text = once(src.read_text(encoding="utf-8"), '#[path = "transition.rs"]\nmod update;', "")
    text = text[:text.index("        match self.leverage")] + """        self.leverage.divisor
    }
}
""" + text[text.index("#[repr(C)]\npub struct Book"):]
    start = text.index("// Snapshot the preexisting")
    text = text[:start] + (HERE / "debit.rs").read_text(encoding="utf-8") + text[text.index("#[cfg(not(replay))]"):]
    src.write_text(text, encoding="utf-8")
    return src


def combine(root, minimal=False):
    src = create(root)
    for name in ["pair.rs", "size.rs"]:
        (root / name).write_bytes((HERE / name).read_bytes())
    # Generate the same #[track_caller] coordinates as the single pair probe.
    arithmetic = root / "arithmetic"
    arithmetic.mkdir()
    lines = {
        "impl_ntl.rs": {26: "sum!(value_sum, u64, u64::saturating_add);"},
        "impl_sz.rs": {9: "sum!(gross_sum, u64, u64::saturating_add);"},
        "mod.rs": {832: "sum!(net_sum, i64, clamp_signed);", 834: "sum!(adjust_sum, i64, clamp_signed);"},
    }
    for name, entries in lines.items():
        rows = [entries.get(n, "") for n in range(1, max(entries)+1)]
        (arithmetic / name).write_text("\n".join(rows) + "\n", encoding="utf-8")
    text = src.read_text(encoding="utf-8")
    if minimal:
        text = 'mod map;\nuse map::L1Map;\n' + text[text.index("#[cfg(not(replay))]"):]
    src.write_text(text + "\n" + (HERE / "combine.rs").read_text(encoding="utf-8"), encoding="utf-8")
    return src
