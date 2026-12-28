"""Assemble the #115 writeback using the repository's MIT sources, without editing them."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
PRIOR = HERE.parent / "RE-007-risk-netting-update"
MAP = Path("src/node115-base/src/l1_map.rs")
sys.path.insert(0, str(PRIOR))

from compare import need
from resolve import source as resolved
from typed import ALLOC


def once(s, needle, replacement):
    need(s.count(needle) == 1, "source anchor " + needle)
    return s.replace(needle, replacement)


def map_source():
    """Use the same checked deque access before and after a vacant insertion."""
    text = MAP.read_text(encoding="utf-8")
    for name in ("into_mut", "insert", "insert_entry"):
        decl = f"    pub fn {name}(self"
        text = once(text, "    #[inline(always)]\n" + decl, decl)
    text = once(text, '&mut map.get_mut(idx).expect("Out of bounds access").1', 'small_mut(map, idx)')
    return text + """
pub fn small_mut<K, V>(rows: &mut VecDeque<(K, V)>, idx: usize) -> &mut V {
    &mut rows.get_mut(idx).expect("Out of bounds access").1
}
"""


def create(root):
    src = resolved(root)
    allocator = ALLOC.read_text(encoding="utf-8")
    (root / "allocator.rs").write_text(allocator[allocator.index("mod jem {"):allocator.index("#[path")], encoding="utf-8")
    (root / "map.rs").write_text(map_source(), encoding="utf-8")

    # Retain both explicit tests of the old divisor in the caller. The tier
    # field remains a nonzero byte. The position carries a full u32.
    assets = root / "assets.rs"
    tiers = once(assets.read_text(encoding="utf-8"), "Cross(std::num::NonZeroU32)", "Cross(u32)")
    tiers = once(tiers, "leverage: std::num::NonZeroU32", "leverage: u32")
    tiers = once(tiers, "NonZeroU32::new(max_lev).unwrap();", "NonZeroU32::new(max_lev).unwrap().get();")
    assets.write_text(tiers, encoding="utf-8")
    transition = PRIOR / "transition.rs"
    (root / "transition.rs").write_text(once(transition.read_text(encoding="utf-8"), "leverage.get()", "leverage"), encoding="utf-8")

    # Pass a value snapshot of the key to the final notification as for size.
    lib = root / "l1/src/lib.rs"
    text = lib.read_text(encoding="utf-8")
    a = text.index("pub(crate) fn update_leverage(")
    b = text.index("/// Harness only:", a)
    body = once(text[a:b], "user: &Address", "user: Address")
    body = once(body, "users.get_mut(user)", "users.get_mut(&user)")
    body = once(body, "lev: NonZeroU32,", "lev: u32,")
    body = once(body, "p.set_leverage(lev)", "p.set_leverage(NonZeroU32::new(lev).unwrap())")
    lib.write_text(text[:a] + body + text[b:], encoding="utf-8")

    text = src.read_text(encoding="utf-8")
    text = once(text, str(MAP.resolve()), "map.rs")
    text = once(text, str(transition.resolve()), "transition.rs")
    text = once(text, "/src/qty.rs", "/src/qtys/mod.rs")
    text = once(text, "fn divisor(&self) -> NonZeroU32", "fn divisor(&self) -> u32")
    text = once(text, "        self.table = table;\n", "")
    text = once(text, "        self.size = 0;\n", "        self.size = 0;\n        self.table = table;\n")
    text = text[:text.index("pub fn store(")] + (HERE / "writeback.rs").read_text(encoding="utf-8") + text[text.index("#[cfg(not(replay))]"):]
    src.write_text(text, encoding="utf-8")
    return src
