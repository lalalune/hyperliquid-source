"""Combine the two MIT probes in a scratch copy of the view harness."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
lib = root / "src/lib.rs"
probe = root / "probe/main.rs"
base = Path("research/work-items/RE-004-node115-spot-trigger-removal/removal.rs").read_text()
views = lib.read_text()
caller = Path(sys.argv[2]).read_text()


def part(text, start, end):
    return text[text.index(start):text.index(end, text.index(start))]


# Keep actual request and view types. Replace only the opaque state, result
# types and removal stub. Preserve the separate error-drop boundary.
combined = (
    views
    + caller[:caller.index("type Address")]
    + part(base, "mod l1_map;", "#[inline(never)]")
    + part(caller, "#[repr(C)]\npub struct Context", "#[repr(C, u64)]")
    + part(caller, "// Space for the observed", "#[repr(C, u64)]")
    + Path(__file__).with_name("event.rs").read_text()
    + part(base, "#[inline(never)]", "#[inline(never)]\npub fn anchor")
    + base[base.index("impl<K: Ord"):]
    + caller[caller.index("#[inline(never)]\npub fn signal"):]
)
combined = combined.replace("match remove(", "match both(").replace("(ref t)", "(t)")
combined = combined.replace("    black_box(signal as", "    black_box(both as *const ());\n    black_box(signal as")
combined = combined.replace("    black_box(signal as", """    use std::ptr::drop_in_place;
    black_box(drop_in_place::<Event> as *const ());
    black_box(drop_in_place::<Pair> as *const ());
    black_box(drop_in_place::<Unknown> as *const ());
    black_box(drop_in_place::<Prefix> as *const ());
    black_box(drop_in_place::<Rows> as *const ());
    black_box(signal as""")
lib.write_text(combined.replace('extern "Rust"', 'unsafe extern "Rust"'))
main = probe.read_text().split("fn main()")[0].replace("#[no_mangle]", "#[unsafe(no_mangle)]")
probe.write_text(main + "fn main() { twap_views::anchor(); }\n")
