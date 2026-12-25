"""Combine existing MIT probes in an ignored directory. No binary inputs."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
out = Path(sys.argv[1])
model = out / "src/lib.rs"
s = model.read_text()
tags = (here.parent / "RE-005-node115-error-drop-glue/candidate/src/tags.rs").read_text()
records = (here.parent / "RE-010-i3919-exchange-flush-records/probe/exch/src/lib.rs").read_text()


def span(start, end):
    return records[records.index(start):records.index(end, records.index(start))]


def replace(old, new):
    global s
    if s.count(old) != 1:
        raise ValueError(old)
    s = s.replace(old, new)


# Preserve the removal model's 112-byte, 16-aligned failure carrier.
replace(s[s.index("#[repr(u16, align(16))]"):s.index("#[repr(C)]\npub struct Context")],
        "mod errors {\n" + tags.replace("E0([u64; 11])", "E0([u128; 6])") +
        "\n}\nuse errors::Error as Failure;\nconst _: () = assert!(size_of::<Failure>() == 112);\n")
replace(s[s.index("// Space for the observed"):s.index("// The observed cleanup")], "")
s = s.replace("Failure::Missing", "Failure::E212")
replace("#[global_allocator]", "mod allocator { #[global_allocator]")
replace("tikv_jemallocator::Jemalloc;", "tikv_jemallocator::Jemalloc; }")

# Use the spot-width inline pairs and the two nested buffer offsets from RE-010.
payload = ("mod payload {\nuse std::mem::ManuallyDrop;\nconst DELTA: usize = 0;\n"
           + span("type Row =", "#[unsafe(no_mangle)]")
           + span("use std::collections", "#[repr(C)]\npub struct Names")
           + span("#[repr(C)]\npub struct Item", "#[repr(C)]\npub struct Row7")
           + span("#[repr(u64)]\npub enum Flag", "pub enum Record") + "}\n")
replace(s[s.index("#[repr(u64)]\nenum Choice"):s.index("pub enum Event {")], payload)
replace("One(Single)", "One(payload::Data)")
replace("With(Other)", "With(payload::Entry)")
replace("Also(Alt)", "Also(payload::Entry)")
replace("Last(Main)", "Last(payload::Entry, [u64; 8], std::marker::PhantomPinned)")
replace("Many(Vec<Pair>)", "Many(Many)")
replace("Map(l1_map::L1Map<[u8; 20], Vec<u64>>)", "Map(payload::Store)")
replace("drop_in_place::<Prefix>", "drop_in_place::<payload::Node>")
replace("    black_box(signal as", "".join(
    f"    black_box(drop_in_place::<{ty}> as *const ());\n"
    for ty in ("payload::Data", "Failure", "errors::Inner", "std::io::Error", "errors::T")
) + "    black_box(signal as")
replace("mod payload {", (here / "children.rs").read_text() +
        "\nmod payload {\nchildren!(Children, super::Prefix);")
replace("Prefix(String, String, Vec<Prefix>", "Prefix(String, String, Nested")
replace("Node(String, String, Vec<Node>", "Node(String, String, Children")
replace("    black_box(signal as", "    black_box(drop_in_place::<Prefix> as *const ());\n    black_box(signal as")
model.write_text(s + (here / "many.rs").read_text())
