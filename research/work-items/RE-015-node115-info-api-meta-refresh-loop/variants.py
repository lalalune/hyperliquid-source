#!/usr/bin/env python3
"""Write one source variant of the harness into a scratch copy.

Usage: variants.py <harness copy> <name>. The names and edits are listed in VARIANTS.
Every edit must apply exactly once, so a stale variant fails loudly.
"""
import sys
from pathlib import Path

LOOP = "info_server/src/abci_state_info_handler.rs"
INNER = "myinner/src/lib.rs"
SLEEP = "            sleep_seconds(10.0).await;\n"
STORE = "            state.slot.store(Arc::new(outcome_meta(&api).await));\n"

VARIANTS = {
    "final": [],
    "query_before_sleep": [(LOOP, SLEEP + STORE, STORE + SLEEP)],
    "arc_new_inside_store": [
        (LOOP, "pub fn store(&self, next: Arc<T>) {", "pub fn store(&self, value: T) {\n        let next = Arc::new(value);"),
        (LOOP, STORE, "            state.slot.store(outcome_meta(&api).await);\n"),
    ],
    "scope_inline_never": [(LOOP, "\n#[track_caller]\npub fn scope", "\n#[inline(never)]\n#[track_caller]\npub fn scope")],
    "nounwind_drops": [
        (LOOP, 'panic!("state");', "black_box(());"),
        (INNER, 'panic!("api");', "black_box(());"),
        (INNER, 'panic!("meta");', "black_box(());"),
    ],
    "async_fn": [
        (LOOP, "    Box::pin(async move {\n        loop {", "    Box::pin(meta_loop_body(state, api))\n}\n\nasync fn meta_loop_body(state: Arc<State>, api: Arc<Api>) {\n    {\n        loop {"),
        (LOOP, "        }\n    })\n}", "        }\n    }\n}"),
    ],
}


def main():
    root, name = Path(sys.argv[1]), sys.argv[2]
    for rel, old, new in VARIANTS[name]:
        path = root / rel
        text = path.read_text()
        if text.count(old) != 1:
            sys.exit("%s: edit for %s does not apply once" % (name, rel))
        path.write_text(text.replace(old, new))


if __name__ == "__main__":
    main()
