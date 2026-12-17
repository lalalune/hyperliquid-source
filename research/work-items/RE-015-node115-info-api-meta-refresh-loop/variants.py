#!/usr/bin/env python3
"""Write one source variant of the harness into a scratch copy.

Usage: variants.py <harness copy> <name>. The names and edits are listed in VARIANTS.
Every edit must apply exactly once, so a stale variant fails loudly.
An edit whose old text is None creates a new file. diag_no_branch_fold is a
compiler-flag diagnostic (LLVM branch folding off), not a source form.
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
    "impl_future_query": [(LOOP, 'async fn outcome_meta(api: &Arc<Api>) -> Meta {\n    api.compute("outcome_meta_compute").await\n}\n',
                           'fn outcome_meta(api: &Arc<Api>) -> impl Future<Output = Meta> + Send + \'_ {\n    async move { api.compute("outcome_meta_compute").await }\n}\n')],
    "match_sleep": [(LOOP, SLEEP + STORE, '            match sleep_seconds(10.0).await {\n                () => state.slot.store(Arc::new(outcome_meta(&api).await)),\n            }\n')],
    "cgu256": [("Cargo.toml", "overflow-checks = true\n", "overflow-checks = true\ncodegen-units = 256\n")],
    "diag_no_branch_fold": [(".cargo/config.toml", None, '[build]\nrustflags = ["-C", "llvm-args=-disable-branch-fold"]\n')],
    "async_fn": [
        (LOOP, "    Box::pin(async move {\n        loop {", "    Box::pin(meta_loop_body(state, api))\n}\n\nasync fn meta_loop_body(state: Arc<State>, api: Arc<Api>) {\n    {\n        loop {"),
        (LOOP, "        }\n    })\n}", "        }\n    }\n}"),
    ],
}


def main():
    root, name = Path(sys.argv[1]), sys.argv[2]
    for rel, old, new in VARIANTS[name]:
        path = root / rel
        if old is None:
            if path.exists():
                sys.exit("%s: %s already exists" % (name, rel))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(new)
            continue
        text = path.read_text()
        if text.count(old) != 1:
            sys.exit("%s: edit for %s does not apply once" % (name, rel))
        path.write_text(text.replace(old, new))


if __name__ == "__main__":
    main()
