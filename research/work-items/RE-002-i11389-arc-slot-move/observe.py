"""Observe scripted sends in disposable copies of the vendored, sync-only Tokio."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

from build import HERE, PROBE, ROOT, change_slot, once


def instrument(tokio):
    mpsc = tokio / "src/sync/mpsc"
    mod = mpsc / "mod.rs"
    mod.write_text(mod.read_text() + '\n/// Offline test observer.\npub mod observer;\n')
    shutil.copyfile(HERE / "observer.rs", mpsc / "observer.rs")
    path = mpsc / "block.rs"
    text = path.read_text()
    anchor = "let mut new_block = unsafe { NonNull::new_unchecked(Box::into_raw(new_block)) };"
    text = once(text, anchor, anchor + """
        super::observer::event(format!("A{}", self.header.start_index));
        super::observer::stop(b'a');""")
    # Never access a block or its slot after its publication.
    mask = "        let mask = 1 << slot;"
    text = once(text, mask, """        super::observer::event(format!("P{}", self.header.start_index + slot));
""" + mask)
    release = "unsafe fn tx_release(&self, tail_position: usize) {"
    path.write_text(once(text, release, release + """
        super::observer::event(format!("R{}={}", self.header.start_index, tail_position));"""))
    path = mpsc / "list.rs"
    text = path.read_text()
    # Push and close each do a lookup. Only pause a push.
    i = text.index("pub(crate) fn push(")
    j = text.index("pub(crate) fn close(", i)
    anchor = "let block = self.find_block(slot_index);"
    text = text[:i] + once(text[i:j], anchor, anchor + "\n        super::observer::stop(b'p');") + text[j:]
    cas = "if self\n                    .block_tail\n                    .compare_exchange("
    text = once(text, cas, "super::observer::stop(b't');\n                " + cas)
    read = "let tail_position = self.tail_position.fetch_add(0, Release);"
    text = once(text, read, "super::observer::stop(b'b');\n                    " + read +
                "\n                    super::observer::stop(b'w');")
    path.write_text(text)


def channels():
    root = ROOT / "src/hl-node"
    patch = tomllib.loads((root / "Cargo.toml").read_text())["patch"]["crates-io"]
    tokio = root / patch["tokio"]["path"]
    pin = root / patch["pin-project-lite"]["path"]
    expected = (HERE / "blocks.tsv").read_bytes()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        flags = ["rustc", "+1.95.0", "-Copt-level=2", "-Coverflow-checks=yes"]
        build = flags + ["--crate-type=rlib"]
        subprocess.run(build + ["--edition=2018", "--crate-name=pin_project_lite", str(pin / "src/lib.rs")],
                       cwd=tmp, check=True)
        subprocess.run(build + ["--edition=2021", "--crate-name=msg", str(PROBE / "msg/src/lib.rs")],
                       cwd=tmp, check=True)
        ex = ["--extern", "pin_project_lite=" + str(tmp / "libpin_project_lite.rlib")]
        for mode in ("original", "move", "overlap"):
            path = tmp / mode
            shutil.copytree(tokio, path)
            if mode != "original":
                change_slot(path, mode)
            instrument(path)
            subprocess.run(build + ex + ["--edition=2021", "--cfg", 'feature="sync"', "--crate-name=tokio",
                                          "src/lib.rs"], cwd=path, check=True)
            run = flags + ["--edition=2021", "-Ldependency=" + str(tmp), "--extern=tokio=libtokio.rlib",
                           "--extern", "msg=" + str(tmp / "libmsg.rlib"), str(HERE / "channels.rs"),
                           "-o", "channels"]
            subprocess.run(run, cwd=path, check=True)
            got = subprocess.check_output([str(path / "channels")], cwd=path)
            if got != expected:
                raise ValueError(f"channel trace differs in {mode}")
            print(mode, "Tokio", len(got.splitlines()), "schedules", len(got), "bytes")


if __name__ == "__main__":
    channels()
