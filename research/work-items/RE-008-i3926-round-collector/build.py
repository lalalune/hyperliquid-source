"""Compile and extract complete Rust symbols. No node code runs."""
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent


def stage(folder, stride_control=False):
    text = (HERE/"probe.rs").read_text()
    if stride_control:
        for old, new in (("[u64; 9]", "[u64; 8]"), ("== 104", "== 96"), ("[poison; 9]", "[poison; 8]")):
            if text.count(old) != 1:
                raise ValueError("stride control input")
            text = text.replace(old, new)
    (folder/"probe.rs").write_text(text)
    shutil.copyfile(ITEMS/"RE-008-node115-concise-messages/harness/types/l1_map.rs", folder/"l1_map.rs")
    shutil.copyfile(ITEMS/"RE-010-i3924-ad23-liquidate-handlers/allocator.rs", folder/"allocator.rs")


def compile_objects(extract, stride_control=False):
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        stage(folder, stride_control)
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
                        "-O", "-Coverflow-checks=yes", "-Ccodegen-units=16",
                        "-Cembed-bitcode=yes", "-Clto=thin", "-Csave-temps",
                        "--remap-path-prefix="+name+"=/model", "--emit=obj",
                        "--crate-type=bin", "probe.rs"], cwd=folder, check=True)
        return extract(sorted(folder.glob("probe.*.o")))


def test_model():
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        stage(folder)
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--test", "probe.rs", "-o", "model"],
                       cwd=folder, check=True)
        subprocess.run([str(folder/"model"), "--test-threads=1"], cwd=folder, check=True)
