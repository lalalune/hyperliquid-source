"""Build the live Debug formatters for the recorded Linux target with whole-program ThinLTO."""
import os
from pathlib import Path
import subprocess
import tempfile


RUSTC = ["rustup", "run", "1.95.0", "rustc"]
TARGET = "x86_64-unknown-linux-gnu"


def build_objects(source, flags):
    # Flags are an argv list for the recorded target's rustc: require an
    # exact list of exact str. A plain str was splatted character by
    # character into argv (crate_name became "-"), and non-str elements
    # (int/bool) reached subprocess unchecked.
    if type(flags) is not list or any(type(flag) is not str for flag in flags):
        raise ValueError("flags must be an exact list of exact str")
    # Older packet recipes include rustup's selector among the compiler flags.
    if flags[:1] == ["+1.95.0"]:
        flags = flags[1:]
    if "--crate-name" not in flags:
        raise ValueError("flags must include --crate-name")
    crate_index = flags.index("--crate-name") + 1
    if crate_index >= len(flags) or not flags[crate_index]:
        raise ValueError("--crate-name requires a non-empty value")
    crate_name = flags[crate_index]
    # The crate name becomes the -o output path inside the temp
    # dir and the glob that collects its objects: a path spelling
    # (../evil, a/b) writes outside that dir, and glob
    # metacharacters collect objects this build never produced.
    if not crate_name or not (crate_name[0].isalnum()
                              or crate_name[0] == "_") or any(
            not (ch.isalnum() or ch in "_-") for ch in crate_name):
        raise ValueError("--crate-name must be a plain crate name")
    args = [*RUSTC, *flags, "--target", TARGET]
    linker = os.environ.get("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER")
    if linker:
        args.extend(["-C", f"linker={linker}"])
    with tempfile.TemporaryDirectory(prefix="node115-thinlto-") as temp:
        # Request a real link: --emit=obj alone omits cross-crate ThinLTO imports.
        subprocess.run([*args, str(source), "-o", crate_name], cwd=temp, check=True)
        paths = sorted(Path(temp).glob(f"{crate_name}.{crate_name}.*.rcgu.o"))
        if not paths:
            raise ValueError(f"No primary ThinLTO object produced for {crate_name}")
        return [path.read_bytes() for path in paths]
