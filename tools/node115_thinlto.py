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
    # A repeated --crate-name is read here from its first spelling
    # while rustc honours the last, so the object glob below would
    # look for a crate rustc never built; refuse the ambiguity.
    if flags.count("--crate-name") > 1:
        raise ValueError("flags must include --crate-name at most once")
    if "--crate-name" not in flags:
        raise ValueError("flags must include --crate-name")
    crate_index = flags.index("--crate-name") + 1
    if crate_index >= len(flags) or not flags[crate_index]:
        raise ValueError("--crate-name requires a non-empty value")
    crate_name = flags[crate_index]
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
