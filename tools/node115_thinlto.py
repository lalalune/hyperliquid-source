"""Build the live Debug formatters for the recorded Linux target with whole-program ThinLTO."""
import os
from pathlib import Path
import subprocess
import tempfile


RUSTC = ["rustup", "run", "1.95.0", "rustc"]
TARGET = "x86_64-unknown-linux-gnu"


def _crate_name(flags):
    # Read the flags exactly: a list subclass can lie in __iter__
    # versus index(), so the crate name globbed for afterwards
    # would differ from the flags actually handed to rustc, and
    # a str subclass can spell one name while comparing as
    # another. A repeated --crate-name is likewise ambiguous:
    # only the first was read back while every occurrence was
    # passed to the compiler.
    if type(flags) is not list or any(type(flag) is not str for flag in flags):
        raise ValueError("thinlto flags must be a list of exact strings")
    # Older packet recipes include rustup's selector among the compiler flags.
    if flags[:1] == ["+1.95.0"]:
        flags = flags[1:]
    names = []
    for index, flag in enumerate(flags):
        if flag == "--crate-name":
            if index + 1 >= len(flags):
                raise ValueError("--crate-name requires a value")
            names.append(flags[index + 1])
        elif flag.startswith("--crate-name="):
            names.append(flag[len("--crate-name="):])
    if len(names) != 1:
        raise ValueError("thinlto flags must name exactly one crate")
    crate_name = names[0]
    # The name becomes both the -o file name and a glob pattern,
    # so separators and glob metacharacters could collect another
    # crate's objects instead of this build's.
    if not crate_name or any(char in crate_name for char in "/\\*?[]"):
        raise ValueError(f"invalid thinlto crate name: {crate_name!r}")
    return flags, crate_name


def build_objects(source, flags):
    flags, crate_name = _crate_name(flags)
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
