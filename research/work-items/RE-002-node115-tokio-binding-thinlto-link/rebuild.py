"""Extend the Tokio paired caller proof to the six archived ThinLTO inputs."""
from pathlib import Path
import argparse
import runpy


HERE = Path(__file__).resolve().parent
PINS = {
    "RE-002-node115-thinlto-wave2-census/bodies.bin":
        "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    "RE-002-node115-thinlto-wave2-census/census.json":
        "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    "RE-002-node115-zforks-thinlto-byte-matches/bodies.bin":
        "e8bc008b237e460c55ceb2bc267d551ef5c7a3a46fd85473585c985d03c689a7",
    "RE-002-node115-zforks-thinlto-byte-matches/records.json":
        "72094a52fcf49e02bef297354f3cf132e1f03f40e9fd32e7c8c4d3e53e34c94c",
}
base = runpy.run_path(str(HERE.parent/"RE-002-node115-tokio-binding-link/rebuild.py"))
rebuild = base["rebuild"]
digest = base["digest"]
require = base["require"]

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args, PINS, 6).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
