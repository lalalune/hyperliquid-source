"""Assemble a disposable reader from pinned, in-tree MIT harness sources."""
from hashlib import sha256
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
BASE = Path.cwd().resolve()
WORK = BASE / "research/work-items"
P05 = WORK / "RE-001-node115-vendored-p05-json-access/harness/l/src"
PAIR = WORK / "RE-002-node115-json-pair-set/harness"
FILES = {
    PAIR / "app/src/main.rs": "e4d81a55a14243af5954c8756f01529389f991f6dc05dc09abe9068668301a76",
    P05 / "lib.rs": "cf1e15be90ddb4042f8f66770476f2a151a13fb966bccf84abd61c8c66875b39",
    P05 / "exch.rs": "962e9c227a3afd0a2c056baa59533bf6101e2a1e552889e694560631a0f65f9a",
    P05 / "book.rs": "47c92a45c65c72289cb540ca42f15070d96b715eaef697a6b35467d525ce613d",
}


def part(path, *ranges):
    data = path.read_bytes()
    if sha256(data).hexdigest() != FILES[path]:
        raise ValueError(f"input changed: {path.name}")
    lines = data.decode().splitlines(keepends=True)
    return "".join("".join(lines[start-1:end]) for start, end in ranges)


def source():
    # Preserve the secondary callers of the pair-set probe to expose shared readers.
    app = part(PAIR / "app/src/main.rs", (2, None))
    app = app.replace("collections::{BTreeMap, BTreeSet}", "collections::BTreeSet")
    app = app.replace("BTreeSet<(u8, u64)>", "PerpUserState")
    more = """black_box((read::<PositionMap>(&text), read::<Time>(&text), read::<ScaledAndRawVlm>(&text),
               read::<Ntli>(&text), read::<DailyScaledVlms>(&text)));"""
    app = app.replace("// Other values", more + "\n    // Other values")
    # L1Map, quantity and time models, position and volume records.
    common = part(P05 / "lib.rs", (4, 8), (105, 162), (168, 233), (247, 275))
    common = common.replace('#[cfg(feature = "walk")]', "")
    return "\n".join((app, common, part(P05 / "exch.rs", (9, 11), (74, 74), (88, 92), (95, 95)),
                      part(P05 / "book.rs", (80, 83)), (HERE / "reader.rs").read_text()))


def stage(root):
    shutil.copytree(PAIR, root / "harness")
    app = root / "harness/app"
    manifest = app / "Cargo.toml"
    recipe = manifest.read_text().replace("../../../../../src/", (BASE / "src").as_posix() + "/")
    derive = 'serde = { version = "=1.0.229", features = ["derive"] }'
    manifest.write_text(recipe.replace("[dependencies]", "[dependencies]\n" + derive))
    shutil.copyfile(HERE / "Cargo.lock", app / "Cargo.lock")
    (root / "main.rs").write_text(source())
    return app
