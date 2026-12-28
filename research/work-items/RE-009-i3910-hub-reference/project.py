"""Project names and caller coordinates in private copies of the existing probes."""
import argparse
from pathlib import Path
import shutil

FILES = {"evm-open": "home.rs", "evm-hub": "hub.rs", "core-hub": "probe.rs"}
HOME = Path(__file__).resolve().parent.parent


def change(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected exactly one {old}")
    return text.replace(old, new)


def coordinate(out, line, column, piece, token):
    content = "\n"*(line-1) + " "*(column-1-piece.index(token)) + piece + "\n"
    if content.splitlines()[line-1].index(token)+1 != column:
        raise ValueError(out)
    out.parent.mkdir(exist_ok=True, parents=True)
    out.write_text(content, encoding="utf-8")
    return 'include!("db/src/' + out.name + '")'


def calibrate(root, name, shift):
    """Name source files and align the actual panic, indexing and unwrap expressions."""
    main = root / FILES[name]
    body = main.read_text(encoding="utf-8")
    coords = (
        ("db_home.rs", 85, 13, 'panic!("db_home contains db_bundle in path: {shard:?}")', "panic!"),
        ("rocks_db.rs", 58, 49, "DB::open(&options, owner.path()).unwrap()", "unwrap"),
        ("owned_db_home.rs", 72, 37, "self.dirs[&shard].clone()", "[&shard]"),
    ) if name == "evm-open" else (
        ("db_hub.rs", 25, 38, "ensure_dirs(&path).unwrap()", "unwrap"),
    )
    for file, line, column, expr, key in coords:
        # Leave the second panic in the original two-shard negative control.
        if body.count(expr) != (2 if file == "db_home.rs" else 1):
            raise ValueError(file)
        item = coordinate(root / "db/src" / file, line+shift, column, expr, key)
        body = body.replace(expr, item, 1)
    main.write_text(body, encoding="utf-8")


def open_profile(root):
    """Also instantiate the family-name map from the open-family-cleanup probe."""
    main = root / "home.rs"
    body = change(main.read_text(encoding="utf-8"), "pub fn new(home: String) -> Self {",
                  """pub fn new(home: String) -> Self {
        std::hint::black_box(inv::by_name(std::hint::black_box(Vec::new())));""")
    main.write_text(body + """
pub mod inv {
    pub fn by_name(paths: Vec<String>) -> std::collections::BTreeMap<String, usize> {
        paths.into_iter().enumerate().map(|(i, name)| (name, i)).collect()
    }
}
""", encoding="utf-8")


def parent_profile(root):
    """Use the parent expression and observable error users from the parent probe."""
    main = root / "open.rs"
    body = change(main.read_text(encoding="utf-8"), """if let Some(parent) = Path::new(path).parent() {
        parent.to_str().unwrap_or(path)
    } else {
        path
    };""", """match Path::new(path).parent() {
        Some(parent) => parent.to_str().unwrap_or(path),
        None => path,
    };""")
    body = change(body, "pub fn open_directory(dir: String) -> Arc<OwnedDbDir> {",
                  """pub fn open_directory(dir: String) -> Arc<OwnedDbDir> {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    std::hint::black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);""")
    main.write_text(body, encoding="utf-8")


def evm_profile(hub, handles):
    """Compile the EVM allocation in the same library that already allocates the core hub."""
    lib = handles / "handles.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + """
pub fn shared_evm(hub: Hub<hub_ownership::EvmHome>) -> Arc<Hub<hub_ownership::EvmHome>> {
    Arc::new(hub)
}
""", encoding="utf-8")
    source = hub / "hub.rs"
    source.write_text(change(source.read_text(encoding="utf-8"), "        Arc::new(hub)",
                             "        hub_handles::shared_evm(hub)"), encoding="utf-8")


def prepare(folder, case, group):
    paths = {}
    for key in (*FILES, "db-hub-ownership"):
        src = HOME / ("RE-009-node115-" + key)
        dest = paths[key] = folder / src.name
        for file in src.rglob("*"):
            if file.is_file() and file.suffix in (".toml", ".lock", ".rs", ".sh"):
                out = dest / file.relative_to(src)
                out.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(file, out)
                shutil.copymode(file, out)
    if case == "original":
        return
    calibrate(paths[group], group, int(case == "shifted"))
    if group == "evm-open":
        open_profile(paths[group])
    else:
        parent_profile(paths["db-hub-ownership"])
        if group == "evm-hub":
            evm_profile(paths[group], paths["core-hub"])


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("folder", type=Path)
    p.add_argument("case", choices=("original", "shifted", "selected"))
    p.add_argument("group", choices=tuple(FILES))
    args = p.parse_args()
    prepare(args.folder, args.case, args.group)

