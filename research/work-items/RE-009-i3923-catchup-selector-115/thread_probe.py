"""Follow the selector's actual spawn relocation into a jointly compiled maintenance probe."""
from pathlib import Path
import subprocess
import tempfile

from build import ITEMS, RUST, SELECTOR, extract, replace, sources

MAINT = ITEMS / "RE-009-node115-abci-maintenance-thread/probe"
FLAGS = [flag for flag in RUST if not flag.startswith("--target=")]


def compile_thread(control, trees, bridge):
    with tempfile.TemporaryDirectory(dir=ITEMS.parents[1] / "work") as tmp:
        out = Path(tmp)

        def rlib(name, path, units, *extra):
            lib = out / f"lib{name}.rlib"
            subprocess.run([*FLAGS, "--crate-type=rlib", "--crate-name", name,
                            f"-Ccodegen-units={units}", *extra, "-o", lib, path], check=True)
            return str(lib)

        up = rlib("up", MAINT / "up.rs", 16)
        front = replace((SELECTOR / "up.rs").read_text(),
                        "pub struct Db {\n    root: String,\n    db: Vec<u64>,\n}",
                        "pub use core_up::Shared as Db;")
        (out / "front.rs").write_text(front)
        front_lib = rlib("front", out / "front.rs", 16, "--extern", "core_up=" + up)
        engine = replace((MAINT / "engine.rs").read_text(),
                         "        std::thread::spawn(move || maintain(shared, flag));", """
        std::thread::spawn(task(shared, flag));
    }
    #[inline(always)]
    pub fn task(shared: Arc<Shared>, flag: bool) -> impl FnOnce() + Send + 'static {
        move || maintain(shared, flag)""")
        root, model = sources(natural=True)
        root = replace(root, "    black_box(use_spawn as *const ());", "    retain();")
        driver = (MAINT / "thread.rs").read_text().split('include!("alloc.rs");')[1]
        driver = replace(driver, "use engine::{*,", "use maintenance::{other,")
        root += replace(driver, "pub fn entry()", "pub fn retain()")
        capture = "    let callback = move || unsafe { maintain(db, daily_tar) };"
        extra = []
        if bridge:
            # Inline the launcher across crates, leaving handle disposal with the selector.
            engine = replace(engine, "    #[inline(always)]\n    pub fn task", """
    #[unsafe(no_mangle)]
    pub fn launch(shared: Arc<Shared>, flag: bool) -> std::thread::JoinHandle<()> {
        std::thread::spawn(task(shared, flag))
    }
    #[inline(always)]
    pub fn task""")
            extra.append("-Cllvm-args=-force-attribute=launch:alwaysinline")
            root = replace(root, capture, "")
            root = replace(root, "std::thread::spawn(callback);", "maintenance::spawn::launch(db, daily_tar);")
        else:
            root = replace(root, capture, "    let callback = maintenance::spawn::task(db, daily_tar);")
        (out / "engine.rs").write_text(engine)
        lib = rlib("engine", out / "engine.rs", 2, "--extern", "up=" + up, *extra)
        (out / "l1_map.rs").write_text(model)
        (out / "end_root.rs").write_text(root.replace("../../RE-009-", str(ITEMS) + "/RE-009-"))
        options = [f"-Cllvm-args=-force-attribute={name}:noinline" for name in sorted(trees)]
        options += [f"-Cllvm-args=-force-attribute={name}:alwaysinline" for name in control["inline_drops"]]
        options.append(f"-Cllvm-args=-force-attribute={control['thread']}:nounwind")
        subprocess.run([*FLAGS, "--extern", "up=" + front_lib, "--extern", "maintenance=" + lib, "-L", out,
                        "--crate-type=staticlib", "--crate-name=end_root", "-Ccodegen-units=16", *options,
                        "-Clto=thin", "-Crelocation-model=pie", "-Csave-temps", "--out-dir", out,
                        out / "end_root.rs"], check=True)
        paths = [*sorted(out.glob("end_root.end_root*.rcgu.o")), *sorted(out.glob("end_root.libengine*.rcgu.o"))]
        return extract(paths, ("9lifecycle15spawn_unchecked17h",))
