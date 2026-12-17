//! Compare actual local file selection under a fresh private fixture directory.
use node_runtime::{
    Chain,
    time_lock::{TimeLockAlerter, VisorKind, time_lock_indices},
};
use std::{
    cell::RefCell,
    env, fs,
    io::{self, BufRead},
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

fn decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn file(path: PathBuf, data: &str) {
    if data != "-" {
        fs::write(path, decode(data)).unwrap();
    }
}

fn fixture(dir: &Path, names: &str, active: &str) {
    if names == "!" {
        fs::write(dir, b"occupied").unwrap();
        return;
    }
    if names == "-" {
        return;
    }
    fs::create_dir(dir).unwrap();
    for name in names.split(',').filter(|n| !n.is_empty()) {
        let (kind, base) = name.split_at(1);
        assert!(!base.is_empty() && !base.contains('/') && !matches!(base, "." | ".."));
        let path = dir.join(base);
        match kind {
            "d" => fs::create_dir(path).unwrap(),
            "l" => symlink("missing", path).unwrap(),
            "f" => fs::write(path, b"unused").unwrap(),
            _ => unreachable!(),
        }
    }
    file(dir.join("active"), active);
}

fn main() {
    let root = env::temp_dir().join(format!("indices-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let data = root.join("hyperliquid_data");
    let paths = [
        data.join("visor_time_lock"),
        data.join("publisher_visor_time_lock"),
    ];
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split('\t').collect();
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]
            [fields[0].parse::<usize>().unwrap()];
        let tag = fields[1].parse().unwrap();
        fs::create_dir(&data).unwrap();
        file(data.join("spawn_visor_time_lock_alerter"), fields[2]);
        fixture(&paths[0], fields[3], fields[4]);
        fixture(&paths[1], fields[5], fields[6]);
        let trace = RefCell::new(vec![]);
        TimeLockAlerter::launch(
            root.to_str().unwrap(),
            chain,
            tag,
            |msg| {
                let kind = if msg.starts_with("could not create directory ") {
                    "D"
                } else if msg.starts_with("could not initialize time lock, starting at zero: ") {
                    "L"
                } else if msg.starts_with("could not initialize active index, starting at zero: ") {
                    "A"
                } else {
                    panic!("{msg}")
                };
                let id = if msg.ends_with(" @@ [target: HlVisor]") {
                    0
                } else if msg.ends_with(" @@ [target: PublisherVisor]") {
                    1
                } else {
                    panic!("{msg}")
                };
                trace.borrow_mut().push(format!("{kind}{id}"));
            },
            |name, task| {
                assert_eq!(task.chain, chain);
                let i = match task.target {
                    VisorKind::HlVisor => 0,
                    VisorKind::PublisherVisor => 1,
                };
                let indices = time_lock_indices(paths[i].to_str().unwrap()).unwrap_or_default();
                trace.borrow_mut().push(format!(
                    "{i}/{name}/{:?}/{}/{}",
                    indices, task.last_index, task.active_index
                ));
            },
        );
        let flags = paths.each_ref().map(|p| p.is_dir());
        println!(
            "{}{}\t{}",
            u8::from(flags[0]),
            u8::from(flags[1]),
            trace.into_inner().join("|")
        );
        fs::remove_dir_all(&data).unwrap();
    }
    fs::remove_dir(root).unwrap();
}
