//! Filesystem paths of `STATIC_CONFIG`. Each case runs in a child process with a private HOME,
//! because the node resolves HOME again when the configuration has no name.
use global_constants::{
    aws_name_path, cham_dir, home_dir, read_conf, AwsName, Chain, StaticConfig, STATIC_CONFIG,
};
use std::panic::catch_unwind;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{env, fs};

const CHILD: &str = "GLOBAL_CONSTANTS_HOME_CASE";

/// In the child, return its HOME. In the parent, run `test` in a child and return None.
fn isolated(test: &str) -> Option<PathBuf> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    if env::var(CHILD).as_deref() == Ok(test) {
        return Some(PathBuf::from(env::var_os("HOME").unwrap()));
    }
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let home = env::temp_dir().join(format!("gc-home-{}-{n}", std::process::id()));
    fs::create_dir(&home).unwrap();
    let out = Command::new(env::current_exe().unwrap())
        .args(["--exact", test])
        .env(CHILD, test)
        .env("HOME", &home)
        .output()
        .unwrap();
    fs::remove_dir_all(&home).unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    None
}

fn message(failure: Box<dyn std::any::Any + Send>) -> String {
    *failure.downcast::<String>().unwrap()
}

#[test]
fn existing_cham_is_selected() {
    let Some(home) = isolated("existing_cham_is_selected") else { return };
    fs::create_dir_all(home.join("cham/code")).unwrap();
    fs::create_dir(home.join("hl")).unwrap();
    fs::write(home.join("cham/code/static_config"), r#"{"aws_name":"NvMainnet3"}"#).unwrap();
    let root = home.to_str().unwrap();
    let expected = StaticConfig {
        home_dir: root.into(),
        cham_dir: format!("{root}/cham"),
        code_dir: format!("{root}/cham/code"),
        aws_name: AwsName::NvMainnet3,
    };
    // Eight threads observe the same completed initialization.
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| assert_eq!(*STATIC_CONFIG, expected));
        }
    });
    assert_eq!(home_dir(), root);
    assert_eq!(aws_name_path(), format!("{root}/cham/aws_name"));
}

#[test]
fn missing_directories_create_hl_and_default() {
    let Some(home) = isolated("missing_directories_create_hl_and_default") else { return };
    let hl = format!("{}/hl", home.display());
    assert_eq!(STATIC_CONFIG.cham_dir, hl);
    assert_eq!(STATIC_CONFIG.aws_name, AwsName::NvTestnet);
    assert!(home.join("hl").is_dir());
    assert_eq!(cham_dir(home.to_str().unwrap()), hl);
}

#[test]
fn blocked_hl_panics_with_the_path() {
    let Some(home) = isolated("blocked_hl_panics_with_the_path") else { return };
    fs::write(home.join("hl"), b"not a directory").unwrap();
    // static_config.rs:61:17, raised from 0x1778270.
    let text = message(catch_unwind(|| STATIC_CONFIG.aws_name).unwrap_err());
    assert!(text.starts_with(&format!("could not create {}/hl: ", home.display())), "{text}");
}

#[test]
fn missing_name_resolves_home_again() {
    let Some(home) = isolated("missing_name_resolves_home_again") else { return };
    let code = home.join("alternate/code");
    fs::create_dir_all(&code).unwrap();
    let config = code.join("static_config");
    let read = || read_conf(code.to_str().unwrap());
    assert_eq!(read(), AwsName::NvTestnet);
    for (text, name) in [("{", AwsName::NvTestnet), (r#"{"aws_name":"Ea"}"#, AwsName::Ea)] {
        fs::write(&config, text).unwrap();
        assert_eq!(read(), name);
    }
    assert!(!home.join("hl").exists());

    // The name beside the code directory is not consulted; the one under HOME is.
    fs::write(&config, "{}").unwrap();
    fs::write(home.join("alternate/aws_name"), "Ea2").unwrap();
    assert!(message(catch_unwind(read).unwrap_err()).contains("NotFound"));
    fs::write(home.join("hl/aws_name"), "NotARealAwsName\n").unwrap();
    assert!(message(catch_unwind(read).unwrap_err()).contains("VariantNotFound"));
    fs::write(home.join("hl/aws_name"), "  \u{a0}NvMainnet3\n").unwrap();
    assert_eq!(read(), AwsName::NvMainnet3);
    fs::create_dir(home.join("cham")).unwrap();
    fs::write(home.join("cham/aws_name"), "DummyNv").unwrap();
    fs::write(&config, "[]").unwrap();
    assert_eq!(read(), AwsName::DummyNv);
}

#[test]
fn chain_guard_forces_the_config_first() {
    let Some(home) = isolated("chain_guard_forces_the_config_first") else { return };
    // 0x2e12c56 and 0x2e12fcc test the Once state before the chain byte.
    assert!(!home.join("hl").exists());
    AwsName::assert_non_local_chain(Chain::Mainnet);
    assert!(home.join("hl").is_dir());
    for chain in [Chain::Sandbox, Chain::Testnet] {
        AwsName::assert_non_local_chain(chain);
    }
    let failure = catch_unwind(|| AwsName::assert_non_local_chain(Chain::Local)).unwrap_err();
    assert_eq!(failure.downcast_ref::<&str>(), Some(&"not implemented"));
}
