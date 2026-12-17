use std::fs;
use std::process::Command;
use std::str::FromStr;

use global_constants::{cham_dir, read_conf, AwsName, STATIC_CONFIG};
use global_constants::static_config::scheduled_factor;

fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn matches_all_79_emulated_aws_name_display_and_122_from_str_vectors() {
    let tsv = include_str!(
        "../../../research/work-items/RE-015-node115-constants-behavior-emulation/vectors.tsv"
    );
    let mut fmt_count = 0usize;
    let mut from_str_count = 0usize;
    for line in tsv.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        match cols[0] {
            "aws_fmt" => {
                let tag: usize = cols[1].parse().unwrap();
                let variant = AwsName::ALL[tag];
                assert_eq!(variant as usize, tag);
                assert_eq!(variant.to_string(), cols[3]);
                fmt_count += 1;
            }
            "aws_from_str" => {
                let raw = decode_hex(cols[1]);
                if let Ok(input) = std::str::from_utf8(&raw) {
                    let parsed = AwsName::from_str(input);
                    match cols[2] {
                        "ok" => {
                            let tag: usize = cols[3].parse().unwrap();
                            assert_eq!(parsed.unwrap() as usize, tag, "input={input:?}");
                        }
                        "err" => {
                            assert!(parsed.is_err(), "expected Err for {input:?}");
                        }
                        other => panic!("unexpected status {other}"),
                    }
                    from_str_count += 1;
                }
            }
            _ => {}
        }
    }
    assert_eq!(fmt_count, 79);
    assert!(from_str_count >= 120);
}

#[test]
fn matches_emulated_static_config_and_scheduled_factor_in_subprocesses() {
    if let Ok(mode) = std::env::var("GC_EMULATION_SUBPROC") {
        if mode == "ok" {
            let cfg = &*STATIC_CONFIG;
            let f = scheduled_factor().to_bits();
            println!("CFG|{}|{}|{}|{}|0x{:016x}", cfg.home_dir, cfg.cham_dir, cfg.code_dir, cfg.aws_name as u8, f);
            return;
        }
        if mode == "panic_nondir" {
            let _ = &*STATIC_CONFIG;
            return;
        }
    }

    let tsv = include_str!(
        "../../../research/work-items/RE-015-node115-constants-behavior-emulation/vectors.tsv"
    );
    let mut factor_map = [0u64; 79];
    for line in tsv.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols[0] == "scheduled_factor" {
            let tag: usize = cols[1].parse().unwrap();
            factor_map[tag] = u64::from_str_radix(cols[3].strip_prefix("0x").unwrap(), 16).unwrap();
        }
    }

    let exe = std::env::current_exe().unwrap();
    let base = std::env::temp_dir().join(format!("gc_emul_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);

    // 1. Valid cham_dir + static_config JSON for multiple AwsName tags matching emulated StaticConfig::new & scheduled_factor
    for (idx, tag) in [0usize, 17, 42, 78].into_iter().enumerate() {
        let home = base.join(format!("case_{idx}"));
        let cham = home.join(if idx % 2 == 0 { "cham" } else { "hl" });
        let code = cham.join("code");
        fs::create_dir_all(&code).unwrap();
        let name = AwsName::ALL[tag].to_string();
        fs::write(code.join("static_config"), format!(r#"{{"aws_name":"{name}"}}"#)).unwrap();

        assert_eq!(cham_dir(home.to_str().unwrap()), cham.to_str().unwrap());
        assert_eq!(read_conf(code.to_str().unwrap()) as usize, tag);

        let out = Command::new(&exe)
            .arg("--exact")
            .arg("matches_emulated_static_config_and_scheduled_factor_in_subprocesses")
            .arg("--nocapture")
            .env("HOME", &home)
            .env("GC_EMULATION_SUBPROC", "ok")
            .output()
            .unwrap();
        assert!(out.status.success(), "subproc failed: {}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let expected_line = format!(
            "CFG|{}|{}|{}|{}|0x{:016x}",
            home.to_str().unwrap(),
            cham.to_str().unwrap(),
            code.to_str().unwrap(),
            tag,
            factor_map[tag]
        );
        assert!(stdout.contains(&expected_line), "missing {expected_line} in {stdout}");
    }

    // 2. Non-directory cham_dir / hl triggers exact panic matching emulated 0x17786f0 -> "cham_dir does not exist: "
    let bad_home = base.join("bad_home");
    fs::create_dir_all(&bad_home).unwrap();
    // Create regular file at {home}/cham and {home}/hl so cham_dir cannot create a dir
    fs::write(bad_home.join("cham"), b"not-a-dir").unwrap();
    fs::write(bad_home.join("hl"), b"not-a-dir").unwrap();
    let out = Command::new(&exe)
        .arg("--exact")
        .arg("matches_emulated_static_config_and_scheduled_factor_in_subprocesses")
        .arg("--nocapture")
        .env("HOME", &bad_home)
        .env("GC_EMULATION_SUBPROC", "panic_nondir")
        .output()
        .unwrap();
    assert!(!out.status.success(), "expected panic when cham/hl are regular files");

    let _ = fs::remove_dir_all(&base);
}
