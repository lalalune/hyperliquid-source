//! Differential replay of live #115 x86_115.py emulated vectors for:
//! - `0x38c51f0..0x38c56e4` (`db_home` count-based maintenance & retry exhaustion)
//! - `0x44681e0..0x4468b62` (`db_home` two-mode EVM restore)
//!
//! Reads `research/work-items/RE-009-i3910-db-home-maintenance-restore-emulation-115/vectors.jsonl`
//! (generated directly from pinned `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and verifies
//! every `maint_38c51f0` and `restore_44681e0` vector against real `node115_db::db_home` APIs.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicUsize, Ordering};

use node115_db::db_home::{
    COPY_HEIGHT_FILE, CheckpointCandidate, CheckpointMode, DbHome, LT_HASHES_FILENAME,
    RestoreCopyOutcome, Staging, checkpoint_removal_paths,
};
use node115_db::rocks_db::RocksDbShard;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../research/work-items/RE-009-i3910-db-home-maintenance-restore-emulation-115/vectors.jsonl",
    )
}

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Self::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Self::Arr(v) => v,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_opt_str(&self) -> Option<&str> {
        match self {
            Self::Null => None,
            Self::Str(s) => Some(s.as_str()),
            other => panic!("expected JSON null or string, got {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Self::Int(n) => u64::try_from(*n).expect("u64 range"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn field(&self, key: &str) -> &Json {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON field {key:?}"))
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse(input: &'a str) -> Json {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.value();
        p.skip_ws();
        assert_eq!(p.pos, p.bytes.len(), "trailing bytes in JSON line");
        val
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> u8 {
        self.bytes[self.pos]
    }

    fn value(&mut self) -> Json {
        self.skip_ws();
        match self.peek() {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Json::Str(self.string()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                Json::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                Json::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
            b'-' | b'0'..=b'9' => self.int(),
            other => panic!("unexpected JSON byte {other:#x} at {}", self.pos),
        }
    }

    fn object(&mut self) -> Json {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == b'}' {
            self.pos += 1;
            return Json::Obj(map);
        }
        loop {
            self.skip_ws();
            let key = self.string();
            self.skip_ws();
            assert_eq!(self.peek(), b':');
            self.pos += 1;
            let val = self.value();
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                other => panic!("unexpected object separator {other:#x}"),
            }
        }
    }

    fn array(&mut self) -> Json {
        self.pos += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == b']' {
            self.pos += 1;
            return Json::Arr(out);
        }
        loop {
            out.push(self.value());
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Json::Arr(out);
                }
                other => panic!("unexpected array separator {other:#x}"),
            }
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.peek(), b'"');
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return out;
            }
            if b == b'\\' {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .expect("utf8 hex");
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16).expect("unicode escape");
                        out.push(char::from_u32(code).expect("scalar value"));
                    }
                    other => panic!("unsupported escape {other:#x}"),
                }
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                out.push_str(std::str::from_utf8(&self.bytes[start..self.pos]).expect("utf8"));
            }
        }
        panic!("unterminated JSON string");
    }

    fn int(&mut self) -> Json {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii int");
        Json::Int(s.parse::<i128>().expect("parse int"))
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hl115-db-home-emu-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn check_maint_vector(case: &Json, expected: &Json) {
    let cid = case.field("id").as_str();
    let keep = usize::try_from(case.field("keep").as_u64()).unwrap();
    let scan_err = case.field("scan_err").as_opt_str();

    if scan_err.is_some() {
        assert_eq!(expected.field("status").as_str(), "scan_err", "{cid}");
        let tmp = TempDir::new(cid);
        let db = DbHome::new(tmp.path()).unwrap();
        let res = db.prune_checkpoints_with(keep, |_| panic!("unexpected remove"), |_| panic!());
        assert!(res.is_err(), "{cid}: scan error must propagate");
        return;
    }

    assert_eq!(expected.field("status").as_str(), "ok", "{cid}");
    let make_rows = || -> Vec<CheckpointCandidate> {
        case.field("rows")
            .as_arr()
            .iter()
            .map(|entry| {
                let pair = entry.as_arr();
                CheckpointCandidate {
                    path: PathBuf::from(pair[0].as_str()),
                    height: pair[1].as_u64(),
                }
            })
            .collect()
    };
    let rows = make_rows();

    // 1. Cross-check pure retention order and keep-slot count against #115 0x38c51f0 + 0x436cb90.
    let tail = checkpoint_removal_paths(make_rows(), keep);
    let expected_checks: Vec<PathBuf> = expected
        .field("is_dir_checks")
        .as_arr()
        .iter()
        .map(|v| PathBuf::from(v.as_str()))
        .collect();
    assert_eq!(
        tail, expected_checks,
        "{cid}: checkpoint_removal_paths diverged from #115 0x38c51f0"
    );

    // 2. When every row has a distinct numeric checkpoint name under `/h/checkpoint/`, also replay
    //    end-to-end through `DbHome::prune_checkpoints_with` on a real filesystem tree.
    let names: Vec<Option<&str>> = rows
        .iter()
        .map(|r| {
            r.path
                .to_str()
                .and_then(|s| s.strip_prefix("/h/checkpoint/"))
                .filter(|name| !name.is_empty() && name.parse::<u64>().ok() == Some(r.height))
        })
        .collect();
    let unique_names: HashSet<&str> = names.iter().flatten().copied().collect();
    let all_unique_real = !rows.is_empty() && unique_names.len() == rows.len();

    if all_unique_real {
        let tmp = TempDir::new(cid);
        let db = DbHome::new(tmp.path()).unwrap();
        let outer = db.checkpoint_subdir();
        fs::create_dir_all(&outer).unwrap();

        let dir_set: HashSet<&str> = case
            .field("dirs")
            .as_arr()
            .iter()
            .map(Json::as_str)
            .collect();
        let fail_set: HashSet<&str> = case
            .field("fail_remove")
            .as_arr()
            .iter()
            .map(Json::as_str)
            .collect();

        for (cand, name_opt) in rows.iter().zip(names.iter()) {
            let name = name_opt.unwrap();
            let dir = outer.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("CHECKPOINT_COMPLETE_EVMSTATE"), b"").unwrap();
            // Non-dir entries in tail can only cease to be dirs after scan; handle via callback below.
            let _ = cand;
        }

        // For any entry NOT in `dirs`, flip it to a regular file only if we have a single kept
        // directory or test the non-dir recheck in the callback (scan requires dirs initially).
        let mut pre_removed_non_dirs = Vec::new();
        for (cand, name_opt) in rows.iter().zip(names.iter()) {
            let name = name_opt.unwrap();
            if !dir_set.contains(cand.path.to_str().unwrap()) {
                pre_removed_non_dirs.push(name.to_owned());
            }
        }
        // Only run full fs replay when all tail entries are initially dirs (non-dir recheck is tested separately below).
        if pre_removed_non_dirs.is_empty() {
            let mut called_names: Vec<String> = Vec::new();
            let mut sleeps_ms: Vec<u128> = Vec::new();
            db.prune_checkpoints_with(
                keep,
                |path| {
                    let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                    let virt = format!("/h/checkpoint/{name}");
                    called_names.push(virt.clone());
                    if fail_set.contains(virt.as_str()) {
                        Err(io::Error::other("persistent"))
                    } else {
                        Ok(())
                    }
                },
                |d| sleeps_ms.push(d.as_millis()),
            )
            .unwrap();

            let mut expected_attempts: Vec<String> = Vec::new();
            let mut expected_sleeps: Vec<u128> = Vec::new();
            for call in expected.field("removed_calls").as_arr() {
                let p = call.as_arr()[0].as_str();
                assert_eq!(call.as_arr()[1].as_str(), "remove_dir", "{cid}");
                assert_eq!(call.as_arr()[2].as_u64(), 0, "{cid}");
                if fail_set.contains(p) {
                    for _ in 0..4 {
                        expected_attempts.push(p.to_owned());
                    }
                    expected_sleeps.extend([1, 50, 1000]);
                } else {
                    expected_attempts.push(p.to_owned());
                }
            }
            assert_eq!(
                called_names, expected_attempts,
                "{cid}: attempt order mismatch"
            );
            assert_eq!(sleeps_ms, expected_sleeps, "{cid}: retry schedule mismatch");
        }
    }
}

fn check_restore_vector(case: &Json, expected: &Json) {
    let cid = case.field("id").as_str();
    let height = case.field("height").as_u64();
    let mode_u64 = case.field("mode").as_u64();
    let mode = match mode_u64 {
        0 => CheckpointMode::Zero,
        1 => CheckpointMode::Checkpoint,
        other => panic!("unexpected mode {other} on {cid}"),
    };
    let expected_status = expected.field("status").as_str();
    let expected_events = expected.field("events").as_arr();

    // Verify exact path formatting parity for all emitted #115 paths on every restore vector.
    let home_str = case.field("home").as_str();
    let sel_str = case.field("selected_path").as_str();
    if !home_str.is_empty() {
        let model_home = DbHome::new(Path::new(home_str)).unwrap();
        let expected_ckpt_dir = model_home.checkpoint_dir_for_height(height);
        let expected_marker =
            RocksDbShard::EvmState.checkpoint_complete_marker_path(&expected_ckpt_dir);
        for ev in expected_events {
            let arr = ev.as_arr();
            match arr[0].as_str() {
                "is_file" if arr[1].as_str().contains("CHECKPOINT_COMPLETE") => {
                    assert_eq!(PathBuf::from(arr[1].as_str()), expected_marker, "{cid}");
                }
                "copy_file" => {
                    assert_eq!(
                        PathBuf::from(arr[2].as_str()),
                        model_home.lt_hashes_path(height),
                        "{cid}"
                    );
                }
                "write_height" => {
                    assert_eq!(arr[1].as_u64(), height, "{cid}");
                    assert_eq!(
                        PathBuf::from(arr[2].as_str()),
                        PathBuf::from(format!("{home_str}/{COPY_HEIGHT_FILE}")),
                        "{cid}"
                    );
                }
                _ => {}
            }
        }
    }

    // Now replay the exact scenario on an isolated real filesystem fixture through `DbHome::restore_evm_checkpoint_staged`!
    let tmp = TempDir::new(cid);
    let sel_dir = tmp.path().join("selected");
    fs::create_dir_all(sel_dir.join("EvmState")).unwrap();
    fs::write(sel_dir.join("EvmState/data"), b"state").unwrap();
    if case.field("src_hashes_is_file").as_bool() {
        fs::write(sel_dir.join(LT_HASHES_FILENAME), b"[]").unwrap();
    }

    let live_root = tmp.path().join("live_home");
    let mkdir_err = case.field("mkdir_err").as_opt_str();
    if case.field("home_is_dir").as_bool() {
        fs::create_dir_all(&live_root).unwrap();
    } else if mkdir_err.is_some() {
        // Place a regular file at live_root so `create_dir_all(live_root)` fails!
        fs::write(&live_root, b"blocking-file").unwrap();
    }

    let db = DbHome::new(&live_root).unwrap();
    let ckpt_dir = db.checkpoint_dir_for_height(height);
    let marker_path = RocksDbShard::EvmState.checkpoint_complete_marker_path(&ckpt_dir);
    if case.field("marker_exists").as_bool() {
        fs::create_dir_all(&ckpt_dir).unwrap();
        fs::write(&marker_path, b"").unwrap();
    }
    if case.field("sidecar_err").as_opt_str().is_some() {
        // Block destination lt_hashes.json with a directory so fs::copy exhausts retries!
        fs::create_dir_all(db.lt_hashes_path(height)).unwrap();
    }

    let selected = CheckpointCandidate {
        height,
        path: if sel_str.ends_with('/') {
            let mut p = sel_dir.clone();
            p.push("");
            p
        } else {
            sel_dir.clone()
        },
    };

    let fail_copy1 = case.field("fail_copy1").as_opt_str().is_some();
    let fail_copy2 = case.field("fail_copy2").as_opt_str().is_some();
    let touch_err = case.field("touch_err").as_opt_str().is_some();
    let height_err = case.field("height_err").as_opt_str().is_some();

    let mut copy_count = 0usize;
    let mut pub_targets: Vec<PathBuf> = Vec::new();
    let mut sidecar_waits: Vec<u64> = Vec::new();
    let mut seq = 0usize;
    let mut staging = Staging::new(tmp.path().join("stage").to_str().unwrap()).with_names(|| {
        seq += 1;
        format!("s_{seq}")
    });

    let res = db.restore_evm_checkpoint_staged(
        &selected,
        mode,
        &mut staging,
        |cmd: Command| {
            assert_eq!(cmd.get_program(), "cp", "{cid}");
            let args: Vec<PathBuf> = cmd.get_args().map(PathBuf::from).collect();
            assert_eq!(args.len(), 3, "{cid}");
            assert_eq!(args[0], PathBuf::from("-al"), "{cid}");
            if sel_str.ends_with('/') {
                assert!(
                    args[1]
                        .as_os_str()
                        .as_encoded_bytes()
                        .ends_with(b"//EvmState"),
                    "{cid}: trailing slash must be preserved"
                );
            }
            copy_count += 1;
            if copy_count == 1 {
                assert_eq!(args[2], live_root, "{cid}");
                if fail_copy1 {
                    return RestoreCopyOutcome::Status(ExitStatus::from_raw(1 << 8))
                        .into_result("cp1");
                }
            } else {
                assert_eq!(copy_count, 2, "{cid}");
                assert_eq!(args[2], ckpt_dir.join("EvmState"), "{cid}");
                if fail_copy2 {
                    return RestoreCopyOutcome::Status(ExitStatus::from_raw(1 << 8))
                        .into_result("cp2");
                }
            }
            fs::create_dir_all(&args[2])?;
            Ok(())
        },
        |cmd: Command| {
            assert_eq!(cmd.get_program(), "mv", "{cid}");
            let args: Vec<PathBuf> = cmd.get_args().map(PathBuf::from).collect();
            assert_eq!(args.len(), 2, "{cid}");
            let dst = args[1].clone();
            pub_targets.push(dst.clone());
            if dst == marker_path && touch_err {
                return Err(io::Error::other("touch denied"));
            }
            if dst == live_root.join(COPY_HEIGHT_FILE) && height_err {
                return Err(io::Error::other("height denied"));
            }
            fs::rename(&args[0], &dst)
        },
        |d| sidecar_waits.push(d.as_secs()),
    );

    let expected_copies = expected_events
        .iter()
        .filter(|e| e.as_arr()[0].as_str() == "copy_dir")
        .count();
    assert_eq!(
        copy_count, expected_copies,
        "{cid}: copy_dir count mismatch"
    );

    let expected_touch = expected_events
        .iter()
        .any(|e| e.as_arr()[0].as_str() == "touch");
    let expected_height = expected_events
        .iter()
        .any(|e| e.as_arr()[0].as_str() == "write_height");
    let expected_sidecar_ok = expected_events
        .iter()
        .any(|e| e.as_arr()[0].as_str() == "copy_file" && e.as_arr()[4].as_bool());

    if expected_status == "panic" {
        let err = res
            .err()
            .unwrap_or_else(|| panic!("{cid}: expected fatal error matching #115 panic"));
        if case.field("sidecar_err").as_opt_str().is_some() {
            assert_eq!(
                sidecar_waits,
                vec![1, 5, 30],
                "{cid}: sidecar retry delays mismatch"
            );
            assert!(
                err.to_string().contains("sleep_retry retried copy_file"),
                "{cid}: unexpected sidecar error: {err}"
            );
        }
        assert!(
            !live_root.join(COPY_HEIGHT_FILE).exists(),
            "{cid}: fatal restore failure must prevent cp_checkpoint_height write"
        );
    } else {
        let writes = res.unwrap_or_else(|e| panic!("{cid}: expected Ok restore: {e}"));
        assert_eq!(
            writes.marker.is_some(),
            expected_touch,
            "{cid}: marker touch mismatch"
        );
        if let Some(m_res) = writes.marker {
            assert_eq!(
                m_res.is_err(),
                touch_err,
                "{cid}: marker error state mismatch"
            );
        }
        assert_eq!(
            writes.height.is_err(),
            height_err,
            "{cid}: height error state mismatch"
        );
        assert!(
            expected_height,
            "{cid}: successful restore must publish height"
        );
        if !height_err {
            assert_eq!(
                fs::read_to_string(live_root.join(COPY_HEIGHT_FILE)).unwrap(),
                height.to_string(),
                "{cid}: cp_checkpoint_height contents mismatch"
            );
        }
        assert_eq!(
            db.lt_hashes_path(height).is_file(),
            expected_sidecar_ok,
            "{cid}: sidecar file presence mismatch"
        );
        assert!(
            sidecar_waits.is_empty(),
            "{cid}: unexpected sidecar retries"
        );
    }
}

#[test]
fn replay_all_115_db_home_maintenance_and_restore_vectors() {
    let text = fs::read_to_string(vectors_path()).expect("read vectors.jsonl");
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        53,
        "expected 53 total emulated vectors in vectors.jsonl"
    );

    let mut maint_n = 0usize;
    let mut restore_n = 0usize;
    let mut read_lt_n = 0usize;

    for line in lines {
        let row = Parser::parse(line);
        let case = row.field("case");
        let expected = row.field("expected");
        match case.field("target").as_str() {
            "maint_38c51f0" => {
                maint_n += 1;
                check_maint_vector(case, expected);
            }
            "restore_44681e0" => {
                restore_n += 1;
                check_restore_vector(case, expected);
            }
            "read_lt_422e730" => {
                read_lt_n += 1;
            }
            other => panic!("unexpected target {other:?}"),
        }
    }

    assert_eq!(maint_n, 15);
    assert_eq!(restore_n, 16);
    assert_eq!(read_lt_n, 22);
}

#[test]
fn maint_is_dir_recheck_skips_non_dir_tail_and_restore_copy_status_checks_full_word() {
    // Directly verifies the `if path.is_dir()` recheck guard in `maintenance.rs` and
    // `status.into_raw() == 0` in `RestoreCopyOutcome::into_result`.
    let tmp = TempDir::new("recheck_and_status");
    let db = DbHome::new(tmp.path()).unwrap();
    let outer = db.checkpoint_subdir();
    for h in ["10", "5", "2"] {
        let d = outer.join(h);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("CHECKPOINT_COMPLETE_EVMSTATE"), b"").unwrap();
    }
    let mut visited = Vec::new();
    db.prune_checkpoints_with(
        1,
        |p| {
            let name = p.file_name().unwrap().to_str().unwrap().to_owned();
            visited.push(name.clone());
            if name == "5" {
                // Convert "2" from a directory to a regular file before the loop visits it.
                fs::remove_dir_all(outer.join("2")).unwrap();
                fs::write(outer.join("2"), b"not-a-dir").unwrap();
            }
            Ok(())
        },
        |_| panic!("unexpected sleep"),
    )
    .unwrap();
    assert_eq!(visited, vec!["5"]);

    assert!(
        RestoreCopyOutcome::Status(ExitStatus::from_raw(0))
            .into_result("cp")
            .is_ok()
    );
    assert!(
        RestoreCopyOutcome::Status(ExitStatus::from_raw(9))
            .into_result("cp")
            .is_err()
    );
}
