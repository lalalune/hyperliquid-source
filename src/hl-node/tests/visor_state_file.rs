#![cfg(target_os = "linux")]
//! `node save visor_abci_state` in real processes: the file and the hourly
//! lines for the supervisor, and the end of the node when it cannot write.
//! RE-012-i3927-visor-state-thread. Takes about 30 s.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use hl_node::engine::NodeBlock;
use serde_json::Value;

mod node_processes;
use node_processes::Dir;

struct Running(Child, Receiver<String>);

impl Running {
    fn start(dir: &Dir, mode: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args(["--chain", "Testnet", mode, "--data-dir", "data", "--http-bind", "127.0.0.1:0"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (send, lines) = channel();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        thread::spawn(move || stderr.lines().map_while(Result::ok).try_for_each(|line| send.send(line)));
        Self(child, lines)
    }

    fn until(&self, text: &str) -> String {
        let end = Instant::now() + Duration::from_secs(60);
        while let Ok(line) = self.1.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if line.contains(text) {
                return line;
            }
        }
        panic!("{text:?} not printed")
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The lines of all hours.
fn history(dir: &Dir) -> Vec<Value> {
    let mut files: Vec<_> = fs::read_dir(dir.0.join("data/data/visor_abci_states/hourly"))
        .unwrap()
        .flat_map(|day| fs::read_dir(day.unwrap().path()).unwrap())
        .map(|file| file.unwrap().path())
        .collect();
    files.sort_by_key(|path| fs::metadata(path).unwrap().modified().unwrap());
    let text: String = files.iter().map(|path| fs::read_to_string(path).unwrap()).collect();
    text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

/// The next content of the file.
fn next(path: &Path, last: &str) -> String {
    for _ in 0..300 {
        match fs::read_to_string(path) {
            Ok(text) if text != last => return text,
            _ => thread::sleep(Duration::from_millis(100)),
        }
    }
    panic!("{} does not change", path.display())
}

fn time(value: &Value) -> chrono::NaiveDateTime {
    value.as_str().unwrap().parse().unwrap()
}

#[test]
fn the_supervisor_gets_the_state_and_a_failed_write_ends_the_node() {
    let dir = Dir::new("visor-state");
    let mut engine = dir.open();
    for height in 1..=2 {
        let block =
            NodeBlock { height, round: height, proposer_id: 0, tx_payload: vec![], evm_kvs_writes: vec![] };
        engine.apply_block(block).unwrap();
    }
    engine.set_hardfork_height(Some(50_000));
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let mut node = Running::start(&dir, "run-non-validator");
    let path = dir.0.join("data/hyperliquid_data/visor_abci_state.json");
    let first = next(&path, "");
    let texts = [next(&path, &first), first];
    let [second, first] = texts.each_ref().map(|text| {
        let state: Value = serde_json::from_str(text).unwrap();
        let wall = state["wall_clock_time"].as_str().unwrap();
        let expected = format!(
            r#"{{
  "hardfork_version": 1,
  "initial_height": 0,
  "height": 2,
  "scheduled_freeze_height": 50000,
  "consensus_time": "1970-01-01T00:00:00",
  "wall_clock_time": "{wall}"
}}"#
        );
        assert_eq!(*text, expected);
        state
    });
    let pause = time(&second["wall_clock_time"]) - time(&first["wall_clock_time"]);
    assert!((5_000..7_000).contains(&pause.num_milliseconds()), "{pause}");

    // A file where the directory should be.
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path.parent().unwrap(), b"").unwrap();
    node.until("called `Result::unwrap()` on an `Err` value: ");
    node.until("WARN thread_spawn_forever crashing process name=node save visor_abci_state:");
    let warned = Instant::now();
    let report = node.until("Ok(");
    assert!(report.starts_with(r#"Ok("crashing because thread_spawn_forever ended with error, err=called "#), "{report}");
    // The thread flushed its lines when it ended. The failed pass has none.
    let lines = history(&dir);
    assert_eq!(lines.len(), 2);
    for (line, state) in lines.iter().zip([first, second]) {
        let [written, stored] = line.as_array().unwrap().as_slice() else { panic!("{line}") };
        assert_eq!(*stored, state);
        // The line has its own time, taken after the file was replaced.
        assert!(time(written) > time(&state["wall_clock_time"]));
    }
    assert_eq!(node.0.wait().unwrap().code(), Some(1));
    let grace = warned.elapsed().as_secs_f64();
    assert!((19.5..30.0).contains(&grace), "{grace}");
}
