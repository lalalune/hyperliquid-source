//! Isolated monitor driver. Only this temporary directory receives file writes.
use node_runtime::{
    Chain,
    time_lock::{TimeLockAlerter, TimeLockIo, VerifiedCandidate, VisorKind},
};
use std::{
    env, fs,
    io::{self, BufRead},
    path::PathBuf,
};

const HASH: &str = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
const NOW: &str = "2026-07-05T12:34:56.123456789";
const TIMES: [&str; 6] = [
    NOW,
    "2026-07-02T12:34:56.123456789",
    "2026-07-02T12:34:56.123456790",
    "2026-07-02T12:34:56.123456788",
    "2026-07-06T12:34:56.123456789",
    "+262142-12-31T23:59:59",
];

fn record(code: u8) -> String {
    if code == 255 {
        return "{".into();
    }
    let mut hash = HASH.to_string();
    if code & 4 != 0 {
        hash.replace_range(63.., "1");
    }
    format!(
        "{{\n  \"seen_time\": \"{}\",\n  \"binary_hash\": \"0x{}\",\n  \"socially_verified\": {},\n  \"quorum_verified\": {}\n}}",
        TIMES[code as usize >> 3],
        hash,
        code & 1 != 0,
        code & 2 != 0
    )
}

struct Adapter<'a> {
    dir: PathBuf,
    latest: &'a str,
    failure: &'a str,
    quorum: bool,
    events: Vec<String>,
}

impl TimeLockIo for Adapter<'_> {
    fn latest_index(&mut self, c: Chain, name: &str) -> Result<u64, String> {
        self.events.push(format!("L{}:{name}", c as u8));
        self.latest.parse().map_err(|_| "latest".into())
    }
    fn verify_candidate(
        &mut self,
        c: Chain,
        name: &str,
        i: u64,
        last: u64,
    ) -> Result<VerifiedCandidate, String> {
        self.events.push(format!("C{}:{name}:{i}/{last}", c as u8));
        if self.failure == format!("F{i}") || self.failure == format!("V{i}") {
            return Err("candidate".into());
        }
        Ok(VerifiedCandidate {
            binary_hash: std::array::from_fn(|i| {
                u8::from_str_radix(&HASH[i * 2..i * 2 + 2], 16).unwrap()
            }),
            quorum_verified: self.quorum,
        })
    }
    fn discard_candidate(&mut self) {
        self.events.push("D".into())
    }
    fn active_binary(&mut self, url: &str, dest: &str) -> Result<Vec<u8>, String> {
        self.events.push(format!("B{url}:{dest}"));
        if matches!(self.failure, "R" | "U" | "P") {
            Err("fetch".into())
        } else {
            Ok(vec![])
        }
    }
    fn save(&mut self, path: &str, text: &str) -> Result<(), String> {
        let path = PathBuf::from(path);
        assert_eq!(path.parent(), Some(self.dir.as_path()));
        let file = path.file_name().unwrap().to_str().unwrap();
        if file == "active" {
            self.events.push(format!("A{text}"));
            if self.failure == "W" {
                return Err("write".into());
            }
        } else {
            let n = file.strip_suffix(".json").unwrap();
            assert_eq!(text, record(2 * u8::from(self.quorum)));
            self.events.push(format!("S{n}:{}", u8::from(self.quorum)));
            if self.failure == format!("S{n}") {
                return Err("write".into());
            }
        }
        fs::write(path, text).map_err(|e| e.to_string())
    }
    fn warn(&mut self, msg: String) {
        let code = if msg.starts_with("could not fetch latest index") {
            "l"
        } else if msg.starts_with("could not verify candidate") {
            "v"
        } else if msg.starts_with("could not save new index") {
            "w"
        } else if msg.starts_with("could not save ") {
            "s"
        } else if msg.starts_with("could not parse ") {
            "p"
        } else if msg.starts_with("[URGENT ERROR TO CIRCULATE WITH VALIDATORS]") {
            if msg.contains("bad time lock for 0xc5d2…a470:") {
                "t"
            } else if msg.contains("active binary not socially verified: 0xc5d2…a470") {
                "n"
            } else if msg.contains("active visor does not have corresponding time lock") {
                "m"
            } else if msg.contains("fetch") {
                "b"
            } else {
                panic!("{msg}")
            }
        } else if msg.starts_with("[URGENT RELEASES TO VERIFY] visor index to error: {") {
            let issues = msg.split_once('{').unwrap().1.split_once("} @@").unwrap().0;
            self.events.push(format!(
                "I{}",
                issues
                    .split(", ")
                    .filter_map(|part| {
                        let (n, msg) = part.split_once(": \"")?;
                        Some(format!(
                            "{n}{}",
                            if msg.starts_with("could not load") {
                                "x"
                            } else {
                                "u"
                            }
                        ))
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            return;
        } else {
            panic!("{msg}")
        };
        if matches!(code, "s" | "p" | "v") {
            let n = msg.rsplit_once("[index: ").unwrap().1.trim_end_matches(']');
            self.events.push(format!("{code}{n}"));
        } else {
            self.events.push(code.into());
        }
    }
    fn log_verified(&mut self, ts: &str, msg: String) {
        assert_eq!(ts, "2026-07-05T12:34:56.123Z");
        let (_, suffix) = msg.split_once("[active_index: ").unwrap();
        let (old, new) = suffix.split_once("] @ [new_active_index: ").unwrap();
        self.events
            .push(format!("G{old}/{}", new.trim_end_matches(']')));
    }
}

fn main() {
    let tmp = env::temp_dir().join(format!("monitor-compare-{}", std::process::id()));
    fs::create_dir(&tmp).unwrap();
    for line in io::stdin().lock().lines().map(Result::unwrap) {
        let args = line.split('\t').collect::<Vec<_>>();
        let [c, t, last, active, latest, q, fail, base, files] = args[..] else {
            panic!()
        };
        let target = [VisorKind::HlVisor, VisorKind::PublisherVisor][t.parse::<usize>().unwrap()];
        let dir = tmp.join("hyperliquid_data").join(if t == "0" {
            "visor_time_lock"
        } else {
            "publisher_visor_time_lock"
        });
        fs::create_dir_all(&dir).unwrap();
        if files != "-" {
            for pair in files.split(',') {
                let (n, code) = pair.split_once(':').unwrap();
                n.parse::<u64>().unwrap();
                fs::write(dir.join(format!("{n}.json")), record(code.parse().unwrap())).unwrap();
            }
        }
        let mut io = Adapter {
            dir,
            latest,
            failure: fail,
            quorum: q == "1",
            events: vec![],
        };
        let mut task = TimeLockAlerter {
            target,
            chain: [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]
                [c.parse::<usize>().unwrap()],
            last_index: last.parse().unwrap(),
            active_index: active.parse().unwrap(),
        };
        let url = (base != "-").then_some(base);
        task.poll(tmp.to_str().unwrap(), url, &mut io, || NOW.parse().unwrap());
        println!(
            "{}\t{}\t{}",
            task.last_index,
            task.active_index,
            io.events.join("|")
        );
        fs::remove_dir_all(io.dir).unwrap();
    }
    fs::remove_dir_all(tmp).unwrap()
}
