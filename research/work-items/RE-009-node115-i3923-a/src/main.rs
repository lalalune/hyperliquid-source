use daily_archive_115::{ArchiveIo, Stop, archive};
use node115_abci::engine::EvmCheckpointEntry;
use std::{
    cell::RefCell,
    fs,
    io::{self, BufRead},
    path::{Path, PathBuf},
    process::Command,
};

struct Fixture {
    dir: PathBuf,
    mode: String,
    trace: RefCell<Vec<String>>,
}

impl Fixture {
    fn record(&self, s: String) {
        self.trace.borrow_mut().push(s);
    }
    fn file(&self, name: &str) {
        fs::write(self.dir.join(name), []).unwrap();
    }
}

impl ArchiveIo for Fixture {
    type Error = &'static str;
    fn paths(&self, a: u64, b: u64) -> (PathBuf, PathBuf) {
        self.record(format!("range={a}-{b}"));
        (self.dir.join("stage"), self.dir.join("final"))
    }
    fn run(&self, cmd: &Command) -> Result<(), Self::Error> {
        assert_eq!(cmd.get_program(), "tar");
        let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
        assert_eq!(
            &args[..4],
            ["--exclude=**/TAR_COMPLETE", "-C", "db/checkpoint", "-cf"]
        );
        assert_eq!(Path::new(args[4]), self.dir.join("stage"));
        self.record(format!("tar={}", args[5..].join(",")));
        if self.mode == "fail" {
            return Err("command-error");
        }
        if self.mode != "missing" {
            self.file("stage")
        }
        Ok(())
    }
    fn prepare(&self, dest: &Path) -> Result<(), Self::Error> {
        assert_eq!(dest, self.dir.join("final"));
        self.record("prepare".into());
        if self.mode == "race" {
            self.file("final")
        }
        Err("prepare")
    }
    fn remove(&self, stage: &Path) -> Result<(), Self::Error> {
        assert_eq!(stage, self.dir.join("stage"));
        self.record("remove".into());
        Err("remove")
    }
    fn promote(&self, stage: &Path, dest: &Path) -> Result<(), Self::Error> {
        assert_eq!(stage, self.dir.join("stage"));
        assert_eq!(dest, self.dir.join("final"));
        self.record("promote".into());
        Err("move")
    }
    fn mark(&self, path: &str) -> Result<(), Self::Error> {
        self.record(path.into());
        Err("marker")
    }
}

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    for (index, line) in io::stdin().lock().lines().enumerate() {
        let line = line.unwrap();
        let mut fields = line.split('|');
        let mode = fields.next().unwrap().to_string();
        let names = fields.next().unwrap().split(',').collect();
        let rows = fields
            .next()
            .unwrap()
            .split_terminator(',')
            .enumerate()
            .map(|(i, h)| EvmCheckpointEntry {
                dir: format!("d{i}"),
                height: h.parse().unwrap(),
            })
            .collect();
        let fixture = Fixture {
            dir: root.join(index.to_string()),
            mode,
            trace: RefCell::default(),
        };
        fs::create_dir(&fixture.dir).unwrap();
        if fixture.mode == "existing" {
            fixture.file("final")
        }
        if fixture.mode == "directory" {
            fs::create_dir(fixture.dir.join("final")).unwrap()
        }
        match archive(Path::new("db"), rows, &names, &fixture) {
            Ok(v) => fixture.record(format!("ok={}", v.join(","))),
            Err(Stop::Command(e)) => fixture.record(e.into()),
            Err(Stop::LargeSortRequired) => fixture.record("large".into()),
        }
        println!("{}", fixture.trace.into_inner().join(" "));
    }
}
