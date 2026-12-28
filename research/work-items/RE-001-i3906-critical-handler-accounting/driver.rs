//! RE-001 #3906. Independent Rust probe. All callbacks use synthetic data.
use node115_base::critical_handler::{
    Context, CriticalHandler, Message, Outcome, Settings, SiteStats,
};
use node115_base::lock_id::CodeLocation;
use node115_base::time::{NaiveDateTime, from_unix_millis};
use std::fmt;
use std::io::{self, Write};

const SITE: CodeLocation = CodeLocation {
    fln: "case",
    line: 10,
};

struct Probe {
    tag: u8,
    ignore: bool,
    events: String,
}

impl Context for Probe {
    fn ignored(&mut self, time: &NaiveDateTime, text: &str) -> bool {
        assert_eq!(text, format!("{time} label=L: event"));
        self.events.push('m');
        self.ignore
    }

    fn aws_name_tag(&mut self) -> u8 {
        self.events.push('c');
        self.tag
    }

    fn report(&mut self, text: fmt::Arguments<'_>, count: Option<u64>) {
        if let Some(n) = count {
            assert_eq!(
                text.to_string(),
                "label=L: event (not alerting because alerted recently)"
            );
            self.events.push_str(&format!("d{n}"));
        } else {
            assert_eq!(
                text.to_string(),
                "Alerting if slack configured: label=L: event "
            );
            self.events.push('p');
        }
    }

    fn reload_ignore_rules(&mut self) {
        self.events.push('r');
    }
}

#[inline(never)]
fn run(
    h: &mut CriticalHandler,
    p: &mut Probe,
    config: &Settings<'_>,
    event: Message<'_>,
) -> Outcome {
    h.handle(event, config, p)
}

fn main() {
    assert_eq!(size_of::<(CodeLocation, SiteStats, bool)>(), 88);
    assert_eq!(size_of::<(CodeLocation, SiteStats)>(), 80);
    assert_eq!(std::mem::offset_of!(SiteStats, count), 24);
    assert_eq!(std::mem::offset_of!(SiteStats, first_time), 32);
    assert_eq!(std::mem::offset_of!(SiteStats, last_time), 44);
    let mut out = io::BufWriter::new(io::stdout().lock());
    for tag in 0..=u8::MAX {
        for bits in 0..8 {
            for phase in 0..4 {
                for mode in 0..5 {
                    let config = Settings {
                        label: "L",
                        is_production: mode >= 2,
                        crash_on_crit: mode == 1,
                        destinations: match mode {
                            3 => [None, None],
                            4 => [Some(""), Some("")],
                            _ => [Some("A"), Some("B")],
                        },
                    };
                    let mut h = CriticalHandler::default();
                    let mut p = Probe {
                        tag: 33,
                        ignore: false,
                        events: String::new(),
                    };
                    let event = |ms| Message {
                        site: SITE,
                        time: from_unix_millis(ms).unwrap(),
                        first: bits & 1 != 0,
                        second: bits & 2 != 0,
                        body: format_args!("event"),
                    };
                    // Establish the timer state without reporting or crashing.
                    let warm = Settings {
                        is_production: false,
                        crash_on_crit: false,
                        ..config
                    };
                    for _ in 0..phase {
                        let _ = run(&mut h, &mut p, &warm, event(0));
                    }
                    p.tag = tag;
                    p.ignore = bits & 4 != 0;
                    p.events.clear();
                    let ms = if phase == 3 { 1001 } else { 0 };
                    let result = match run(&mut h, &mut p, &config, event(ms)) {
                        Outcome::NoDelivery => "-".to_owned(),
                        Outcome::CrashAfter(wait) => format!("C{}", wait.as_secs()),
                        Outcome::Deliver { destination, text } => {
                            assert_eq!(text, format!("{} label=L: event", event(ms).time));
                            format!("+{destination}")
                        }
                    };
                    let (row, ignored) = h.site(SITE).unwrap();
                    let selected = h.selected(SITE).map_or(0, |s| s.count);
                    writeln!(
                        out,
                        "{tag} {bits} {phase} {mode} {} {result} {} {} {} {} {selected}",
                        p.events,
                        h.total(true),
                        h.total(false),
                        row.count,
                        *ignored as u8
                    )
                    .unwrap();
                }
            }
        }
    }
}
