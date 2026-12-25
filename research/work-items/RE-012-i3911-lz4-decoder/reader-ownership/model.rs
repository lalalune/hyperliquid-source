//! RE-012 #3911. Observable ownership events at the compressed frame boundary.
use std::fmt::Write;

#[derive(Clone, Copy, Debug)]
enum Exit {
    DecoderUnwind,
    Error,
    RecorderUnwind,
    Success,
}

fn events(exit: Exit, encoded: usize, decoded: usize, owned: bool) -> String {
    let mut log = String::new();
    let has_output = matches!(exit, Exit::Success | Exit::RecorderUnwind);
    if has_output {
        write!(log, "record({decoded},{encoded}) ").unwrap();
    }
    if matches!(exit, Exit::RecorderUnwind) && decoded != 0 {
        log.push_str("free-output ");
    }
    if encoded != 0 && (!matches!(exit, Exit::Success) || owned) {
        log.push_str("free-input ");
    }
    log.push_str(match exit {
        Exit::Success => "ready-ok",
        Exit::Error => "ready-err",
        _ => "poison-resume",
    });
    log
}

fn main() {
    for exit in [
        Exit::DecoderUnwind,
        Exit::Error,
        Exit::RecorderUnwind,
        Exit::Success,
    ] {
        for encoded in [0, 9] {
            for &decoded in match exit {
                Exit::DecoderUnwind | Exit::Error => &[0][..],
                _ => &[0, 37][..],
            } {
                for &owned in if matches!(exit, Exit::Success) {
                    &[false, true][..]
                } else {
                    &[true][..]
                } {
                    println!(
                        "{exit:?} {encoded} {decoded} {} {}",
                        owned as u8,
                        events(exit, encoded, decoded, owned)
                    );
                }
            }
        }
    }
}
