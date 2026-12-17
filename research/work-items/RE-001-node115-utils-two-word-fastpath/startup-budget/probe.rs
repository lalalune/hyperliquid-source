#[rustfmt::skip]
#[path = "../../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;

#[inline(never)]
fn render(label: &str, message: &str, warn: bool) -> String {
    let stamp = "2026-01-01T00:00:00.000Z";
    if warn {
        format!(
            "{stamp} WARN >>> {label} @@ {}\n\n",
            LimitedDisplay(format_args!("{message}"))
        )
    } else {
        format!(
            "{stamp} ERROR >>> {label} @@ {}\n\n",
            LimitedDisplay(format_args!("failed to parse hl-node args: {message}"))
        )
    }
}
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (kind, msg) = line.split_once(' ').unwrap();
        let out = render("node.fixture", msg, kind == "warn");
        println!("{out:?}");
    }
}
