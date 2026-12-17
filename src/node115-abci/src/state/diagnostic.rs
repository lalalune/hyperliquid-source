//! Formatting shared by the state save diagnostics in node #115.
use std::fmt::{self, Write};

#[path = "../../../node115-base/src/limited_display.rs"]
mod limited_display;
pub(crate) use limited_display::LimitedDisplay;

pub(crate) struct Quoted<T>(pub T);

impl<T: fmt::Debug> fmt::Display for Quoted<T> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, out)
    }
}

/// Write the periodic link warning after the caller supplies the wall time and node label.
/// Each field gets its own byte budget. The message is a literal fmt::Arguments value.
pub fn write_link_warning(
    out: &mut dyn Write,
    time: &str,
    label: &str,
    desc: &str,
    periodic_fln: &String,
    fln: &String,
    height: u64,
) -> fmt::Result {
    write!(
        out,
        "{time} WARN >>> {label} @@ {} @@ [desc: {}] @ [periodic_fln: {}] @ [fln: {}] @ [height: {}]\n\n",
        LimitedDisplay(format_args!("linked abci state")),
        LimitedDisplay(Quoted(&desc)),
        LimitedDisplay(Quoted(periodic_fln)),
        LimitedDisplay(Quoted(fln)),
        LimitedDisplay(Quoted(&height)),
    )
}
