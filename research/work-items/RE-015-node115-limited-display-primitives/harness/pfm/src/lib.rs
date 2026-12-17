//! LimitedDisplay Debug monomorphs for primitive fields (node 115 FDEs 0x41ca300, 0x41ca580, 0x41ca700). MIT.
mod limited_display;
use limited_display::LimitedDisplay;

/// Format three primitive diagnostic fields through the 10,000-byte bounded Debug writer.
pub fn bounded_debug_fields(flag: bool, ratio: f64, count: u64) -> [String; 3] {
    [
        format!("{:?}", LimitedDisplay(&flag)),
        format!("{:?}", LimitedDisplay(&ratio)),
        format!("{:?}", LimitedDisplay(&count)),
    ]
}
