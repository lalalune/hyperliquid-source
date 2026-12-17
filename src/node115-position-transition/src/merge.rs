//! Position pair arithmetic at node #115 ELF VA 0x448b9d0.

/// The last word stays with the destination even when the header is replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Position {
    pub header: [u8; 16],
    pub size: i64,
    pub adjustments: [i64; 3],
    pub value: u64,
    pub tail: [u8; 8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Saturation {
    Value,
    GrossSize,
    Size,
    Adjustment(usize),
}

impl Position {
    /// Merge an incoming position, reporting each overflowing add in order.
    /// The reporting hook models normal returns from slot 0x64e4ea8.
    pub fn merge(&mut self, incoming: &Self, mut report: impl FnMut(Saturation)) {
        if self.size == 0 {
            self.header = incoming.header;
        }
        let value = self.value.checked_add(incoming.value).unwrap_or_else(|| {
            report(Saturation::Value);
            u64::MAX
        });
        let gross = self
            .size
            .unsigned_abs()
            .checked_add(incoming.size.unsigned_abs())
            .unwrap_or_else(|| {
                report(Saturation::GrossSize);
                u64::MAX
            });
        self.size = self.size.checked_add(incoming.size).unwrap_or_else(|| {
            report(Saturation::Size);
            self.size.saturating_add(incoming.size)
        });

        // Quantize the unit value before scaling by the net size. The target
        // discards even a representable product equal to i64::MAX.
        self.value = value
            .checked_div(gross)
            .and_then(|unit| unit.checked_mul(self.size.unsigned_abs()))
            .filter(|&v| v < i64::MAX as u64)
            .unwrap_or(0);
        for (i, (dst, src)) in self
            .adjustments
            .iter_mut()
            .zip(incoming.adjustments)
            .enumerate()
        {
            *dst = dst.checked_add(src).unwrap_or_else(|| {
                report(Saturation::Adjustment(i));
                dst.saturating_add(src)
            });
        }
    }
}
