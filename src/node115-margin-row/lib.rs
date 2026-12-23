#![no_std]
//! Selected-row arithmetic points and their returning diagnostic paths.
//! No lookup, caller reachability or whole-risk API.
use core::num::NonZeroU8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    Normal(u64),
    SubtractionDiagnosticBoundary,
    DoublingDiagnosticBoundary,
}

/// Fresh selected row at0x38b5592; b0 is outside the native division premise.
pub fn first_selected_row(n: u64, b: NonZeroU8, c: u64) -> Observation {
    let quotient = n / (2 * u64::from(b.get()));
    match quotient.checked_sub(c) {
        Some(value) => Observation::Normal(value),
        None => Observation::SubtractionDiagnosticBoundary,
    }
}

/// Fresh selected row at0x38b53e3; stop before the actual doubling diagnostic.
pub fn second_selected_row(n: u64, b: NonZeroU8, c: u64) -> Observation {
    if n >= (1_u64 << 63) {
        return Observation::DoublingDiagnosticBoundary;
    }
    second_finish(n * 2, b, c)
}

/// Independent fresh row at0x38b5475. The original MOV sets the numerator base.
/// This does not assert that an opaque diagnostic returned or preserved a row.
pub fn post_doubling_point(b: NonZeroU8, c: u64) -> Observation {
    second_finish(u64::MAX, b, c)
}

fn second_finish(base: u64, b: NonZeroU8, c: u64) -> Observation {
    let product = (4 * u64::from(b.get())).saturating_mul(c);
    let Some(numerator) = base.checked_sub(product) else {
        return Observation::SubtractionDiagnosticBoundary;
    };
    Observation::Normal(numerator / (6 * u64::from(b.get())))
}

/// Access to one selected row across a normally returning report.
/// Reads are stable between reports. Each report may change the row fields.
/// The arguments are the recorder key and the file and line it retains.
pub trait SelectedRow {
    fn leverage(&self) -> NonZeroU8;
    fn deduction(&self) -> u64;
    fn report(&mut self, kind: u8, file: &'static str, line: u32);
}

fn report(row: &mut impl SelectedRow) {
    row.report(0, "l1/src/qtys/impl_ntl.rs", 26);
}

/// From 0x38b5592. A borrow returns zero without another row access.
pub fn maintenance(n: u64, row: &mut impl SelectedRow) -> u64 {
    match first_selected_row(n, row.leverage(), row.deduction()) {
        Observation::Normal(value) => value,
        Observation::SubtractionDiagnosticBoundary => {
            report(row);
            0
        }
        Observation::DoublingDiagnosticBoundary => unreachable!(),
    }
}

/// From 0x38b53e3. Doubling can report before either field is read.
/// On subtraction borrow only the divisor byte is fetched again.
pub fn backstop(n: u64, row: &mut impl SelectedRow) -> u64 {
    let base = match n.checked_mul(2) {
        Some(value) => value,
        None => {
            report(row);
            u64::MAX
        }
    };
    match second_finish(base, row.leverage(), row.deduction()) {
        Observation::Normal(value) => value,
        Observation::SubtractionDiagnosticBoundary => {
            report(row);
            // 0x38b5417 reloads leverage even though the dividend is zero.
            let _ = row.leverage();
            0
        }
        Observation::DoublingDiagnosticBoundary => unreachable!(),
    }
}

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests {
    use super::*;
    include!("../../research/work-items/RE-007-margin-row-115/client_fixture.rs");
    #[test]
    fn frozen_original_points() {
        for line in
            include_str!("../../research/work-items/RE-007-margin-row-115/target-smoke.tsv").lines()
        {
            let (input, expected) = line.rsplit_once('\t').unwrap();
            assert_eq!(adapt(input), expected);
        }
    }
    #[test]
    fn independent_fresh_post_diagnostic_row() {
        let b = NonZeroU8::new(1).unwrap();
        assert_eq!(
            second_selected_row(0, b, 1 << 62),
            Observation::SubtractionDiagnosticBoundary
        );
        assert_eq!(post_doubling_point(b, 1 << 62), Observation::Normal(0));
    }
}
