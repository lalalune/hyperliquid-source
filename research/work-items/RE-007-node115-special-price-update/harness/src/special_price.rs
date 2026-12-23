//! Two special prices of the exchange state that an action sets as text.
use crate::state::State;
use l1err::L1Error;
use number::{check_length, to_number};

impl<const A: usize, const B: usize> State<A, B> {
    fn holds(&mut self, native: bool, px: f64, old_px: f64) -> bool {
        let clearinghouse = self.clearinghouses.main_dex();
        oracle::holds(&mut clearinghouse.oracle, &self.time, self.chain, native, px, old_px, &clearinghouse.meta)
    }

    /// The compared function. No text means no change.
    #[inline(never)]
    fn set_special_price(&mut self, native: bool, text: Option<&String>) -> Result<(), L1Error> {
        let Some(text) = text else { return Ok(()) };
        let px = to_number(check_length(text, |text| text.len())?)?;
        if !px.is_finite() || px <= 0. {
            return Err(L1Error::BadPrice);
        }
        if native {
            if self.holds(true, px, self.native_px) {
                return Ok(());
            }
            self.native_px = px;
        } else {
            if self.holds(false, px, self.usdt_usdc_px) {
                return Ok(());
            }
            self.usdt_usdc_px = px;
        }
        Ok(())
    }

    /// Stand-in for the caller (0x2830710, 0x5434da0, 0x54358a0), which has both calls in this order.
    #[inline(never)]
    pub fn set_special_prices(&mut self, usdt_usdc_px: &Option<String>, native_px: &Option<String>) -> Result<(), L1Error> {
        self.set_special_price(true, native_px.as_ref())?;
        self.set_special_price(false, usdt_usdc_px.as_ref())?;
        Ok(())
    }
}
