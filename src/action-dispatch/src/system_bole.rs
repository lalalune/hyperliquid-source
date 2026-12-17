//! Decoded SystemBole payload at tag +8. The two words represent the
//! optional amount. The second word has no meaning when the first is zero.
#[repr(C)]
pub struct BoleInput {
    pub amount: [u64; 2],
    pub token: usize,
    pub kind: u8,
}

#[repr(u16)]
pub(crate) enum Guard {
    Token = 0xfa,
    Overflow(u64) = 0x154,
    Zero = 0x172,
}

impl BoleInput {
    #[inline(always)]
    pub(crate) fn convert<const LIMIT: u64>(
        &self,
        tokens: usize,
    ) -> Result<(Option<u64>, usize, u8), Guard> {
        let token = self.token;
        if token >= tokens {
            return Err(Guard::Token);
        }
        let kind = self.kind;
        let amount = if self.amount[0] != 0 {
            let value = self.amount[1];
            if value >= LIMIT {
                return Err(Guard::Overflow(value));
            }
            if value == 0 {
                return Err(Guard::Zero);
            }
            Some(value)
        } else {
            None
        };
        Ok((amount, token, kind))
    }
}
