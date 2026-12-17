#[inline(always)]
fn send_bole(ex: &mut Exchange, user: User, a: &BoleInput) -> Result<(), ActionError> {
    match a.convert::<LIMIT>(ex.tokens) {
        Ok((amount, token, kind)) => bole(
            ex,
            user,
            Bole {
                amount,
                token,
                kind,
            },
        ),
        Err(err) => Err(match err {
            Guard::Token => {
                ActionError::BadToken(MaybeUninit::new(Default::default()), MaybeUninit::uninit())
            }
            Guard::Zero => {
                ActionError::Zero(MaybeUninit::new(Default::default()), MaybeUninit::uninit())
            }
            Guard::Overflow(x) => ActionError::Overflow(Default::default(), x),
        }),
    }
}
