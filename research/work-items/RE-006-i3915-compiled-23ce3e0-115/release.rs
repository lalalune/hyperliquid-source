// SPDX-License-Identifier: MIT
// Object-only Rust ABI declaration. The two house projections are not linkable types.
if SPOT {
    release::<SPOT>(ctx, *user, self.asset, core.side, core.price, original)
} else if is_rest {
    unsafe extern "Rust" {
        safe fn perp_release(
            house: &mut House, asset: u64, owner: &User,
            side: bool, price: u64, original: u64,
        );
    }
    perp_release(
        ctx.house_mut(self.asset), self.asset as u64, user, saved, core.price, original,
    );
}
