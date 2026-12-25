//! Validate four addresses, then store them as the link with key 0. One body for both state layouts.
macro_rules! link_body {
    ($state:ty, $check:path) => {
        #[inline(never)]
        pub(crate) fn link(state: &mut $state, request: &Request) -> Result<(), L1Err> {
            let Request { token_index, a, b, c, d } = *request;
            if token_index != 0 {
                return Err(L1Err::E101);
            }
            if a == b {
                return Err(L1Err::E166);
            }
            $check(state, a, false)?;
            $check(state, b, true)?;
            let token = state.tokens.first().unwrap();
            let Some(contract) = &token.contract else { return Err(L1Err::E167) };
            // the copy ends before the branch, but its stack slot stays reserved
            let same = {
                let contract = *contract;
                d == contract
            };
            if same {
                return Err(L1Err::E168);
            }
            if account(&state.evm, &request.c).code_hash.unwrap_or(KECCAK_EMPTY) != KECCAK_EMPTY {
                return Err(L1Err::E169);
            }
            {
                let key = request.c;
                if state.registry.get_index_of(&key).is_some() {
                    return Err(L1Err::E169);
                }
            }
            match state.links.entry(0) {
                Entry::Vacant(entry) => {
                    entry.insert(Link { a, b, c, d, done: false, first: L1Map::default(), second: L1Map::default(), count: 0 });
                }
                Entry::Occupied(mut entry) => {
                    let link = entry.get_mut();
                    if link.d != d {
                        return Err(L1Err::E168);
                    }
                    if link.c != c {
                        return Err(L1Err::E169);
                    }
                    link.a = a;
                    link.b = b;
                }
            }
            Ok(())
        }
    };
}
