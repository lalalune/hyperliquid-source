1d
s/pub rest: \[u64; 6\],/pub secondary: Map<usize, u64>, pub scaled: u64, pub raw:u64,/
s/IndexMap<User, SpotUserState>/IndexMap<Address, SpotUserState>/
s/self.user_states.get(user)/self.user_states.get(\&Address(*user))/
/^impl SpotMeta {$/,/^}$/d
