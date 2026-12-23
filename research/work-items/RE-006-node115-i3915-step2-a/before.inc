// Alternative error lifetime in RE-006-i3915-makers at ef5ffa40241.
// Included only in the before build, in place of the priority closure.
let priority = c.priority.map(|bid| {
    let _error: Error;
    let val;
    match charge::<OWNER>(bid, *c.asset, *c.price, *c.size, c.exchange) {
        Ok(v) => val = v,
        Err(e) => {
            _error = e;
            val = 0
        }
    }
    val
});
