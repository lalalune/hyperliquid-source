impl Clone for OrderAction {
    #[inline]
    fn clone(&self) -> Self {
        // The intermediate boxed slice makes the cloned capacity equal to the length.
        let orders = self.orders.clone().into_boxed_slice().into_vec();
        let grouping = self.grouping.clone();
        let builder = self.builder.as_ref().map(|info| OrderBuilderInfo {
            f: info.f,
            s: info.s.clone(),
            b: info.b,
        });
        Self {
            orders,
            grouping,
            builder,
        }
    }
}
