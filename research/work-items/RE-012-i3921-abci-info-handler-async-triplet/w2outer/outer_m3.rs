    #[inline(never)]
    pub fn _r128ro_anchor() {}
    def_wa_str_pp_m!(wa_str_ro, qa_str_ro, String, RO, 52, ReqCtxPP, CtxA2, a2_pp);
    def_wa_str_sc_m!(wa_s32_ro, qa_s32_ro, (String, u32), R128RO, 56);
    #[inline(never)]
    pub fn ob_str<'a>(req: String, this: &'a AbciStateInfoHandler, ctx: CtxM) -> Pin<Box<dyn Future<Output = RO> + Send + 'a>> {
        Box::pin(async move {
            if let ::core::option::Option::Some(__ret) = ::core::option::Option::None::<RO> {
                #[allow(unreachable_code)]
                return __ret;
            }
            let __self = this;
            let req = req;
            let ctx = ctx;
            let __ret: RO = {
                let req = match ob_check(req) { Ok(v) => v, Err(e) => return e };
                Self::wa_str_ro(req, __self, into_a2(ctx)).await
            };
            #[allow(unreachable_code)]
            __ret
        })
    }

    #[inline(never)]
    pub fn ob_s32<'a>(req: String, n: u32, this: &'a AbciStateInfoHandler, ctx: CtxM) -> Pin<Box<dyn Future<Output = R128RO> + Send + 'a>> {
        Box::pin(async move {
            if let ::core::option::Option::Some(__ret) = ::core::option::Option::None::<R128RO> {
                #[allow(unreachable_code)]
                return __ret;
            }
            let __self = this;
            let req = req;
            let ctx = ctx;
            let n = n;
            let __ret: R128RO = {
                let req = match ob_check(req) { Ok(v) => v, Err(e) => return R128RO::B(e) };
                Self::wa_s32_ro((req, n), __self, into_a2(ctx)).await
            };
            #[allow(unreachable_code)]
            __ret
        })
    }
