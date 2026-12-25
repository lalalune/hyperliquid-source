"""Additional spot execution cases for the RE-006 #3915 offline comparison."""


def order(user, side, price=50_000, quantity=20_000, tif=2, priority=0, ro=0, client="-"):
    return f"place {user} {side} {price} {quantity} {tif} {client} {ro} {priority}"


def cases():
    buy = order("A",0)
    sell = order("B",1)
    a = order("A",0,tif=0,priority=10)
    yield "priority_switch","AB",{},[
        order("A",0,priority=10),a,"flag 0xa70 1",a,order("B",1,tif=1,priority=5)]
    yield "priority_order","ABC",{},[
        "flag 0xa70 1",buy,order("B",0,tif=0,priority=30),
        order("A",0,tif=0,priority=5),order("C",1,quantity=55_000,tif=1,priority=31)]
    yield "priority_ask","ABC",{},[
        "flag 0xa70 1",sell,order("A",1,tif=0,priority=30),
        order("C",0,quantity=30_000,tif=1,priority=1_000)]
    yield "priority_convert","AB",{},[
        "conversion",buy,order("B",1,tif=1,priority=333)]
    yield "reduce_only","AB",{},[
        order("A",0,ro=1),"flag 0xa70 1",order("A",0,tif=0,priority=3,ro=1),
        order("A",0,quantity=0,ro=1),sell,order("A",0,tif=1,ro=1)]
    yield "maker_reduce","AB",{},[buy,"maker_reduce",sell]
    yield "halt","AB",{},["halt",buy]
    yield "disabled_pair","AB",{},["disabled",buy]
    yield "fees","AB",{},["fees",buy,sell]
    yield "rebate","AB",{},["fees rebate",sell,buy]
    yield "protected_both","PQ",{},[order("P",0),order("Q",1)]
    yield "protected_one","PA",{},[order("P",0),order("A",1)]
    yield "maker_total_short","AB",{},[buy,"fund A 0 5",sell]
    yield "maker_hold_short","AB",{},[buy,"fund A 0 2000000000 1",sell]
    yield "partial_base","AB",{},[buy,"fund B 1 12345000000",sell]
    yield "partial_quote","AB",{},[sell,"fund A 0 610000000",buy]
    yield "empty_base","AB",{},[buy,"fund B 1 0",sell]
    yield "empty_quote","AB",{},[sell,"fund A 0 0",buy]
    yield "last_partial","ABC",{},[
        buy,order("C",0,49_000,30_000),"fund B 1 25000000000",order("B",1,49_000,60_000)]
    yield "last_empty","ABC",{},[
        buy,order("C",0,49_000,30_000),"fund B 1 20000000000",order("B",1,49_000,60_000)]
    yield "rest_after_spend","AB",{},[
        sell,"fund A 0 1200000000",order("A",0,quantity=40_000)]
    yield "cap","AB",{},[buy,"cap A 10000000",buy]
    yield "cap_after_fill","AB",{},[
        order("A",0,45_000,40_000),sell,"cap A 10000000",order("A",0,quantity=40_000)]
    yield "saturating_id","AB",{},["next 18446744073709551615",buy]
    yield "saturating_reject","AB",{},["next 18446744073709551615","halt",buy]
    yield "tick","AB",{},[order("A",0,123456),order("A",0,10**15+1),order("A",0,123450)]
    yield "minimum_sale","AB",{},[order("B",1,quantity=200),"fund B 1 100000000",order("B",1,quantity=100)]
    yield "market","AB",{},[buy,order("B",1,quantity=40_000,tif=3),order("B",1,quantity=40_000,tif=4)]
    yield "liquidation_tif","AB",{},[sell,order("A",0,quantity=40_000,tif=4)]
    yield "huge_notional","AB",{},[order("A",0,quantity=(1<<63)-1)]
    yield "band_rest","AB",{},["band",order("A",0,1_210_000),order("A",0,1_200_000),sell]
    yield "band_cross","AB",{},[buy,"band",sell]
    yield "band_partial","ABC",{},[
        order("A",0,900_000),buy,"band",order("B",1,50_000,60_000)]
    yield "band_after_fill","AB",{},[
        order("A",0,900_000),"band",order("B",1,50_000,60_000)]
    yield "preset_rest","AB",{},["preset 911",buy]
    yield "preset_ioc","AB",{},[buy,"preset 913",order("B",1,tif=1)]
    yield "preset_cap","AB",{},[order("A",0,45_000,40_000),sell,"cap A 10000000","preset 910",order("A",0,quantity=40_000)]
    yield "preset_balance","AB",{},[sell,"fund A 0 1200000000","preset 914",order("A",0,quantity=40_000)]
    yield "preset_band","AB",{},[order("A",0,900_000),"band","preset 920",order("B",1,50_000,60_000)]
    yield "suppress_closed","AB",{},[buy,"twap 777",sell]
    yield "builder_empty","AB",{},["builder 0 10",sell,"builder 0 11",buy]
    yield "builder_rows","AB",{},["builder 2 10",sell,"builder 3 11",buy]
    yield "builder_reject","AB",{},["builder 1 20","children 2","halt",buy]
    yield "builder_partial","AB",{},["builder 1 5",buy,"builder 2 7",order("B",1,quantity=40_000)]
    yield "many_levels","AB",{},[
        *(order("A",0,50_000+10*i,22_000) for i in range(24)),
        order("B",1,50_000,500_000)]
    yield "missing_size","AB",{},[order("A",0,quantity=0)]
    yield "missing_head","AB",{},[buy,"damage head",sell]
    yield "bad_slot","AB",{},[buy,"damage slot",sell]
    yield "vacant_slot","AB",{},[buy,"damage vacant",sell]
    for lots in (9224,18447):
        yield "overflow_"+str(lots),"AB",{"A":(2**64-1,10**12)},[
            order("A",0,10**15,1000),f"damage lots {lots}",f"fund B 1 {lots*10**6}",
            order("B",1,10**15,lots)]


PANICS={
    "missing_size":"ZERO_SIZE","missing_head":"NO_HEAD","bad_slot":"BAD_SLOT",
    "vacant_slot":"BAD_SLOT","overflow_9224":"BAD_NOTIONAL","overflow_18447":"BAD_NOTIONAL",
}
