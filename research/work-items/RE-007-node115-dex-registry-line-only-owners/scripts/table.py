"""Write table.tsv: one row per function of the 54. Facts come from the target; decisions and leads are the reading below."""
from facts import *
import place
HELP='every dex_registry line in the body travels (R5a gives nothing): the site is an inlined accessor, index check on the per-DEX vector, then the Result::unwrap failure 0x1680c30. '
F=[ # family, decision, rule, strength, lead, evidence
([0x23ea310,0x58fc770,0x5900070],'orderbook','R4','probable','-',
 'Places one perpetual order in a book. Receiver: the first argument after the return slot is &mut Book. All callers (0x2c3cb80 0x2c3cf30; 0x5598040 0x559c760; 0x559cd60 0x559d110) take the 0x200-byte books row, check the index at row+0x10 (failure books.rs:19) and pass row[+8]+index*0x120; the body reads the asset id at Book+0x110 and passes the same pointer, never rewritten, as first argument to the matching loop (0x23ebea0; 0x5901dd0; 0x5909b30), whose own lines are l1/src/book/book/impl_insert_order.rs. Book is orderbook by its file. effects.tsv has these three as undecided: it saw no receiver. Not strong: a free function with the book as first parameter would look the same'),
([0x2382fa0],'undecided','R2b fails, R7','weak','info-api',
 'Vec::from_iter over the vault map (stride 0xd0) with a closure that builds one vaultSummaries row through 0x2ed78c0. The closure itself shows no type name, key set or home line, so R2b gives no owner; the name VaultSummary comes only from labels of callees'),
([0x2419810,0x593a7a0,0x593b2f0],'undecided','R7','weak','exchange',
 'Applies a vector of 0x2b8-byte perpetual fill records to the state (rdx) and drains it; calls fees and risk writers. Arguments are a plain vector, a DEX index and the whole state: no typed receiver. RE-007-i3920-ownership-decisions says exchange with basis "shared", which is a reading of its use, not a receiver; rule P covers only RE-001-node115-open-lead-rulings'),
([0x262aa00,0x523d6b0,0x523e710],'undecided','R7','weak','action-dispatch',
 'Handler of action 10 (liquidate): reads signer, action and the whole state, then calls trading code. No type, key or text; receiver is the whole state'),
([0x273f660,0x5349ff0,0x534a630],'undecided','R7','weak','action-dispatch',
 'Handler of action 13 (netChildVaultPositions): checks at most 10,000 names, collects them in a B-tree, calls 0x2bde720 / 0x54a7c70 / 0x54a7160. No type, key or text; receiver is the whole state'),
([0x2bde720,0x54a7160,0x54a7c70],'undecided','R7','weak','-',
 'Settles child vault positions for the handler of action 13: vault lookup at state+0xa18, risk and fill steps (0x276d4d0, 0x2419810). No type, key or text. Whole-state argument; the only caller is itself open. Candidates action-dispatch, exchange and vaults are all from callers or callees'),
([0x2830710,0x5434da0,0x54358a0],'undecided','R7','weak','action-dispatch',
 'Handler of action 25 (setGlobal): price list, special prices through the registered dex-registry writer 0x2767d10 or its copies. Whole-state argument. RE-001-node115-staking-binary-inventory reads the same three as undecided'),
([0x2947ff0,0x52564e0,0x5256bd0],'undecided','R7','weak','action-dispatch',
 'Selects the DEX key pair of a hip3Deploy action by action tag; calls the per-type map readers 0x2c66730 ff. and the DEX name lookup 0x446af70. No type name, key or text in the body'),
([0x297bfa0],'info-api (as registered)','R7','weak','-',
 'perpAnnotation reader. Registered since; main stays. Place also says info-api: abci_state_info_handler.rs:81 and :127 on both sides, 6,943 B besides it, 0 of 17 registered functions between have another owner. No own evidence'),
([0x2b7ca30],'undecided','R7','weak','info-api',
 'activeAssetData query: splits the coin name at the colon, looks up DEX and asset, calls the builder 0x2ed5b30. No type, key or text; state and strings as arguments'),
([0x2b7d0a0],'undecided','R7','weak','info-api',
 'Builds the 0x248-byte state of one user for the web page over all DEXs. It writes a whole struct, but nothing in the body or in type-owners.tsv names the type, so R1 is not met'),
([0x2bddac0],'undecided','R7','weak','action-dispatch',
 'Handler of action 42 (vaultDistribute): vault lookup at state+0xa18, then the vaults method 0x44a97b0. RE-001-node115-vaults-binary-inventory decides the same: undecided. The upper copies 0x54a53c0 0x54a6000 are not in the 54 because they also load qtys/impl_ntl.rs:683, which travels as well'),
([0x2bf1e90],'undecided','R7','weak','exchange',
 'Handler of action 24 (validatorL1UpdateReferenceOracle). effects.tsv has the lead exchange by place (impl_global.rs:974 and :662, 1,157 B besides it); on today\'s registry both registered functions between belong to others, so R5 is no longer met'),
([0x54cd990,0x54ce5a0],'undecided','R7','weak','exchange',
 'Copies of 0x2bf1e90 for the other two callers: same source shape (0.97 of the instruction sequence), other field offsets, so not equal bodies. impl_global.rs:974 and :662 on both sides, 5,365 B, but 4 of 4 registered functions between have another owner: R5 not met'),
([0x2c007e0],'undecided','R7','weak','action-dispatch',
 'Handler of subAccountTransfer: sub-account index at state+0x3ca8, then the registered assets debit and credit 0x447db40 / 0x4472ea0. Whole-state argument, no type, key or text'),
([0x2c2e230,0x556caa0,0x556d0b0],'undecided','R7','weak','action-dispatch',
 'Creates a TWAP order: asset lookup, the orderbook checks 0x22e56a0 / 0x22e5c90 and copies, the tracker call 0x2753b90 and copies (registered dex-registry). Whole-state argument, no type, key or text. RE-006-i3915-orderbook-ownership-inventory says "elsewhere"'),
([0x2c2f020,0x556e360,0x556eb10],'orderbook (as registered)','R7','weak','-',
 'Cancels one TWAP. Registered since; main stays. The body itself shows no type, key or home line; whole-state argument'),
([0x2c425d0,0x55a2a50,0x55a3920],'undecided','R7','weak','dex-registry or exchange',
 'setDeployerFees step of the HIP-3 deploy dispatcher: checks each entry, then writes through the registered per-DEX writer 0x448c930. For dex-registry: all state it writes belongs to one DEX. For exchange: the only caller (0x2c47660 0x55aca20 0x55b2720) is ruled exchange by place. First argument is the whole state, not a DEX record. The inventory says assets; that rests on the older assets lead of the caller'),
([0x2c43530,0x55a47f0,0x55a51b0],'undecided','R7','weak','dex-registry or exchange',
 'setFundingMultipliers / InterestRates / Clamps step of the deploy dispatcher: parses each value, then puts it into one of three maps of the 0x200-byte PerpDex record (mutable accessor perp_dex.rs:34). Same split as 0x2c425d0. The accessor is still the travelling one-line helper, not a home line'),
([0x2c44c50,0x55a72e0,0x55a8820],'undecided','R7','weak','dex-registry or exchange',
 'migrateDexQuoteToken step of the deploy dispatcher: text "quote token is not disabled", stake gate, DEX creation 0x4469de0 and the registered slot steps 0x38b4700 0x38b3f90 0x38b4a40 0x38b4550 (or copies). The strongest dex-registry lead, but R1 needs a type name or key set, a message is neither; argument is the whole state'),
([0x2c4d2f0,0x55b8420,0x55b93f0],'undecided','R7','weak','dex-registry or exchange',
 'User switch step of the deploy dispatcher: jump table over user flags, user removal, order and cancel requests. It calls registered dex-registry writers (0x448d1f0 0x448d3b0 0x448cd50) and also exchange and order code (0x2bf2ed0, 0x2e41890 or copies), so not even the lead is one-sided'),
([0x38e06a0,0x38e2e10],'undecided','R7','weak','evm',
 'Read precompiles 0x0802 and 0x080f, reached only through the handler table 0x646e4e0. RE-011-node115-evm-function-ownership calls them evm by that slot, which says who points to them, like a caller. The body shows only "Invalid input", no type name of ReadPrecompileInput or ReadPrecompileResult'),
([0x55788e0,0x557ac40],'undecided','R7','weak','exchange or action-dispatch',
 'Send-asset step under the three account modes, shared by six callers. RE-007-i3920-ownership-decisions says action-dispatch (basis "shared"). The counterpart for the smaller state, 0x2c343b0, has the home line l1/src/exchange/impl_abstraction.rs:276 (exchange, R5a, probable), but is another body (8,056 B against 9,046 B), so its answer does not carry over'),
([0x5a18b30,0x5a197e0],'orderbook (as registered)','R7','weak','-',
 'Starts or stops all perpetual TWAPs whose trigger is reached. Registered since; main stays. Observation only: the lower copy 0x2d331a0 has the same masked code as 0x5a18b30 and is registered under foundation'),
]
fam={a:(k,f) for k,f in enumerate(F) for a in f[0]}
assert sorted(fam)==sorted(G54) and len(G54)==54
rows=[]
for a in G54:
    k,(m,dec,rule,st,lead,ev)=fam[a]; I=ins(a)
    L=[]
    for s,l,c,g in guards(I): assert g; L.append((l,s))
    assert not place.own(a) and all((l[0],l[1]) in place.T for l,_ in L)
    for i in I:
        if rip(i) in LOC and 'dex_registry' in LOC[rip(i)][0]:
            n=next(j for j in I[I.index(i):I.index(i)+5] if j.mnemonic=='call'); assert target(n)==0x1680c30
    ls=sorted({l for l,_ in L}); cs=sorted({c for c,_ in callers.get(a,()) if c and c!=a})
    lib=sorted({x for x in locs(a) if not fp(x[0])})
    cur=inv[a]['decision'][8:]+(f"; registered {reg[a]['component']} since" if a in reg else '')
    rows.append([hex(a),END[a]-a,' '.join(f'{p}:{l}:{c}' for p,l,c in ls),' '.join(s for _,s in L),' '.join(sorted({x[0].split('/')[-1]+f':{x[1]}:{x[2]}' for x in lib})) or '-',
      ' '.join(hex(c)+'='+(reg[c]['component']+('/'+str(reg[c]['dependency']) if reg[c]['dependency'] else '') if c in reg else 'open') for c in cs) or 'none; table slot '+' '.join(hex(s) for s in slots.get(a,())),
      cur,dec,rule,st,lead,f'{k+1}',(HELP if True else '')+ev])
H='address bytes first_party_locations load_sites library_locations direct_callers inventory_owner decision rule strength lead family evidence'.split()
open('table.tsv','w').write('\n'.join('\t'.join(map(str,r)) for r in [H]+rows)+'\n')
z=collections.defaultdict(lambda:[0,0])
for r in rows: z[(r[7],r[10])][0]+=1; z[(r[7],r[10])][1]+=r[1]
for k,v in sorted(z.items()): print(k,v)
print(len(F),'families',len(rows),'rows',sum(r[1] for r in rows),'bytes',sum(len(r[3].split()) for r in rows),'sites')
with open('list-115.tsv','w') as fh:
    fh.write('address\tbytes\tonly_dex_registry\tinventory_owner\tregistered_now\tfirst_party_locations\tnon_travelling\n')
    for a in G115: fh.write('\t'.join([hex(a),str(END[a]-a),'yes' if a in G54 else 'no',inv[a]['decision'][8:],reg[a]['component'] if a in reg else '-',' '.join(f'{p}:{l}:{c}' for p,l,c in fplocs(a)),' '.join(f'{p}:{l}' for p,l in place.own(a)) or '-'])+'\n')
