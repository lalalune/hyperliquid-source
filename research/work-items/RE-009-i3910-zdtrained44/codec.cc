// Independent public Zstd probes. Only synthetic single-block inputs.
#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include <zdict.h>
#include <zstd_errors.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using std::string;
using std::vector;
using std::cout;
extern "C" size_t FSE_readNCount(short*, unsigned*, unsigned*, const void*, size_t);
extern "C" size_t HUF_readStats(unsigned char*,size_t,unsigned*,unsigned*,unsigned*,const void*,size_t);
static void need(bool v, const string& msg) {
    if (!v) {std::cerr << msg << '\n'; std::exit(2);}
}
static string show(const string& s) {
    if (s.empty()) return "-";
    string r;
    for (unsigned char c : s) {r += "0123456789ABCDEF"[c>>4]; r += "0123456789ABCDEF"[c&15];}
    return r;
}
static unsigned read32(const string& s, size_t at) {
    need(at+4<=s.size(),"read32");
    uint32_t v;
    std::memcpy(&v,s.data()+at,4);
    return v;
}
static string patch32(string s, size_t at, uint32_t v) {
    need(at+4<=s.size(),"patch32");
    std::memcpy(s.data()+at,&v,4);
    return s;
}
static string prefixed(const string& raw,size_t n) {
    string s;
    while(n>=128){s+=char((n&127)|128);n>>=7;}
    s+=char(n);return s+raw;
}
static uint32_t state = 0x115;
static unsigned rnd() {
    state ^= state << 13; state ^= state >> 17; state ^= state << 5;
    return state;
}
static string sample(unsigned n) {
    string s;
    while(s.size()<n) {
        unsigned x=rnd();
        if((x&31)==0) s+="|block/"+std::to_string((x>>8)&127)+"-acct:";
        else if((x&15)==1) s+="amount="+std::to_string((x>>12)&255);
        else s+=char("abcdeeaabbcabcef"[x>>28]);
    }
    return s.substr(0,n);
}
static string train() {
    vector<size_t> lengths;
    string samples;
    for (int i=0;i<128;i++) {
        string s=sample(300+i);
        samples+=s;lengths.push_back(s.size());
    }
    string d(512,0);
    size_t n = ZDICT_trainFromBuffer(d.data(),d.size(),samples.data(),lengths.data(),lengths.size());
    need(!ZDICT_isError(n) && n<=d.size(),"training");d.resize(n);
    return d;
}
static string compress(const string& src, const string& d, bool id=true, bool sum=true) {
    ZSTD_CCtx* c=ZSTD_createCCtx();need(c,"cctx");
    for (auto [k,v] : vector<std::pair<ZSTD_cParameter,int>>{
         {ZSTD_c_compressionLevel,3},{ZSTD_c_checksumFlag,sum},{ZSTD_c_dictIDFlag,id}}) {
        need(!ZSTD_isError(ZSTD_CCtx_setParameter(c,k,v)),"compress params");
    }
    need(!ZSTD_isError(ZSTD_CCtx_loadDictionary(c,d.data(),d.size())),"load dict");
    string r(ZSTD_compressBound(src.size()),0);
    size_t n=ZSTD_compress2(c,r.data(),r.size(),src.data(),src.size());ZSTD_freeCCtx(c);
    need(!ZSTD_isError(n),"encoding");r.resize(n);return r;
}
static std::ofstream cases("cases.txt"), facts("dictionary.tsv");
struct Header {size_t header, of, ml, ll;};
static Header inspect(string label,const string& d) {
    Header h{};
    h.header=ZDICT_getDictHeaderSize(d.data(),d.size());
    need(!ZDICT_isError(h.header) && h.header<d.size(),"header");
    unsigned char weights[256]{};unsigned hist[32]{},symbols,log;
    size_t x=HUF_readStats(weights,sizeof(weights),hist,&symbols,&log,d.data()+8,d.size()-8);
    need(!ZSTD_isError(x),"huf");
    h.of=8+x;
    auto ncount=[&](const char* role,unsigned max,size_t pos) {
        short counts[256]{};unsigned bits;
        size_t n=FSE_readNCount(counts,&max,&bits,d.data()+pos,d.size()-pos);
        need(!ZSTD_isError(n),"ncount");
        facts<<label<<'\t'<<role<<'\t'<<pos<<'\t'<<n<<'\t'<<bits<<'\t'<<max;
        for(unsigned i=0;i<=max;i++) facts<<'\t'<<counts[i];
        facts<<'\n';return n;
    };
    facts<<label<<"\thuf\t8\t"<<x<<'\t'<<log<<'\t'<<symbols<<'\t'
         <<show(string(reinterpret_cast<char*>(weights),symbols))<<'\n';
    h.ml=h.of+ncount("of",31,h.of);
    h.ll=h.ml+ncount("ml",52,h.ml);
    size_t rep=h.ll+ncount("ll",35,h.ll);
    need(rep+12==h.header,"repeats");
    facts<<label<<"\tmeta\t"<<d.size()<<'\t'<<read32(d,4)<<'\t'<<h.header<<'\t'<<d.size()-h.header;
    for(unsigned j=0;j<3;j++) facts<<'\t'<<read32(d,rep+4*j);
    facts<<'\n';
    return h;
}
static int modes(const string& frame) {
    ZSTD_frameHeader head{};
    need(ZSTD_getFrameHeader(&head,frame.data(),frame.size())==0,"frame");
    size_t q=head.headerSize;
    unsigned b=read32(frame,q)&0xffffff;
    if((b&7)!=5)return -1;
    q+=3;
    unsigned w=read32(frame,q),lit=w&3,mode=(w>>2)&3;
    if(lit<2){
        unsigned h=mode==1?2:mode==3?3:1;
        unsigned n=h==1?((w>>3)&31):((w>>4)&(h==2?4095:1048575));
        q+=h+(lit==1?1:n);
    } else {
        unsigned h=mode<2?3:mode+1;
        unsigned n=h==3?(w>>14)&1023:h==4?(w>>18)&16383:((w>>22)|(unsigned((unsigned char)frame.at(q+4))<<10));
        q+=h+n;
    }
    unsigned count=(unsigned char)frame.at(q++);
    if(!count)return (lit<<8);
    q+=count<128?0:count==255?2:1;
    return (lit<<8)|(unsigned char)frame.at(q);
}
static std::pair<unsigned,string> decode(const string& frame,const string& d,size_t size) {
    ZSTD_DCtx* c=ZSTD_createDCtx();need(c && size<16384,"bounded output");
    string out(size,0);
    size_t n=ZSTD_decompress_usingDict(c,out.data(),size,frame.data(),frame.size(),d.data(),d.size());
    ZSTD_freeDCtx(c);
    if(ZSTD_isError(n)) return {unsigned(ZSTD_getErrorCode(n)),{}};
    need(n<=out.size(),"codec size");out.resize(n);return {0,out};
}
static void row(string name,const string& z,const string& d,const string& logical,int want) {
    auto [error,out]=decode(z,d,logical.size());
    cout<<name<<" id "<<ZSTD_getDictID_fromFrame(z.data(),z.size())<<" bytes "<<z.size()
        <<" dict "<<d.size()<<" cap "<<logical.size()<<" error "<<error<<" output "<<out.size()<<'\n';
    need((want<0 || error==unsigned(want)) && (error || out==logical),name);
    cases<<"case "<<name<<" "<<show(prefixed(z,logical.size()))<<" "<<show(d)<<" "<<logical.size()
         <<(error?" codec-error ":" ok ")<<error<<" "<<show(out)<<" 0\n";
}

int main() {
    need(ZSTD_versionNumber()==10506,"version");
    string d=train();Header h=inspect("trained",d);
    std::cout<<"trained "<<d.size()<<" header "<<h.header<<" ID "<<read32(d,4)<<'\n';
    string text,z;
    int best=-1;
    for(unsigned i=0;i<350;i++){
        string s=sample(70+i*2);
        string f=compress(s,d);
        int m=modes(f);
        if(m<0)continue;
        int rank=4*((m>>8)==3)+((m&192)==192)+((m&48)==48)+((m&12)==12);
        if(rank>best){best=rank;text=s;z=f;cout<<"search "<<i<<' '<<m<<' '<<best<<'\n';}
        if(best==7)break;
    }
    need(best==7,"no all-repeated tables frame");
    std::ofstream("dictionary.bin",std::ios::binary)<<d;
    std::ofstream("frame.bin",std::ios::binary)<<z;
    std::ofstream("expected.bin",std::ios::binary)<<text;
    row("all-tables",z,d,text,0);
    row("required",z,"",text,32);
    row("wrong-id",z,patch32(d,4,read32(d,4)^1),text,32);
    for(uint32_t id:{0u,115u,0x1234u,0x12345678u}) {
        auto dict=patch32(d,4,id);
        auto stream=compress(text,dict);
        row("id-"+std::to_string(id),stream,dict,text,0);
    }
    auto noid=compress(text,d,false);
    row("no-id",noid,d,text,0);
    row("no-id-changed",noid,patch32(d,4,115),text,0);
    row("no-id-absent",noid,"",text,-1);
    row("no-id-raw",noid,d.substr(h.header),text,-1);
    auto history=d.substr(h.header);
    auto uses=compress(history,d);
    row("content",uses,d,history,0);
    auto changed=d;changed.back()^=1;
    row("content-corrupt",uses,changed,history,-1);
    row("history-truncated",uses,d.substr(0,d.size()-1),history,-1);
    row("concat",z+z,d,text+text,0);
    auto scalar=compress("ok","");
    row("independent-frame",scalar,d,"ok",0);
    row("seven-byte-magic",scalar,d.substr(0,7),"ok",0);
    row("eight-byte-magic",scalar,d.substr(0,8),"ok",30);
    for(auto [name,at]:vector<std::pair<string,size_t>>{{"huf",8},{"of",h.of},{"ml",h.ml},{"ll",h.ll}}) {
        auto invalid=d;
        invalid.at(at)=char(name=="huf"?0:255);
        row(name+"-invalid",scalar,invalid,"ok",30);
        row(name+"-incomplete",scalar,d.substr(0,at+1),"ok",30);
    }
    row("rep-incomplete",scalar,d.substr(0,h.header-1),"ok",30);
    row("rep-no-content",scalar,d.substr(0,h.header),"ok",30);
    for(unsigned i=0;i<3;i++){
        size_t offset=h.header-12+4*i;
        string k="rep"+std::to_string(i);
        row(k+"-zero",scalar,patch32(d,offset,0),"ok",30);
        row(k+"-last",scalar,patch32(d,offset,history.size()),"ok",0);
        row(k+"-over",scalar,patch32(d,offset,history.size()+1),"ok",30);
    }
    need(cases && facts,"output");
}
