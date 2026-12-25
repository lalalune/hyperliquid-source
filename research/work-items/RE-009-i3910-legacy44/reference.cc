// Offline trusted, synthetic input only. No database and no target execution.
#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include <zstd_errors.h>
#define ZSTD_LEGACY_SUPPORT 1
#include "legacy/zstd_legacy.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <string>

using namespace std;
static string unhex(const string& s){
  if (s=="-") return {};
  assert(s.size()<4096 && !(s.size()&1));
  string a;
  for(size_t i=0;i<s.size();i+=2) a.push_back(char(stoul(s.substr(i,2),nullptr,16)));
  return a;
}
static string hexbytes(const unsigned char* p,size_t n){
  if(!n) return "-";
  string a;
  const char* digits="0123456789abcdef";
  for(size_t i=0;i<n;++i){ a+=digits[p[i]>>4]; a+=digits[p[i]&15]; }
  return a;
}
static string content(unsigned long long n){
  if(n==ZSTD_CONTENTSIZE_ERROR) return "error";
  if(n==ZSTD_CONTENTSIZE_UNKNOWN) return "unknown";
  return to_string(n);
}
int main(){
  cerr<<"zstd "<<ZSTD_versionNumber()<<"\n";
  string name,rocks,dict;
  size_t cap;
  int version;
  unsigned count=0, direct=0, size_mismatch=0;
  for(int prepared:{0,1}){
    const string src(4096,'z');
    const string dict="history:AbCdEfGh";
    auto dc=ZSTD_createCCtx();
    auto cd=ZSTD_createCDict(dict.data(),dict.size(),3);
    assert(dc && cd);
    string dst(ZSTD_compressBound(src.size()),'\0');
    auto size=prepared? ZSTD_compress_usingCDict(dc,dst.data(),dst.size(),src.data(),src.size(),cd)
                      : ZSTD_compress_usingDict(dc,dst.data(),dst.size(),src.data(),src.size(),dict.data(),dict.size(),3);
    assert(!ZSTD_isError(size) && size>=4);
    auto magic=hexbytes(reinterpret_cast<const unsigned char*>(dst.data()),4);
    assert(magic=="28b52ffd");
    cerr<<(prepared?"CDict":"Dict")<<" writer src="<<src.size()<<" magic="<<magic<<" bytes="<<size<<"\n";
    assert(!ZSTD_freeCCtx(dc));
    assert(!ZSTD_freeCDict(cd));
  }
  while(cin>>version>>name>>rocks>>dict>>cap){
    assert(version>=1 && version<=7 && cap<=8000);
    string s=unhex(rocks), d=unhex(dict);
    unsigned char lead=s.at(0);
    size_t p=lead>=128?2:1;
    assert((lead<128?lead:((lead&127u)+128u*(unsigned char)s.at(1)))==cap);
    s.erase(0,p);
    auto scan=ZSTD_findFrameCompressedSize(s.data(),s.size());
    auto fcs=ZSTD_getFrameContentSize(s.data(),s.size());
    auto bound=ZSTD_decompressBound(s.data(),s.size());
    auto dc=ZSTD_createDCtx();
    assert(dc);
    array<unsigned char,8032> buf;
    buf.fill(0xac);
    auto k=ZSTD_decompress_usingDict(dc,buf.data(),cap,s.data(),s.size(),d.empty()?nullptr:d.data(),d.size());
    assert(!ZSTD_freeDCtx(dc));
    assert(all_of(buf.begin()+cap,buf.end(),[](unsigned char c){return c==0xac;}));
    bool err=ZSTD_isError(k);
    assert(err || k<=cap);
    cout<<"legacy "<<version<<" "<<name<<" "<<rocks<<" "<<dict<<" "<<cap
        <<" "<<(err?"codec-error":"ok")<<" "<<ZSTD_getErrorCode(k)
        <<" "<<hexbytes(buf.data(),err?0:k)
        <<" "<<(ZSTD_isError(scan)?"error-"+to_string(ZSTD_getErrorCode(scan)):to_string(scan))
        <<" "<<content(fcs)<<" "<<content(bound)<<'\n';
    if (ZSTD_isLegacy(s.data(),s.size()) && scan==s.size()) {
      // Compare a complete, single legacy frame with and without the
      // outer decompressed-length check in ZSTD_decompressMultiFrame.
      assert(ZSTD_isLegacy(s.data(),s.size())==unsigned(version));
      auto shape=ZSTD_findFrameSizeInfoLegacy(s.data(),s.size());
      assert(shape.compressedSize==scan && shape.decompressedBound==bound);
      array<unsigned char,8032> plain;
      plain.fill(0xac);
      auto inner=ZSTD_decompressLegacy(plain.data(),cap,s.data(),s.size(),
                                      d.empty()?nullptr:d.data(),d.size());
      ++direct;
      if (!ZSTD_isError(inner)) {
        assert(inner<=cap);
        if (fcs!=ZSTD_CONTENTSIZE_UNKNOWN && fcs!=inner) {
          assert(inner==24 && (fcs==23 || fcs==25) && ZSTD_getErrorCode(k)==ZSTD_error_corruption_detected);
          ++size_mismatch;
          cerr<<"size v"<<version<<" fcs="<<fcs<<" inner="<<inner<<" outer-code="<<ZSTD_getErrorCode(k)<<"\n";
        } else {
          assert(k==inner && equal(plain.begin(),plain.begin()+inner,buf.begin()));
        }
      } else {
        assert(inner==k);
      }
      assert(all_of(plain.begin()+cap,plain.end(),[](unsigned char c){return c==0xac;}));
    }
    if(name=="compressed"||name=="partial-frame"){
      alignas(8) static unsigned char memory[262144];
      assert(ZSTD_estimateDCtxSize()<=sizeof(memory));
      auto fixed=ZSTD_initStaticDCtx(memory,sizeof(memory));
      assert(fixed);
      auto result=ZSTD_decompressDCtx(fixed,buf.data(),cap,s.data(),s.size());
      assert(ZSTD_getErrorCode(result)==(name=="compressed"?ZSTD_error_memory_allocation:ZSTD_error_srcSize_wrong));
      cerr<<"static v"<<version<<" "<<name<<" code="<<ZSTD_getErrorCode(result)<<"\n";
    }
    ++count;
  }
  assert(size_mismatch==4);
  cerr<<"direct legacy comparisons "<<direct<<" size mismatches "<<size_mismatch<<"\n";
  cerr<<"synthetic cases "<<count<<"\n";
  return cin.eof() && count>0?0:2;
}
