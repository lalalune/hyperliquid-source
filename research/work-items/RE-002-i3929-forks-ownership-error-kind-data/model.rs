// SPDX-License-Identifier: MIT
// Independently authored from the bounded #115 CFG/data observations.
// Variant names are local explanatory names, not recovered source identifiers.
// The leading words model only the observed offset, not the omitted fields.
#![allow(dead_code,private_interfaces)]
enum Header { General, Length, Transfer, UnexpectedTransfer }
enum Parse { Method, Version, H2, Uri, UriLong, Header(Header), Large, Status, Internal }
enum User { Body, #[cfg(vendor)] Abort, MakeService, Service, Header, Version, Method, Status, Uri, Upgrade, ManualUpgrade, Shutdown, #[cfg(vendor)] Dispatch }
enum Kind { Parse(Parse), User(User), Incomplete, Unexpected, Canceled, Closed, Io, Connect, Listen, Accept, Timeout, Body, Write, #[cfg(not(vendor))] Abort, Shutdown, Http2 }
#[repr(C)]
pub struct Inner { #[cfg(not(vendor))] cause:[usize;2], #[cfg(vendor)] cause:[usize;6], kind:Kind }
#[no_mangle]
pub fn describe(v:&Inner)->&'static str { match &v.kind {
Kind::Parse(p)=>match p {
Parse::Method=>"invalid HTTP method parsed",
Parse::Version=>"invalid HTTP version parsed",
Parse::H2=>"invalid HTTP version parsed (found HTTP2 preface)",
Parse::Uri=>"invalid URI",
Parse::UriLong=>"URI too long",
Parse::Header(h)=>match h { Header::General=>{ #[cfg(not(negative))] {"invalid HTTP header parsed"} #[cfg(negative)] {"INVALID HTTP header parsed"} },Header::Length=>"invalid content-length parsed",Header::Transfer=>"invalid transfer-encoding parsed",Header::UnexpectedTransfer=>"unexpected transfer-encoding parsed" },
Parse::Large=>"message head is too large",
Parse::Status=>"invalid HTTP status-code parsed",
Parse::Internal=>"internal error inside Hyper and/or its dependencies, please report",
},
Kind::User(u)=>match u { #[cfg(vendor)] User::Abort=>"user body write aborted", #[cfg(vendor)] User::Dispatch=>"dispatch task is gone", User::Body=>"error from user's HttpBody stream",User::MakeService=>"error from user's MakeService",User::Service=>"error from user's Service",User::Header=>"user sent unexpected header",User::Version=>"request has unsupported HTTP version",User::Method=>"request has unsupported HTTP method",User::Status=>"response has 1xx status code, not supported by server",User::Uri=>"client requires absolute-form URIs",User::Upgrade=>"no upgrade available",User::ManualUpgrade=>"upgrade expected but low level API in use",User::Shutdown=>"without_shutdown() called on a non-HTTP/1 connection" },
Kind::Incomplete=>"connection closed before message completed",
Kind::Unexpected=>"received unexpected message from connection",
Kind::Canceled=>"operation was canceled",
Kind::Closed=>"channel closed",
Kind::Io=>"connection error",
Kind::Connect=>"error trying to connect",
Kind::Listen=>"error creating server listener",
Kind::Accept=>"error accepting connection",
Kind::Timeout=>"read header from client timeout",
Kind::Body=>"error reading a body from connection",
Kind::Write=>"error writing a body to connection",
#[cfg(not(vendor))] Kind::Abort=>"body write aborted",
Kind::Shutdown=>"error shutting down connection",
Kind::Http2=>"http2 error",
} }
