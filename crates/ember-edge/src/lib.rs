//! Ember's HTTP edge, without I/O.
//!
//! The edge runs on a cell, where a socket is a stream of completions and not a blocking
//! reader. So everything here takes bytes and gives back values: the caller owns the
//! socket (ADR-0001 D3).
//!
//! **Status: phase M0.6, first part.** The strict HTTP/1.1 request parser and the response
//! writer. Routing by apid, server-sent events and the cell's listener come next.

pub mod http;

pub use http::{HttpError, Limits, Method, Progress, Request, RequestReader, Response};
