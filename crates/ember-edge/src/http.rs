//! A strict HTTP/1.1 request parser and a response writer (ADR-0005 D6, D11).
//!
//! The parser accepts the small part of HTTP/1.1 that Ember's API needs and refuses the
//! rest. Each refusal closes a way for two parsers on one path, a proxy and Ember, to read
//! the same bytes as different requests:
//!
//! - Lines end in CRLF. A bare CR or a bare LF is refused.
//! - `Content-Length` appears at most once and is plain digits.
//! - `Transfer-Encoding` on a request is refused: with `Content-Length` as a framing
//!   conflict, alone as not implemented.
//! - A header line that starts with a space or a tab (a folded header) is refused.
//! - A header name is a token with the colon right after it.
//! - `Host` appears exactly once.
//! - The request line, the header block, the number of headers and the body have limits.

use core::fmt;

/// The limits of one connection's requests.
#[derive(Copy, Clone, Debug)]
pub struct Limits {
    /// The longest request line, CRLF included.
    pub request_line: usize,
    /// The largest header block: every header line and the empty line that ends them.
    pub header_block: usize,
    /// The most header lines.
    pub headers: usize,
    /// The largest body.
    pub body: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { request_line: 8 << 10, header_block: 16 << 10, headers: 64, body: 1 << 20 }
    }
}

/// Why a request is refused. Each error names the status code the client gets, and after
/// any of them the connection is closed: the parser cannot know where the next request
/// starts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HttpError {
    /// The bytes are not the HTTP/1.1 this parser accepts. The text says which rule broke.
    Malformed(&'static str),
    /// The request line is longer than the limit.
    UriTooLong,
    /// The header block is larger than the limit, or has too many lines.
    HeadersTooLarge,
    /// The body is larger than the limit.
    BodyTooLarge,
    /// The request uses `Transfer-Encoding`, which this edge does not read.
    TransferEncoding,
    /// The request is not HTTP/1.1.
    Version,
}

impl HttpError {
    /// The status code that answers this error.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            HttpError::Malformed(_) => 400,
            HttpError::UriTooLong => 414,
            HttpError::HeadersTooLarge => 431,
            HttpError::BodyTooLarge => 413,
            HttpError::TransferEncoding => 501,
            HttpError::Version => 505,
        }
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::Malformed(rule) => write!(f, "malformed request: {rule}"),
            HttpError::UriTooLong => f.write_str("the request line is too long"),
            HttpError::HeadersTooLarge => f.write_str("the headers are too large"),
            HttpError::BodyTooLarge => f.write_str("the body is too large"),
            HttpError::TransferEncoding => f.write_str("Transfer-Encoding is not supported"),
            HttpError::Version => f.write_str("only HTTP/1.1 is supported"),
        }
    }
}

impl core::error::Error for HttpError {}

/// A request method. The router decides which ones a path allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Method {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// Any other method token, as sent.
    Other(String),
}

/// One whole request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The method.
    pub method: Method,
    /// The request target in origin form: a path that starts with `/`, and an optional
    /// query.
    pub target: String,
    /// The headers in the order sent, names in lower case.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: Vec<u8>,
    /// Whether the connection stays open after the response.
    pub keep_alive: bool,
}

impl Request {
    /// The value of the header `name` (lower case), when it appears exactly once.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        let mut values = self.headers.iter().filter(|(n, _)| n == name).map(|(_, v)| &v[..]);
        let first = values.next()?;
        values.next().is_none().then_some(first)
    }

    /// The header `name` as text, when it appears exactly once and is valid UTF-8.
    #[must_use]
    pub fn header_str(&self, name: &str) -> Option<&str> {
        core::str::from_utf8(self.header(name)?).ok()
    }

    /// The path: the target up to its `?`.
    #[must_use]
    pub fn path(&self) -> &str {
        self.target.split_once('?').map_or(&self.target[..], |(path, _)| path)
    }
}

/// What a connection should do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Read more bytes from the socket.
    NeedMore,
    /// Write `HTTP/1.1 100 Continue` and read on: the client waits for it before it sends
    /// the body. Returned once per request.
    SendContinue,
    /// A whole request.
    Request(Request),
}

/// The parsed head of the request at the front of the buffer.
struct Head {
    method: Method,
    target: String,
    headers: Vec<(String, Vec<u8>)>,
    keep_alive: bool,
    expects_continue: bool,
    content_length: usize,
    /// The head's length in the buffer, the empty line included.
    len: usize,
}

/// Reads requests from the bytes of one connection, in order. Bytes go in with
/// [`RequestReader::push`]; requests come out of [`RequestReader::next`].
#[derive(Debug)]
pub struct RequestReader {
    limits: Limits,
    buf: Vec<u8>,
    continue_sent: bool,
    failed: Option<HttpError>,
}

impl RequestReader {
    /// A reader with these limits.
    #[must_use]
    pub fn new(limits: Limits) -> RequestReader {
        RequestReader { limits, buf: Vec::new(), continue_sent: false, failed: None }
    }

    /// Bytes received and not yet consumed by a request.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Adds bytes read from the socket.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.failed.is_none() {
            self.buf.extend_from_slice(bytes);
        }
    }

    /// The next step for the connection.
    ///
    /// # Errors
    /// The request at the front of the buffer is refused. Every later call returns the same
    /// error: the connection answers with its status code and closes.
    #[allow(clippy::should_implement_trait, reason = "not an iterator: it can ask for more")]
    pub fn next(&mut self) -> Result<Progress, HttpError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        self.step().inspect_err(|error| {
            self.failed = Some(*error);
            self.buf = Vec::new();
        })
    }

    fn step(&mut self) -> Result<Progress, HttpError> {
        let Some(head) = parse_head(&self.buf, &self.limits)? else {
            return Ok(Progress::NeedMore);
        };
        let total = head.len + head.content_length;
        if self.buf.len() < total {
            if head.expects_continue && !self.continue_sent && head.content_length > 0 {
                self.continue_sent = true;
                return Ok(Progress::SendContinue);
            }
            return Ok(Progress::NeedMore);
        }
        let body = self.buf[head.len..total].to_vec();
        self.buf.drain(..total);
        self.continue_sent = false;
        Ok(Progress::Request(Request {
            method: head.method,
            target: head.target,
            headers: head.headers,
            body,
            keep_alive: head.keep_alive,
        }))
    }
}

/// `tchar` of RFC 9110: the characters of a method or a header name.
const fn is_token_char(byte: u8) -> bool {
    matches!(byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
        | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z')
}

/// The next line of `buf` without its CRLF, and the length consumed. `None` when no whole
/// line is there yet.
///
/// # Errors
/// A CR that is not followed by LF, or an LF that does not follow a CR.
fn take_line(buf: &[u8]) -> Result<Option<(&[u8], usize)>, HttpError> {
    for (index, &byte) in buf.iter().enumerate() {
        match byte {
            b'\n' => return Err(HttpError::Malformed("a line feed without a carriage return")),
            b'\r' => {
                return match buf.get(index + 1) {
                    None => Ok(None),
                    Some(b'\n') => Ok(Some((&buf[..index], index + 2))),
                    Some(_) => Err(HttpError::Malformed("a carriage return without a line feed")),
                };
            }
            _ => {}
        }
    }
    Ok(None)
}

fn parse_request_line(line: &[u8]) -> Result<(Method, String), HttpError> {
    let mut parts = line.split(|&byte| byte == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HttpError::Malformed("the request line is not `METHOD target HTTP/1.1`"));
    };
    if method.is_empty() || !method.iter().all(|&byte| is_token_char(byte)) {
        return Err(HttpError::Malformed("the method is not a token"));
    }
    // Origin form only: a path, and an optional query. Visible ASCII, so no space, no
    // control character and no byte that a proxy could decode differently.
    if target.first() != Some(&b'/') || !target.iter().all(|&byte| (0x21..=0x7e).contains(&byte)) {
        return Err(HttpError::Malformed("the target is not a path in visible ASCII"));
    }
    if target.contains(&b'#') {
        return Err(HttpError::Malformed("the target has a fragment"));
    }
    match version {
        b"HTTP/1.1" => {}
        b"HTTP/1.0" | b"HTTP/2.0" | b"HTTP/2" | b"HTTP/3" => return Err(HttpError::Version),
        _ => return Err(HttpError::Malformed("the version is not HTTP/1.1")),
    }
    let method = match method {
        b"GET" => Method::Get,
        b"POST" => Method::Post,
        other => Method::Other(String::from_utf8_lossy(other).into_owned()),
    };
    Ok((method, String::from_utf8_lossy(target).into_owned()))
}

fn parse_header_line(line: &[u8]) -> Result<(String, Vec<u8>), HttpError> {
    if matches!(line.first(), Some(b' ' | b'\t')) {
        return Err(HttpError::Malformed("a folded header line"));
    }
    let Some(colon) = line.iter().position(|&byte| byte == b':') else {
        return Err(HttpError::Malformed("a header line without a colon"));
    };
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if name.is_empty() || !name.iter().all(|&byte| is_token_char(byte)) {
        return Err(HttpError::Malformed("a header name that is not a token"));
    }
    let value = value.trim_ascii();
    // Visible ASCII, space, tab, and bytes above 0x7f. No other control character.
    if !value.iter().all(|&byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7f)) {
        return Err(HttpError::Malformed("a control character in a header value"));
    }
    Ok((String::from_utf8_lossy(name).to_ascii_lowercase(), value.to_vec()))
}

fn parse_content_length(value: &[u8]) -> Result<usize, HttpError> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(HttpError::Malformed("Content-Length is not plain digits"));
    }
    let mut length: usize = 0;
    for &digit in value {
        length = length
            .checked_mul(10)
            .and_then(|length| length.checked_add(usize::from(digit - b'0')))
            .ok_or(HttpError::BodyTooLarge)?;
    }
    Ok(length)
}

/// Parses the head at the front of `buf`. `None` when it is not whole yet.
fn parse_head(buf: &[u8], limits: &Limits) -> Result<Option<Head>, HttpError> {
    let Some((line, mut at)) = take_line(&buf[..buf.len().min(limits.request_line)])? else {
        return if buf.len() >= limits.request_line {
            Err(HttpError::UriTooLong)
        } else {
            Ok(None)
        };
    };
    let (method, target) = parse_request_line(line)?;

    let block_start = at;
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        let window_end = buf.len().min(block_start + limits.header_block);
        let Some((line, len)) = take_line(&buf[at..window_end])? else {
            return if buf.len() >= block_start + limits.header_block {
                Err(HttpError::HeadersTooLarge)
            } else {
                Ok(None)
            };
        };
        at += len;
        if line.is_empty() {
            break;
        }
        if headers.len() == limits.headers {
            return Err(HttpError::HeadersTooLarge);
        }
        headers.push(parse_header_line(line)?);
    }

    let count = |name: &str| headers.iter().filter(|(n, _)| n == name).count();
    if count("transfer-encoding") > 0 {
        return Err(if count("content-length") > 0 {
            HttpError::Malformed("both Content-Length and Transfer-Encoding")
        } else {
            HttpError::TransferEncoding
        });
    }
    if count("host") != 1 {
        return Err(HttpError::Malformed("Host must appear exactly once"));
    }
    let content_length = match count("content-length") {
        0 => 0,
        1 => {
            let value = headers.iter().find(|(n, _)| n == "content-length").map(|(_, v)| &v[..]);
            parse_content_length(value.unwrap_or_default())?
        }
        _ => return Err(HttpError::Malformed("more than one Content-Length")),
    };
    if content_length > limits.body {
        return Err(HttpError::BodyTooLarge);
    }

    let has_token = |name: &str, token: &str| {
        headers.iter().filter(|(n, _)| n == name).any(|(_, value)| {
            value
                .split(|&b| b == b',')
                .any(|part| part.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
        })
    };
    Ok(Some(Head {
        method,
        target,
        keep_alive: !has_token("connection", "close"),
        expects_continue: has_token("expect", "100-continue"),
        headers,
        content_length,
        len: at,
    }))
}

/// The interim response a client asks for with `Expect: 100-continue`.
pub const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// A response with a whole body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// Extra headers. `Content-Length` and `Connection` are written by [`Response::encode`].
    pub headers: Vec<(&'static str, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    /// A response with this status and no body.
    #[must_use]
    pub fn new(status: u16) -> Response {
        Response { status, headers: Vec::new(), body: Vec::new() }
    }

    /// A response with a JSON body.
    #[must_use]
    pub fn json(status: u16, body: impl Into<Vec<u8>>) -> Response {
        Response {
            status,
            headers: vec![("content-type", "application/json".to_owned())],
            body: body.into(),
        }
    }

    /// Adds a header. A value with a control character would let a caller split the
    /// response, so such a header is dropped.
    #[must_use]
    pub fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Response {
        let value = value.into();
        if name.bytes().all(is_token_char) && value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
        {
            self.headers.push((name, value));
        }
        self
    }

    /// The response as bytes. `keep_alive` false adds `Connection: close`.
    #[must_use]
    pub fn encode(&self, keep_alive: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.body.len());
        out.extend_from_slice(
            format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status)).as_bytes(),
        );
        for (name, value) in &self.headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(format!("content-length: {}\r\n", self.body.len()).as_bytes());
        if !keep_alive {
            out.extend_from_slice(b"connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

/// The reason phrase of the status codes the edge uses (ADR-0005 D6).
#[must_use]
pub const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Content Too Large",
        414 => "URI Too Long",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn read_all(bytes: &[u8]) -> Result<Vec<Request>, HttpError> {
        let mut reader = RequestReader::new(Limits::default());
        reader.push(bytes);
        let mut requests = Vec::new();
        loop {
            match reader.next()? {
                Progress::Request(request) => requests.push(request),
                Progress::NeedMore => return Ok(requests),
                Progress::SendContinue => {}
            }
        }
    }

    fn refused(bytes: &[u8]) -> HttpError {
        read_all(bytes).expect_err("the request must be refused")
    }

    const POST: &[u8] = b"POST /v1/aprocs/ap_00000000000000000001/messages?x=1 HTTP/1.1\r\n\
        Host: localhost\r\nContent-Type: application/json\r\nIdempotency-Key: k1\r\n\
        Content-Length: 11\r\n\r\n{\"a\":\"b\"}  ";

    #[test]
    fn a_request_with_a_body_parses() {
        let requests = read_all(POST).expect("valid");
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.method, Method::Post);
        assert_eq!(request.target, "/v1/aprocs/ap_00000000000000000001/messages?x=1");
        assert_eq!(request.path(), "/v1/aprocs/ap_00000000000000000001/messages");
        assert_eq!(request.header_str("idempotency-key"), Some("k1"));
        assert_eq!(request.header_str("content-type"), Some("application/json"));
        assert_eq!(request.body, b"{\"a\":\"b\"}  ");
        assert!(request.keep_alive);
    }

    #[test]
    fn requests_on_one_connection_come_out_in_order() {
        let mut bytes = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        bytes.extend_from_slice(POST);
        bytes.extend_from_slice(b"GET /c HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
        let requests = read_all(&bytes).expect("valid");
        let targets: Vec<&str> = requests.iter().map(|r| r.path()).collect();
        assert_eq!(targets, ["/a", "/v1/aprocs/ap_00000000000000000001/messages", "/c"]);
        assert_eq!(requests[0].method, Method::Get);
        assert!(requests[0].body.is_empty());
        assert!(requests[1].keep_alive);
        assert!(!requests[2].keep_alive);
    }

    #[test]
    fn a_request_split_at_any_byte_parses_the_same() {
        let whole = read_all(POST).expect("valid");
        for cut in 0..POST.len() {
            let mut reader = RequestReader::new(Limits::default());
            reader.push(&POST[..cut]);
            assert_eq!(reader.next(), Ok(Progress::NeedMore), "cut at {cut}");
            reader.push(&POST[cut..]);
            assert_eq!(reader.next(), Ok(Progress::Request(whole[0].clone())), "cut at {cut}");
            assert_eq!(reader.buffered(), 0);
        }
    }

    #[test]
    fn expect_continue_is_answered_once_before_the_body() {
        let head = b"POST /v1/aprocs HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n";
        let mut reader = RequestReader::new(Limits::default());
        reader.push(head);
        assert_eq!(reader.next(), Ok(Progress::SendContinue));
        assert_eq!(reader.next(), Ok(Progress::NeedMore));
        reader.push(b"abc");
        let Ok(Progress::Request(request)) = reader.next() else { panic!("a whole request") };
        assert_eq!(request.body, b"abc");
        // A client that sends the body at once is not asked to wait.
        let mut all = head.to_vec();
        all.extend_from_slice(b"abc");
        assert_eq!(read_all(&all).map(|r| r.len()), Ok(1));
    }

    /// Requests two parsers could read differently. Every one must be refused.
    #[test]
    fn the_smuggling_corpus_is_refused() {
        let corpus: &[(&str, &[u8], u16)] = &[
            ("Content-Length and Transfer-Encoding",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
            ("Transfer-Encoding then Content-Length",
             b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n", 400),
            ("Transfer-Encoding alone",
             b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 501),
            ("Transfer-Encoding with an odd value",
             b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: xchunked\r\n\r\n", 501),
            ("two equal Content-Length",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na", 400),
            ("two different Content-Length",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", 400),
            ("a Content-Length list",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1, 1\r\n\r\na", 400),
            ("a signed Content-Length",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: +1\r\n\r\na", 400),
            ("a negative Content-Length",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: -1\r\n\r\n", 400),
            ("a hexadecimal Content-Length",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0x1\r\n\r\na", 400),
            ("an empty Content-Length",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length:\r\n\r\n", 400),
            ("a Content-Length that overflows",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999999999999999999\r\n\r\n", 413),
            ("a space before the colon",
             b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length : 1\r\n\r\na", 400),
            ("a folded header",
             b"GET / HTTP/1.1\r\nHost: h\r\nX-A: 1\r\n\tfolded\r\n\r\n", 400),
            ("a folded first header",
             b"GET / HTTP/1.1\r\n Host: h\r\n\r\n", 400),
            ("a bare line feed",
             b"GET / HTTP/1.1\nHost: h\n\n", 400),
            ("a bare line feed in the headers",
             b"GET / HTTP/1.1\r\nHost: h\nX: y\r\n\r\n", 400),
            ("a bare carriage return in a value",
             b"GET / HTTP/1.1\r\nHost: h\r\nX: a\rb\r\n\r\n", 400),
            ("a NUL in a value",
             b"GET / HTTP/1.1\r\nHost: h\r\nX: a\0b\r\n\r\n", 400),
            ("a header with no colon",
             b"GET / HTTP/1.1\r\nHost: h\r\nbroken\r\n\r\n", 400),
            ("an empty header name",
             b"GET / HTTP/1.1\r\nHost: h\r\n: v\r\n\r\n", 400),
            ("no Host",
             b"GET / HTTP/1.1\r\n\r\n", 400),
            ("two Hosts",
             b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
            ("two spaces in the request line",
             b"GET  / HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            ("a tab in the request line",
             b"GET\t/ HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            ("a space in the target",
             b"GET /a b HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            ("an absolute target",
             b"GET http://evil/ HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            ("an asterisk target",
             b"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            ("a target with a fragment",
             b"GET /a#b HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            ("a target with a high byte",
             b"GET /\xc3\xa9 HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            ("HTTP/1.0",
             b"GET / HTTP/1.0\r\nHost: h\r\n\r\n", 505),
            ("HTTP/0.9",
             b"GET /\r\n\r\n", 400),
            ("a lower-case version",
             b"GET / http/1.1\r\nHost: h\r\n\r\n", 400),
            ("an empty line before the request",
             b"\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            ("a method with a control character",
             b"G\x01T / HTTP/1.1\r\nHost: h\r\n\r\n", 400),
        ];
        for (name, bytes, status) in corpus {
            let error = refused(bytes);
            assert_eq!(error.status(), *status, "{name}: {error}");
        }
    }

    #[test]
    fn an_error_is_sticky_and_drops_the_buffer() {
        let mut reader = RequestReader::new(Limits::default());
        reader.push(b"GET / HTTP/1.1\r\n\r\nGET /next HTTP/1.1\r\nHost: h\r\n\r\n");
        let error = reader.next().expect_err("no Host");
        assert_eq!(reader.next(), Err(error));
        reader.push(b"GET /again HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(reader.next(), Err(error));
        assert_eq!(reader.buffered(), 0);
    }

    #[test]
    fn the_limits_hold() {
        let limits = Limits { request_line: 64, header_block: 128, headers: 4, body: 16 };
        let read = |bytes: &[u8]| {
            let mut reader = RequestReader::new(limits);
            reader.push(bytes);
            reader.next()
        };
        let long_target = format!("GET /{} HTTP/1.1\r\nHost: h\r\n\r\n", "a".repeat(80));
        assert_eq!(read(long_target.as_bytes()), Err(HttpError::UriTooLong));
        // A request line that never ends is refused once the limit is reached.
        assert_eq!(read(&[b'G'; 64]), Err(HttpError::UriTooLong));
        assert_eq!(read(&[b'G'; 63]), Ok(Progress::NeedMore));

        let big_header = format!("GET / HTTP/1.1\r\nHost: h\r\nX: {}\r\n\r\n", "v".repeat(200));
        assert_eq!(read(big_header.as_bytes()), Err(HttpError::HeadersTooLarge));
        let many = "GET / HTTP/1.1\r\nHost: h\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n";
        assert_eq!(read(many.as_bytes()), Err(HttpError::HeadersTooLarge));

        let big_body = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 17\r\n\r\n";
        assert_eq!(read(big_body.as_bytes()), Err(HttpError::BodyTooLarge));
        let ok_body = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 16\r\n\r\n0123456789abcdef";
        assert!(matches!(read(ok_body.as_bytes()), Ok(Progress::Request(_))));
    }

    #[test]
    fn header_lookup_refuses_a_repeated_header() {
        let request =
            &read_all(b"GET / HTTP/1.1\r\nHost: h\r\nX-A: 1\r\nx-a: 2\r\nX-B:  padded \r\n\r\n")
                .expect("valid")[0];
        assert_eq!(request.header("x-a"), None);
        assert_eq!(request.header_str("x-b"), Some("padded"));
        assert_eq!(request.header("missing"), None);
    }

    #[test]
    fn a_response_has_a_length_and_cannot_be_split_by_a_header_value() {
        let response = Response::json(202, br#"{"msg_id":"m1"}"#.to_vec())
            .with_header("location", "/v1/aprocs/ap_1")
            .with_header("x-evil", "a\r\nSet-Cookie: x");
        let bytes = response.encode(true);
        let text = String::from_utf8(bytes).expect("ASCII");
        assert!(text.starts_with("HTTP/1.1 202 Accepted\r\n"));
        assert!(text.contains("content-length: 15\r\n"));
        assert!(text.contains("location: /v1/aprocs/ap_1\r\n"));
        assert!(!text.contains("Set-Cookie"));
        assert!(!text.contains("connection: close"));
        assert!(text.ends_with("\r\n\r\n{\"msg_id\":\"m1\"}"));
        let closing = String::from_utf8(Response::new(404).encode(false)).expect("ASCII");
        assert_eq!(
            closing,
            "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        );
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = read_all(&bytes);
        }

        #[test]
        fn arbitrary_text_after_a_valid_start_never_panics(
            tail in "[ -~\\r\\n\\t]{0,300}",
        ) {
            let mut bytes = b"POST /v1/aprocs HTTP/1.1\r\nHost: h\r\n".to_vec();
            bytes.extend_from_slice(tail.as_bytes());
            let _ = read_all(&bytes);
        }

        #[test]
        fn any_split_gives_the_same_requests(cuts in proptest::collection::vec(0usize..400, 0..6)) {
            let mut stream = POST.to_vec();
            stream.extend_from_slice(b"GET /second HTTP/1.1\r\nHost: h\r\n\r\n");
            let whole = read_all(&stream).expect("valid");
            let mut cuts: Vec<usize> = cuts.into_iter().map(|c| c % stream.len()).collect();
            cuts.sort_unstable();
            let mut reader = RequestReader::new(Limits::default());
            let mut got = Vec::new();
            let mut from = 0;
            for cut in cuts.into_iter().chain([stream.len()]) {
                reader.push(&stream[from..cut]);
                from = cut;
                while let Progress::Request(request) = reader.next().expect("valid") {
                    got.push(request);
                }
            }
            prop_assert_eq!(got, whole);
        }
    }
}
