use std::time::Duration;

use bytes::{Buf, Bytes};
use futures::TryStreamExt;

use super::{multipart, response::parse_retry_after};
use crate::{
    configuration::{ServiceConfiguration, SignalServers},
    transport::HttpBody,
};

#[test]
fn create_configurations() {
    for env in [SignalServers::Staging, SignalServers::Production] {
        let _ = ServiceConfiguration::from(env);
    }
}

#[test]
fn serde_json_from_empty_reader() {
    // serde_json rejects an empty body, so `SignalServiceResponse::json`
    // (response.rs) fails on a response without one.
    let bytes: Bytes = "".into();
    assert!(
        serde_json::from_reader::<bytes::buf::Reader<Bytes>, String>(
            bytes.reader()
        )
        .is_err()
    );
}

#[test]
fn serde_json_form_empty_vec() {
    // If we're trying to send and empty payload, serde_json must be able to make a Vec out of it
    assert!(serde_json::to_vec(b"").is_ok());
}

/// A server's `Retry-After` is `delay-seconds` or nothing: no value panics,
/// and a delay too long for a `Duration` saturates (RFC 9111 §1.2.2). chrono's
/// `Duration::seconds` panicked from 2^63 / 1000 seconds on.
#[test]
fn retry_after_is_whole_seconds_and_saturates() {
    for (header, wait) in [
        ("30", Some(Duration::from_secs(30))),
        (" \t0 ", Some(Duration::ZERO)),
        (
            "9300000000000000",
            Some(Duration::from_secs(9_300_000_000_000_000)),
        ),
        ("18446744073709551615", Some(Duration::from_secs(u64::MAX))),
        (
            "99999999999999999999999999",
            Some(Duration::from_secs(u64::MAX)),
        ),
        ("", None),
        ("-5", None),
        ("+5", None),
        ("1.5", None),
        ("Wed, 21 Oct 2015 07:28:00 GMT", None),
    ] {
        assert_eq!(parse_retry_after(header), wait, "{header:?}");
    }
}

#[tokio::test]
async fn multipart_escapes_file_names() {
    let (content_type, body) = multipart::Form::new().file(
        "file",
        "a\"b\r\nc.jpg",
        "image/jpeg",
        Bytes::from_static(b"data"),
    );
    let boundary = content_type
        .to_str()
        .unwrap()
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap()
        .to_owned();
    let HttpBody::Stream { len, stream } = body else {
        panic!("a streamed body");
    };
    let body: Vec<u8> = stream
        .map_ok(|chunk| chunk.to_vec())
        .try_concat()
        .await
        .unwrap();
    assert_eq!(body.len() as u64, len);
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!(
            "--{boundary}\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"a%22b%0D%0Ac.jpg\"\r\n\
             Content-Type: image/jpeg\r\n\r\n\
             data\r\n\
             --{boundary}--\r\n"
        )
    );
}
