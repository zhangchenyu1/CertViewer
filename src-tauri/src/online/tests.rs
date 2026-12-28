use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
};

const TSQ: &[u8] = include_bytes!("../../../Samples/timestamps/rsa.tsq");
const TSR: &[u8] = include_bytes!("../../../Samples/timestamps/rsa.tsr");
const SERIAL: &str = "20261225000000000001113045123456";

// 真正经过 HTTP 序列化及解析，所有请求限于本机随机端口。
fn send(
    operation: Operation,
    status: &'static str,
    body: Vec<u8>,
    expected: Vec<u8>,
) -> Result<ServiceResponse, String> {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/test", server.local_addr().unwrap());
    let listener = thread::spawn(move || {
        let (mut socket, _) = server.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut stream = BufReader::new(&socket);
        let mut headers = String::new();
        loop {
            let mut line = String::new();
            assert_ne!(stream.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            headers.push_str(&line.to_ascii_lowercase());
        }
        assert!(headers.starts_with("post /test "));
        assert!(headers.contains("authorization: bearer demo"));
        let mut actual = vec![0; expected.len()];
        stream.read_exact(&mut actual).unwrap();
        assert_eq!(actual, expected);
        if expected == TSQ {
            assert!(headers.contains("application/timestamp-query"));
        } else {
            assert!(headers.contains("application/json"));
        }
        write!(
            socket,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        socket.write_all(&body).unwrap();
    });
    let answer = call(ServiceRequest {
        endpoint,
        authorization: "Bearer demo".into(),
        operation,
    });
    listener.join().unwrap();
    answer
}

fn success(data: Value) -> Vec<u8> {
    json!({"success":true,"code":"SUCCESS","result":data})
        .to_string()
        .into_bytes()
}

#[test]
fn binary_and_json_issue_return_the_same_validated_response() {
    let tsq = STANDARD.encode(TSQ);
    for (op, body, request) in [
        (
            Operation::Rfc { tsq: tsq.clone() },
            TSR.to_vec(),
            TSQ.to_vec(),
        ),
        (
            Operation::Issue { tsq: tsq.clone() },
            success(json!(STANDARD.encode(TSR))),
            json!({"tsq":tsq}).to_string().into_bytes(),
        ),
    ] {
        let parsed = send(op, "200 OK", body, request).unwrap().imported.unwrap();
        let stamp = &parsed.timestamps[0];
        assert_eq!(stamp.der_base64, STANDARD.encode(TSR));
        assert!(
            stamp
                .verification
                .checks
                .iter()
                .any(|v| v.name == "令牌签名" && v.status == "pass")
        );
    }
}

#[test]
fn verify_and_both_search_modes_preserve_wire_values() {
    let tsp = STANDARD.encode(TSR);
    let hash = stamp(TSR, "response").unwrap().hash;
    let op = Operation::Verify {
        tsp: tsp.clone(),
        hash: hash.clone(),
    };
    let body = json!({"alg":"SHA256","tsp":tsp,"hash":hash})
        .to_string()
        .into_bytes();
    let result = send(op, "200 OK", success(json!("2026-12-25 11:30:45")), body).unwrap();
    assert_eq!(result.verified_time.as_deref(), Some("2026-12-25 11:30:45"));
    for (op, expected) in [
        (
            Operation::SearchSerial {
                serial: SERIAL.into(),
            },
            json!({"tsSn":SERIAL}),
        ),
        (
            Operation::SearchResponse { tsp: tsp.clone() },
            json!({"tsBase64":tsp}),
        ),
    ] {
        let body = success(json!([{"tsSn":SERIAL,"resStatus":{"value":1},"tsBase64":tsp}]));
        let result = send(op, "200 OK", body, expected.to_string().into_bytes()).unwrap();
        assert_eq!(result.records[0].serial, SERIAL);
        assert_eq!(result.records[0].status, "成功");
        assert_eq!(result.records[0].response.as_deref(), Some(tsp.as_str()));
    }
}

#[test]
fn fails_closed_on_business_http_and_transport_errors() {
    for (status, body) in [
        (
            "200 OK",
            br#"{"success":false,"code":"ERROR","result":"bad"}"#.as_slice(),
        ),
        ("200 OK", br#"{"success":true,"code":"ERROR"}"#),
        ("403 Forbidden", b"no"),
        ("200 OK", b"invalid"),
        ("302 Found\r\nLocation: https://example.invalid/test", b""),
    ] {
        let op = Operation::Rfc {
            tsq: STANDARD.encode(TSQ),
        };
        assert!(send(op, status, body.to_vec(), TSQ.to_vec()).is_err());
    }
    for url in [
        "http://example.com",
        "https://someone@host",
        "https://host/path?key=demo",
        "file:///tmp",
    ] {
        assert!(endpoint(url).is_err());
    }
    assert!(
        payload(&Operation::Verify {
            tsp: STANDARD.encode(TSR),
            hash: "00".repeat(32)
        })
        .is_err()
    );
    assert!(
        payload(&Operation::SearchSerial {
            serial: "222".into()
        })
        .is_err()
    );
}

#[test]
fn preserves_record_ids_and_rejects_rounded_numbers() {
    let op = Operation::SearchSerial {
        serial: SERIAL.into(),
    };
    let large = format!(r#"{{"success":true,"code":"SUCCESS","result":[{{"tsSn":{SERIAL}}}]}}"#);
    assert!(reply(large.as_bytes(), &op).is_err());
    let digits = "0000000000000000001";
    let data = success(json!([{"tsSn":digits}]));
    assert_eq!(reply(&data, &op).unwrap().records[0].serial, digits);
}
