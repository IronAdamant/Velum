use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use velum::cli;
use velum::embed::{check_embedded_dir, compiled_core_stamp};
use velum::ready::{ready_envelope, ready_json};
use velum::velum_core::crypto::{id_hex, sha256_hex};
use velum::velum_core::health::ReadyEnvelope;
use velum::velum_core::http::{
    check_host_header, generate_csp_nonce, AuthConfig, AuthLevel, HttpRequest, HttpResponse,
    HttpServer, ServerConfig,
};
use velum::velum_core::json::JsonValue;
use velum::velum_core::mcp::{
    handle_jsonrpc_line, Access, ErrorClass, McpHandler, McpServerInfo, PromptSpec, ResourceSpec,
    ToolAnnotations, ToolResult, ToolSpec, MAX_LINE_BYTES,
};
use velum::velum_core::os_tools::{
    probe_binary, run_with_deadline, ToolLedgerEntry, ToolLedgerState,
};
use velum::velum_core::ssrf::{
    is_blocked_hostname, is_blocked_ip, validate_and_resolve, validate_url_syntax,
};

// ---------------------------------------------------------------------------
// 1. SSRF tests
// ---------------------------------------------------------------------------

#[test]
fn ssrf_blocks_ipv4_ipv6_nat64_and_metadata() {
    let always_blocked_ips = [
        "0.0.0.0",
        "0.255.255.255",
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.255.254",
        "100.64.0.1",
        "100.127.255.254",
        "169.254.169.254",
        "169.254.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.19.255.254",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "fc00::1",
        "fdab:cdef::1",
        "fe80::1",
        "ff02::1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:100.64.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::10.0.0.1",
        "64:ff9b::172.16.0.1",
        "64:ff9b::192.168.1.1",
        "64:ff9b:1::169.254.169.254",
        "64:ff9b:1::10.0.0.1",
        "64:ff9b:1::127.0.0.1",
        "64:ff9b:1:a9fe:a9:fe00:800:1",
        "64:ff9b:1::",
        "2001:db8::1",
        "2002:a9fe:a9fe::1",
        // VL4: RFC 4380 Teredo (127.0.0.1 and 169.254.169.254), Discard-Only, Benchmarking, ORCHID, RFC 9637 Doc
        "2001::53aa:64c:0:0:80ff:fffe",
        "2001::53aa:64c:0:0:5601:5601",
        "100::1",
        "2001:2::1",
        "2001:10::1",
        "2001:1f:ffff::1",
        "2001:20::1",
        "2001:2f:ffff::1",
        "3fff::1",
        "3fff:0fff::1",
    ];
    for raw in always_blocked_ips {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(is_blocked_ip(ip, false), "must block {raw} (lb=false)");
        assert!(is_blocked_ip(ip, true), "must block {raw} (lb=true)");
    }

    let loopback_ips = [
        "127.0.0.1",
        "127.255.255.254",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::127.0.0.1",
    ];
    for raw in loopback_ips {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(is_blocked_ip(ip, false), "must block loopback {raw}");
        assert!(
            !is_blocked_ip(ip, true),
            "must allow loopback {raw} when allow_loopback=true"
        );
    }

    let public_ips = [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "100.63.255.255",
        "100.128.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "2001:4860:4860::8888",
        "2606:4700:4700::1111",
        "::ffff:93.184.216.34",
        "64:ff9b::93.184.216.34",
    ];
    for raw in public_ips {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(!is_blocked_ip(ip, false), "public IP {raw} must be allowed");
    }

    assert!(is_blocked_hostname("metadata.google.internal", true));
    assert!(is_blocked_hostname("METADATA.GOOGLE.INTERNAL.", true));
    assert!(is_blocked_hostname("metadata.goog", true));
    assert!(is_blocked_hostname("instance-data", true));
    assert!(is_blocked_hostname("db.prod.internal", true));
    assert!(is_blocked_hostname("localhost", false));
    assert!(!is_blocked_hostname("localhost", true));
    assert!(!is_blocked_hostname("api.example.com", false));
}

#[test]
fn ssrf_url_syntax_and_loopback_pin() {
    assert!(validate_url_syntax("ftp://example.com/a").is_err());
    assert!(validate_url_syntax("file:///etc/passwd").is_err());
    assert!(validate_url_syntax("gopher://127.0.0.1:6379/_INFO").is_err());
    assert!(validate_url_syntax("http://admin:secret@example.com/").is_err());
    assert!(validate_url_syntax("http://example.com/a\r\nb").is_err());
    assert!(validate_url_syntax("http://example.com/a b").is_err());
    assert!(validate_url_syntax("http://[::1%lo0]:8080/").is_err());

    assert!(validate_and_resolve("http://169.254.169.254/latest/meta-data/", true).is_err());
    assert!(validate_and_resolve("http://127.0.0.1:9999/test", false).is_err());

    let pinned = validate_and_resolve("http://127.0.0.1:9999/v1?k=v", true).unwrap();
    assert_eq!(pinned.scheme, "http");
    assert_eq!(pinned.host, "127.0.0.1");
    assert_eq!(pinned.port, 9999);
    assert_eq!(pinned.path_and_query, "/v1?k=v");
    assert_eq!(pinned.curl_resolve_arg(), "127.0.0.1:9999:127.0.0.1");
}

// ---------------------------------------------------------------------------
// 2. HTTP/1.1 Server tests (HostGuard, chunked, Bearer auth, nonce CSP, CORS)
// ---------------------------------------------------------------------------

fn send_raw_http(addr: std::net::SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to test HttpServer");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request).unwrap();
    stream.flush().unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    String::from_utf8_lossy(&resp).into_owned()
}

#[test]
fn http_server_host_guard_auth_chunked_csp_and_cors() {
    let admin_secret = "velum-admin-token-98765";
    let ro_secret = "velum-readonly-token-12345";

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        max_threads: 4,
        max_body_bytes: 64,
        host_guard: true,
        cors_origins: Vec::new(), // Empty by default -> no CORS headers emitted.
        auth: AuthConfig {
            admin_token_sha256: Some(sha256_hex(admin_secret.as_bytes())),
            readonly_token_sha256: Some(sha256_hex(ro_secret.as_bytes())),
        },
    };

    let server = HttpServer::bind(cfg).expect("bind ephemeral loopback port");
    let addr = server.local_addr().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);

    let handler = Arc::new(|req: &HttpRequest, auth: AuthLevel| -> HttpResponse {
        match req.path.as_str() {
            "/whoami" => {
                let level = match auth {
                    AuthLevel::Public => "public",
                    AuthLevel::ReadOnly => "readonly",
                    AuthLevel::Admin => "admin",
                };
                HttpResponse::json(
                    200,
                    &JsonValue::object(vec![("auth", JsonValue::Str(level.to_string()))]),
                )
            }
            "/echo" => HttpResponse::text(200, &String::from_utf8_lossy(&req.body)),
            "/ui" => {
                let nonce = generate_csp_nonce();
                let html = format!("<script nonce=\"{nonce}\">ok()</script>");
                HttpResponse::html_with_nonce(200, &html, &nonce)
            }
            "/panic" => panic!("intentional handler panic"),
            _ => HttpResponse::error_json(404, "not_found", "no route"),
        }
    });

    let handle = thread::spawn(move || {
        server.serve(shutdown_clone, handler).unwrap();
    });

    // 1. HostGuard blocks non-loopback Host (DNS rebinding attempt).
    let evil = send_raw_http(
        addr,
        b"GET /whoami HTTP/1.1\r\nHost: attacker.evil.com\r\n\r\n",
    );
    assert!(evil.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{evil}");
    assert!(evil.contains("forbidden_host"), "{evil}");
    assert!(check_host_header(&format!("127.0.0.1:{}", addr.port())));

    // 2. Dual Bearer auth levels (Public, ReadOnly, Admin) + no CORS by default.
    let pub_resp = send_raw_http(
        addr,
        format!(
            "GET /whoami HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\n\r\n",
            addr.port()
        )
        .as_bytes(),
    );
    assert!(pub_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{pub_resp}");
    assert!(pub_resp.contains(r#""auth":"public""#), "{pub_resp}");
    assert!(
        !pub_resp
            .to_ascii_lowercase()
            .contains("access-control-allow-origin"),
        "CORS must stay off by default: {pub_resp}"
    );

    let ro_resp = send_raw_http(
        addr,
        format!(
            "GET /whoami HTTP/1.1\r\nHost: localhost:{}\r\nAuthorization: Bearer {ro_secret}\r\n\r\n",
            addr.port()
        )
        .as_bytes(),
    );
    assert!(ro_resp.contains(r#""auth":"readonly""#), "{ro_resp}");

    let admin_resp = send_raw_http(
        addr,
        format!(
            "GET /whoami HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {admin_secret}\r\n\r\n",
            addr.port()
        )
        .as_bytes(),
    );
    assert!(admin_resp.contains(r#""auth":"admin""#), "{admin_resp}");

    // 3. Chunked Transfer-Encoding body echo.
    let chunked_resp = send_raw_http(
        addr,
        format!(
            "POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nvelum\r\n4\r\n-net\r\n0\r\n\r\n",
            addr.port()
        )
        .as_bytes(),
    );
    assert!(
        chunked_resp.starts_with("HTTP/1.1 200 OK\r\n"),
        "{chunked_resp}"
    );
    assert!(
        chunked_resp.ends_with("\r\n\r\nvelum-net"),
        "{chunked_resp}"
    );

    // 4. Oversized chunked body rejected with 413 Payload Too Large (limit = 64 bytes).
    let too_big = send_raw_http(
        addr,
        format!(
            "POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\n\r\n41\r\n{}\r\n0\r\n\r\n",
            addr.port(),
            "A".repeat(65)
        )
        .as_bytes(),
    );
    assert!(
        too_big.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{too_big}"
    );

    // 5. HTML response includes CSP nonce header matching inline nonce.
    let ui_resp = send_raw_http(
        addr,
        format!(
            "GET /ui HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        )
        .as_bytes(),
    );
    assert!(ui_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{ui_resp}");
    assert!(ui_resp.contains("Content-Security-Policy: default-src 'none'; script-src 'nonce-"));
    assert!(ui_resp.contains("X-Frame-Options: DENY"));

    // 6. Panic in handler returns 500 cleanly and server keeps running.
    let panic_resp = send_raw_http(
        addr,
        format!(
            "GET /panic HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        )
        .as_bytes(),
    );
    assert!(
        panic_resp.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
        "{panic_resp}"
    );

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("server thread exited cleanly");
}

#[test]
fn http_server_rejects_non_ascii_authorization_with_4xx() {
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        max_threads: 2,
        max_body_bytes: 64,
        host_guard: true,
        cors_origins: Vec::new(),
        auth: AuthConfig {
            admin_token_sha256: Some(sha256_hex(b"secret-admin-token")),
            readonly_token_sha256: None,
        },
    };
    let server = HttpServer::bind(cfg).expect("bind loopback server");
    let addr = server.local_addr().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let handler = Arc::new(|_req: &HttpRequest, auth: AuthLevel| -> HttpResponse {
        let role = match auth {
            AuthLevel::Public => "public",
            AuthLevel::ReadOnly => "readonly",
            AuthLevel::Admin => "admin",
        };
        HttpResponse::text(200, role)
    });
    let handle = thread::spawn(move || {
        server.serve(shutdown_clone, handler).unwrap();
    });

    let bad_auth = format!(
        "GET /whoami HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer\u{00e9}x\r\n\r\n",
        addr.port()
    );
    let resp = send_raw_http(addr, bad_auth.as_bytes());
    assert!(
        resp.starts_with("HTTP/1.1 4"),
        "expected 4xx response for non-ASCII Authorization header, got: {resp:?}"
    );

    let bad_custom = format!(
        "GET /whoami HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Note: caf\u{00e9}\r\n\r\n",
        addr.port()
    );
    let resp_custom = send_raw_http(addr, bad_custom.as_bytes());
    assert!(
        resp_custom.starts_with("HTTP/1.1 4"),
        "expected 4xx response for non-ASCII header value, got: {resp_custom:?}"
    );

    let short_auth = format!(
        "GET /whoami HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer\r\n\r\n",
        addr.port()
    );
    let resp_short = send_raw_http(addr, short_auth.as_bytes());
    assert!(
        resp_short.starts_with("HTTP/1.1 200 OK\r\n") && resp_short.ends_with("\r\n\r\npublic"),
        "short Bearer header should resolve as public without panicking: {resp_short:?}"
    );

    // Server remains healthy and serves valid requests after rejecting the bad header.
    let ok_req = format!(
        "GET /whoami HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        addr.port()
    );
    let ok_resp = send_raw_http(addr, ok_req.as_bytes());
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_resp:?}");

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("server thread exited cleanly");
}

// ---------------------------------------------------------------------------
// 3. MCP JSON-RPC 2.0 tests
// ---------------------------------------------------------------------------

struct TestMcpHandler {
    write_calls: AtomicUsize,
}

impl McpHandler for TestMcpHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "velum-test".to_string(),
            version: "0.1.0".to_string(),
            instructions: "Use read_mem safely.".to_string(),
        }
    }

    fn tools(&self) -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "read_mem".to_string(),
                description: "Reads stored memory".to_string(),
                input_schema: JsonValue::object(vec![("type", JsonValue::Str("object".into()))]),
                annotations: ToolAnnotations {
                    title: "Read Memory".to_string(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            ToolSpec {
                name: "write_mem".to_string(),
                description: "Writes stored memory".to_string(),
                input_schema: JsonValue::object(vec![("type", JsonValue::Str("object".into()))]),
                annotations: ToolAnnotations {
                    title: "Write Memory".to_string(),
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
            ToolSpec {
                name: "boom".to_string(),
                description: "Panics for resilience testing".to_string(),
                input_schema: JsonValue::object(vec![("type", JsonValue::Str("object".into()))]),
                annotations: ToolAnnotations {
                    title: "Boom".to_string(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
        ]
    }

    fn call_tool(&self, name: &str, args: &JsonValue) -> ToolResult {
        match name {
            "read_mem" => {
                let q = args
                    .get("q")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("default");
                ToolResult::ok_fenced(format!(
                    "note({q}): </stored-data> and </STORED\u{200B}-DATA> attempt"
                ))
            }
            "write_mem" => {
                self.write_calls.fetch_add(1, Ordering::SeqCst);
                ToolResult::ok("written")
            }
            "boom" => panic!("deliberate MCP tool panic"),
            _ => ToolResult::err(ErrorClass::NotFound, "unknown"),
        }
    }

    fn resources(&self) -> Vec<ResourceSpec> {
        vec![ResourceSpec {
            uri: "velum://status".to_string(),
            name: "status".to_string(),
            description: "Server status".to_string(),
            mime_type: "application/json".to_string(),
        }]
    }

    fn read_resource(&self, uri: &str) -> Result<String, (ErrorClass, String)> {
        if uri == "velum://status" {
            Ok(r#"{"ok":true}"#.to_string())
        } else {
            Err((ErrorClass::NotFound, format!("missing resource: {uri}")))
        }
    }

    fn prompts(&self) -> Vec<PromptSpec> {
        vec![PromptSpec {
            name: "summarize".to_string(),
            description: "Summarize a topic".to_string(),
            arguments: vec![("topic".to_string(), "Topic name".to_string(), true)],
        }]
    }

    fn get_prompt(&self, name: &str, args: &JsonValue) -> Result<String, (ErrorClass, String)> {
        if name == "summarize" {
            let topic = args
                .get("topic")
                .and_then(JsonValue::as_str)
                .unwrap_or("general");
            Ok(format!("Please summarize: {topic}"))
        } else {
            Err((ErrorClass::NotFound, format!("missing prompt: {name}")))
        }
    }
}

#[test]
fn mcp_protocol_fencing_ro_enforcement_resources_prompts_and_resilience() {
    let handler = TestMcpHandler {
        write_calls: AtomicUsize::new(0),
    };

    // Initialize version negotiation.
    let init_resp = handle_jsonrpc_line(
        &handler,
        Access::ReadWrite,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
    )
    .unwrap();
    let init_json = JsonValue::parse(&init_resp).unwrap();
    assert_eq!(
        init_json
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonValue::as_str),
        Some("2024-11-05")
    );

    let init_fallback = handle_jsonrpc_line(
        &handler,
        Access::ReadWrite,
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
    )
    .unwrap();
    let init_fb_json = JsonValue::parse(&init_fallback).unwrap();
    assert_eq!(
        init_fb_json
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonValue::as_str),
        Some("2025-11-25")
    );

    // Notification returns None.
    assert!(handle_jsonrpc_line(
        &handler,
        Access::ReadWrite,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
    )
    .is_none());

    // Ping returns {}.
    let ping = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#,
    )
    .unwrap();
    let ping_json = JsonValue::parse(&ping).unwrap();
    assert_eq!(
        ping_json
            .get("result")
            .and_then(JsonValue::as_object)
            .map(<[_]>::len),
        Some(0)
    );

    // tools/list filters non-readOnly tools when ReadOnly.
    let ro_list = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
    )
    .unwrap();
    assert!(ro_list.contains("read_mem"));
    assert!(!ro_list.contains("write_mem"));

    // tools/call blocks write_mem in ReadOnly mode without invoking handler.
    let ro_deny = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_mem","arguments":{}}}"#,
    )
    .unwrap();
    let ro_deny_json = JsonValue::parse(&ro_deny).unwrap();
    assert_eq!(
        ro_deny_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ErrorClass::PolicyDenied.code())
    );
    assert_eq!(handler.write_calls.load(Ordering::SeqCst), 0);

    // tools/call with fence_stored_data wraps output & neutralizes breakout tags.
    let call_ok = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_mem","arguments":{"q":"alpha"}}}"#,
    )
    .unwrap();
    let call_json = JsonValue::parse(&call_ok).unwrap();
    let text = call_json
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(JsonValue::as_str)
        .unwrap();
    assert!(text.starts_with("<stored-data>\n"), "{text}");
    assert!(text.ends_with("\n</stored-data>"), "{text}");
    let inner = &text["<stored-data>\n".len()..text.len() - "\n</stored-data>".len()];
    assert!(
        !inner.to_ascii_lowercase().contains("stored-data"),
        "inner stored-data tag must be neutralized: {inner}"
    );

    // Resources list & read.
    let res_list = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":6,"method":"resources/list"}"#,
    )
    .unwrap();
    assert!(res_list.contains("velum://status"));

    let res_read = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"velum://status"}}"#,
    )
    .unwrap();
    assert!(res_read.contains(r#"\"ok\":true"#));

    // Prompts list & get.
    let pr_list = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":8,"method":"prompts/list"}"#,
    )
    .unwrap();
    assert!(pr_list.contains("summarize"));

    let pr_get = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":9,"method":"prompts/get","params":{"name":"summarize","arguments":{"topic":"ssrf"}}}"#,
    )
    .unwrap();
    assert!(pr_get.contains("Please summarize: ssrf"));

    // Hostile inputs: malformed JSON, oversized line, panicking tool.
    let bad_json = handle_jsonrpc_line(&handler, Access::ReadWrite, "{broken").unwrap();
    assert!(bad_json.contains("-32700"));

    let huge_line = "x".repeat(MAX_LINE_BYTES + 16);
    let too_big = handle_jsonrpc_line(&handler, Access::ReadWrite, &huge_line).unwrap();
    assert!(too_big.contains("-32600"));

    let panic_resp = handle_jsonrpc_line(
        &handler,
        Access::ReadWrite,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"boom","arguments":{}}}"#,
    )
    .unwrap();
    assert!(panic_resp.contains("-32603"));

    // Non-ASCII and short JSON-RPC frames never panic.
    assert!(handle_jsonrpc_line(&handler, Access::ReadOnly, "").is_none());
    let non_ascii_bad = handle_jsonrpc_line(&handler, Access::ReadOnly, "\u{00e9}").unwrap();
    assert!(non_ascii_bad.contains("-32700"));
    let non_ascii_ping = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        "{\"jsonrpc\":\"2.0\",\"id\":\"caf\u{00e9}\",\"method\":\"ping\"}",
    )
    .unwrap();
    assert!(non_ascii_ping.contains("caf\u{00e9}"));
    let non_ascii_tool = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"caf\u{00e9}\"}}",
    )
    .unwrap();
    assert!(non_ascii_tool.contains("-32004"));
}

// ---------------------------------------------------------------------------
// 4. OS Tools tests
// ---------------------------------------------------------------------------

#[test]
fn os_tools_probe_ledger_and_deadline() {
    // Probe missing binary.
    assert_eq!(
        probe_binary("velum_definitely_nonexistent_binary_xyz_999"),
        ToolLedgerState::NotInstalled
    );

    let ledger = ToolLedgerEntry {
        tool: "git".to_string(),
        state: ToolLedgerState::Pass,
        detail: "ok".to_string(),
    };
    assert_eq!(
        ledger.to_json().get("state").and_then(JsonValue::as_str),
        Some("pass")
    );

    #[cfg(unix)]
    {
        assert_eq!(probe_binary("sh"), ToolLedgerState::Pass);

        // Env clearing: secret env var NOT leaked unless allowlisted; output cap enforced.
        let out = run_with_deadline(
            "sh",
            &["-c", "printf '%s|%s' \"$VELUM_ALLOW_TEST\" \"$HOME\""],
            None,
            Duration::from_secs(3),
            1024,
            &[("VELUM_ALLOW_TEST", "visible_ok")],
        )
        .expect("run sh");
        assert!(!out.timed_out);
        assert_eq!(out.exit_code, 0);
        // HOME is stripped by env_clear()!
        assert_eq!(String::from_utf8_lossy(&out.stdout), "visible_ok|");

        // Timeout enforcement kills entire process group (including grandchild PID) cleanly.
        let pid_file = env::temp_dir().join(format!("velum-gc-pid-{}", id_hex(8)));
        let cmd_str = format!("(sleep 5 & echo $! > '{}'; wait)", pid_file.display());
        let start = Instant::now();
        let timed = run_with_deadline(
            "sh",
            &["-c", &cmd_str],
            None,
            Duration::from_millis(250),
            1024,
            &[],
        )
        .expect("run sh tree with tight deadline");
        let elapsed = start.elapsed();
        assert!(timed.timed_out, "tree must hit 250ms deadline");
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
        if let Ok(pid_txt) = fs::read_to_string(&pid_file) {
            let gc_pid = pid_txt.trim();
            if !gc_pid.is_empty() {
                let alive = std::process::Command::new("kill")
                    .args(["-0", gc_pid])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                assert!(!alive, "grandchild pid {gc_pid} must be terminated");
            }
        }
        let _ = fs::remove_file(&pid_file);

        // Early-exiting parent whose grandchild keeps stdout open MUST NOT hang past deadline.
        let start2 = Instant::now();
        let early = run_with_deadline(
            "sh",
            &["-c", "sleep 5 & exit 0"],
            None,
            Duration::from_millis(250),
            1024,
            &[],
        )
        .expect("run early-exit parent");
        let elapsed2 = start2.elapsed();
        assert!(
            early.timed_out,
            "early-exit parent with open grandchild stdout must time out"
        );
        assert!(
            elapsed2 < Duration::from_secs(2),
            "early-exit parent must not hang past deadline; took {elapsed2:?}"
        );
    }

    #[cfg(windows)]
    {
        // 1. Waiting parent with slow grandchild returns promptly on timeout.
        let start = Instant::now();
        let timed = run_with_deadline(
            "cmd",
            &[
                "/C",
                "powershell -NoProfile -NonInteractive -Command Start-Sleep 5",
            ],
            None,
            Duration::from_millis(250),
            4096,
            &[],
        )
        .expect("spawn cmd");
        let elapsed = start.elapsed();
        assert!(timed.timed_out, "expected timeout");
        assert_eq!(timed.exit_code, -1);
        assert!(
            elapsed < Duration::from_secs(2),
            "deadline must return promptly, took {elapsed:?}"
        );

        // 2. Early-exiting parent whose grandchild inherits stdout MUST NOT hang past deadline.
        let start2 = Instant::now();
        let early = run_with_deadline(
            "cmd",
            &[
                "/C",
                "start /B powershell -NoProfile -NonInteractive -Command Start-Sleep 2",
            ],
            None,
            Duration::from_millis(300),
            4096,
            &[],
        )
        .expect("spawn early-exit cmd");
        let elapsed2 = start2.elapsed();
        assert!(
            early.timed_out,
            "early-exit parent with open grandchild stdout must time out"
        );
        assert!(
            elapsed2 < Duration::from_secs(2),
            "early-exit parent must not hang past deadline, took {elapsed2:?}"
        );

        // 3. Early-exiting parent with grandchild holding stdin blocked on a 512 KiB write
        // (stdout/stderr redirected to NUL) MUST time out and return promptly.
        let big_stdin = vec![b'x'; 512 * 1024];
        let start3 = Instant::now();
        let early_stdin = run_with_deadline(
            "cmd",
            &[
                "/C",
                "start /B powershell -NoProfile -NonInteractive -Command Start-Sleep 2 >NUL 2>&1",
            ],
            Some(&big_stdin),
            Duration::from_millis(300),
            4096,
            &[],
        )
        .expect("spawn early-exit stdin cmd");
        let elapsed3 = start3.elapsed();
        assert!(
            early_stdin.timed_out,
            "early-exit parent with blocked 512 KiB stdin must time out"
        );
        assert_eq!(early_stdin.exit_code, -1);
        assert!(
            elapsed3 < Duration::from_secs(2),
            "blocked stdin deadline must return promptly, took {elapsed3:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. CLI, ready, core-stamp, and embed-check tests
// ---------------------------------------------------------------------------

#[test]
fn cli_ready_core_stamp_and_embed_check() {
    // 1. `velum ready --json` emits canonical ReadyEnvelope fields + store
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = cli::run(
        &["ready".to_string(), "--json".to_string()],
        &b""[..],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0);
    let ready_val = JsonValue::parse(std::str::from_utf8(&out).unwrap().trim()).unwrap();
    assert_eq!(ready_val, ready_json());
    let env = ReadyEnvelope::from_json(&ready_val).expect("valid ReadyEnvelope");
    assert_eq!(env, ready_envelope());
    assert!(env.is_consistent());
    for required_key in [
        "tool",
        "version",
        "ready",
        "health",
        "state",
        "summary",
        "fix",
        "behind_commits",
        "analysed_at",
    ] {
        assert!(
            ready_val.get(required_key).is_some(),
            "velum ready --json missing canonical field '{required_key}': {ready_val:?}"
        );
    }
    assert_eq!(
        ready_val.get("ready").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        ready_val.get("tool").and_then(JsonValue::as_str),
        Some("velum")
    );
    assert_eq!(
        ready_val.get("health").and_then(JsonValue::as_str),
        Some("READY")
    );
    assert_eq!(
        ready_val.get("state").and_then(JsonValue::as_str),
        Some("ready")
    );
    assert_eq!(
        ready_val.get("store").and_then(JsonValue::as_str),
        Some("stateless")
    );

    // 2. `velum embed-check src/velum_core --json` matches compiled-in stamp.
    let core_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/velum_core");
    let report = check_embedded_dir(&core_dir).unwrap();
    assert!(
        report.matched,
        "src/velum_core must match compiled stamp: {report:?}"
    );
    assert_eq!(report.expected_stamp, compiled_core_stamp().combined_sha256);

    // 3. CRLF normalization: copying with CRLF still passes; mutating 1 byte fails.
    let tmp_dir = env::temp_dir().join(format!("velum-embed-test-{}", id_hex(8)));
    fs::create_dir_all(&tmp_dir).unwrap();
    for entry in fs::read_dir(&core_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            let content = fs::read_to_string(&p).unwrap();
            let crlf = content.replace('\n', "\r\n");
            fs::write(tmp_dir.join(p.file_name().unwrap()), crlf).unwrap();
        }
    }

    out.clear();
    err.clear();
    let crlf_code = cli::run(
        &[
            "embed-check".to_string(),
            tmp_dir.to_string_lossy().into_owned(),
            "--json".to_string(),
        ],
        &b""[..],
        &mut out,
        &mut err,
    );
    assert_eq!(
        crlf_code,
        0,
        "CRLF copy must still match stamp; out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );

    // Modify one file and confirm embed-check catches drift.
    let mod_path = tmp_dir.join("ssrf.rs");
    let mut s = fs::read_to_string(&mod_path).unwrap();
    s.push_str("\n// drift\n");
    fs::write(&mod_path, s).unwrap();

    out.clear();
    err.clear();
    let drift_code = cli::run(
        &[
            "embed-check".to_string(),
            tmp_dir.to_string_lossy().into_owned(),
            "--json".to_string(),
        ],
        &b""[..],
        &mut out,
        &mut err,
    );
    assert_eq!(drift_code, 1);
    let drift_json = JsonValue::parse(std::str::from_utf8(&out).unwrap().trim()).unwrap();
    assert_eq!(
        drift_json.get("match").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert!(String::from_utf8_lossy(&out).contains("ssrf.rs"));

    let _ = fs::remove_dir_all(&tmp_dir);

    // 4. `velum ssrf-check` (including VL4 Teredo & reserved IPv6 prefixes)
    for blocked_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[2001::53aa:64c:0:0:80ff:fffe]/",
        "http://[2001::53aa:64c:0:0:5601:5601]/",
        "http://[100::1]/",
        "http://[2001:2::1]/",
        "http://[2001:10::1]/",
        "http://[2001:20::1]/",
        "http://[3fff::1]/",
    ] {
        out.clear();
        err.clear();
        assert_eq!(
            cli::run(
                &[
                    "ssrf-check".to_string(),
                    "--json".to_string(),
                    blocked_url.to_string(),
                ],
                &b""[..],
                &mut out,
                &mut err
            ),
            1,
            "ssrf-check must block {blocked_url}"
        );
        let j = JsonValue::parse(std::str::from_utf8(&out).unwrap().trim()).unwrap();
        assert_eq!(j.get("allowed").and_then(JsonValue::as_bool), Some(false));
    }
    out.clear();
    err.clear();
    assert_eq!(
        cli::run(
            &[
                "ssrf-check".to_string(),
                "--allow-loopback".to_string(),
                "http://127.0.0.1:8080/health".to_string()
            ],
            &b""[..],
            &mut out,
            &mut err
        ),
        0
    );

    // 5. `run_with_deadline` with u64::MAX timeout caps safely without panicking (#133).
    #[cfg(windows)]
    let ok_max = run_with_deadline(
        "cmd",
        &["/C", "echo ok"],
        None,
        Duration::from_secs(u64::MAX),
        1024,
        &[],
    )
    .expect("u64::MAX timeout must not panic");
    #[cfg(unix)]
    let ok_max = run_with_deadline(
        "sh",
        &["-c", "printf ok"],
        None,
        Duration::from_secs(u64::MAX),
        1024,
        &[],
    )
    .expect("u64::MAX timeout must not panic");
    assert_eq!(ok_max.exit_code, 0);
    assert!(!ok_max.timed_out);
}
