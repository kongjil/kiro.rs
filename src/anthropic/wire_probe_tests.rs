//! 离线 Anthropic Messages API 格式探针测试夹具
//!
//! 启动完整 `create_router_with_state` HTTP 服务（含 `auth_middleware` 与
//! `into_claude_wire` 响应整形层），后端连接本地伪造 Kiro 上游，依次发送
//! `claude_format_probe.py` 的 6 个探针请求并将原始捕获写入
//! `format_probe_kiro_offline.json`，供 `--replay` 生成对比报告。

use std::{
    path::Path,
    sync::Arc,
    time::Instant,
};

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::post,
};
use bytes::Bytes;
use futures::StreamExt;
use serde_json::{Value, json};

use crate::{
    admin::client_keys::ClientKeyManager,
    kiro::{
        endpoint::{KiroEndpoint, RequestContext},
        model::credentials::KiroCredentials,
        parser::crc::crc32,
        provider::KiroProvider,
        token_manager::MultiTokenManager,
    },
    model::config::{Config, ToolCompatibilityMode},
};

use super::{middleware::AppState, router::create_router_with_state};

const PROBE_MODEL: &str = "claude-sonnet-4-5";
const TARGET_NAME: &str = "kiro";
const OUTPUT_JSON_PATH: &str = r"C:\Users\29398\.gemini\antigravity\brain\5199175c-a1db-4672-8096-bd0711dee956\scratch\probe\format_probe_kiro_offline.json";

struct LocalProbeEndpoint(String);

impl KiroEndpoint for LocalProbeEndpoint {
    fn name(&self) -> &'static str {
        "probe-fixture"
    }

    fn api_url(&self, _: &RequestContext<'_>) -> String {
        self.0.clone()
    }

    fn mcp_url(&self, _: &RequestContext<'_>) -> String {
        self.0.clone()
    }

    fn decorate_api(
        &self,
        req: reqwest::RequestBuilder,
        ctx: &RequestContext<'_>,
    ) -> reqwest::RequestBuilder {
        req.header("x-fixture-token", ctx.token)
    }

    fn decorate_mcp(
        &self,
        req: reqwest::RequestBuilder,
        _: &RequestContext<'_>,
    ) -> reqwest::RequestBuilder {
        req
    }

    fn transform_api_body(&self, body: &str, _: &RequestContext<'_>) -> String {
        body.to_owned()
    }
}

fn frame(event: &str, payload: Value) -> Bytes {
    frame_with_headers(&[(":message-type", "event"), (":event-type", event)], payload)
}

fn frame_with_headers(pairs: &[(&str, &str)], payload: Value) -> Bytes {
    let mut headers = Vec::new();
    for &(name, value) in pairs {
        headers.push(name.len() as u8);
        headers.extend_from_slice(name.as_bytes());
        headers.push(7);
        headers.extend_from_slice(&(value.len() as u16).to_be_bytes());
        headers.extend_from_slice(value.as_bytes());
    }
    let payload = serde_json::to_vec(&payload).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&((16 + headers.len() + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(&(headers.len() as u32).to_be_bytes());
    out.extend_from_slice(&crc32(&out).to_be_bytes());
    out.extend(headers);
    out.extend(payload);
    out.extend_from_slice(&crc32(&out).to_be_bytes());
    Bytes::from(out)
}

async fn fake_kiro_upstream(body: Bytes) -> Response {
    let body_str = String::from_utf8_lossy(&body);
    let mut frames = Vec::new();

    if body_str.contains("What's the weather in Paris?") {
        frames.extend_from_slice(&frame(
            "toolUseEvent",
            json!({
                "name": "get_weather",
                "toolUseId": "tooluse_paris_weather_1",
                "input": "{\"city\":",
                "stop": false
            }),
        ));
        frames.extend_from_slice(&frame(
            "toolUseEvent",
            json!({
                "name": "get_weather",
                "toolUseId": "tooluse_paris_weather_1",
                "input": "\"Paris\"}",
                "stop": true
            }),
        ));
        frames.extend_from_slice(&frame(
            "metadataEvent",
            json!({
                "tokenUsage": {
                    "uncachedInputTokens": 25,
                    "outputTokens": 18,
                    "cacheReadInputTokens": 0,
                    "cacheWriteInputTokens": 0
                }
            }),
        ));
    } else if body_str.contains("17*23") {
        frames.extend_from_slice(&frame(
            "reasoningContentEvent",
            json!({"text": "17 * 23 = 17 * 20 + 17 * 3 = 340 + 51 = 391."}),
        ));
        frames.extend_from_slice(&frame(
            "assistantResponseEvent",
            json!({"content": "391"}),
        ));
        frames.extend_from_slice(&frame(
            "metadataEvent",
            json!({
                "tokenUsage": {
                    "uncachedInputTokens": 22,
                    "outputTokens": 28,
                    "cacheReadInputTokens": 0,
                    "cacheWriteInputTokens": 0
                }
            }),
        ));
    } else {
        frames.extend_from_slice(&frame(
            "assistantResponseEvent",
            json!({"content": "pong"}),
        ));
        frames.extend_from_slice(&frame(
            "metadataEvent",
            json!({
                "tokenUsage": {
                    "uncachedInputTokens": 13,
                    "outputTokens": 2,
                    "cacheReadInputTokens": 0,
                    "cacheWriteInputTokens": 0
                }
            }),
        ));
    }

    frames.extend_from_slice(&frame(
        "meteringEvent",
        json!({"unit": "credit", "unitPlural": "credits", "usage": 0.01}),
    ));
    Response::new(Body::from(frames))
}

struct ProbeServer {
    base_url: String,
    api_key: String,
    upstream_task: tokio::task::JoinHandle<()>,
    gateway_task: tokio::task::JoinHandle<()>,
}

impl Drop for ProbeServer {
    fn drop(&mut self) {
        self.gateway_task.abort();
        self.upstream_task.abort();
    }
}

async fn start_probe_server() -> ProbeServer {
    let upstream_app = Router::new().route("/", post(fake_kiro_upstream));
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}/", upstream_listener.local_addr().unwrap());
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_app).await.unwrap();
    });

    let creds: Vec<KiroCredentials> = vec![
        serde_json::from_value(json!({
            "id": 1,
            "kiroApiKey": "fixture-probe-1",
            "machineId": "0000000000000000000000000000000000000000000000000000000000000000"
        }))
        .unwrap(),
    ];
    let manager = Arc::new(
        MultiTokenManager::new(Config::default(), creds, None, None, false).unwrap(),
    );
    let endpoints = std::collections::HashMap::from([(
        "probe-fixture".to_owned(),
        Arc::new(LocalProbeEndpoint(upstream_url)) as Arc<dyn KiroEndpoint>,
    )]);
    let provider = Arc::new(KiroProvider::new(
        manager,
        endpoints,
        "probe-fixture".to_owned(),
    ));

    let client_keys = Arc::new(ClientKeyManager::new());
    let key_entry = client_keys.create("probe-client".into(), None, None);

    let state = AppState::new(true, ToolCompatibilityMode::Raw)
        .with_shared_kiro_provider(provider)
        .with_usage(Some(client_keys), None, None);

    let gateway_app = create_router_with_state(state);
    let gateway_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", gateway_listener.local_addr().unwrap());
    let gateway_task = tokio::spawn(async move {
        axum::serve(gateway_listener, gateway_app).await.unwrap();
    });

    ProbeServer {
        base_url,
        api_key: key_entry.key,
        upstream_task,
        gateway_task,
    }
}

fn weather_tool() -> Value {
    json!({
        "name": "get_weather",
        "description": "Get the current weather for a city.",
        "input_schema": {
            "type": "object",
            "properties": {
                "city": {
                    "type": "string",
                    "description": "City name"
                }
            },
            "required": ["city"]
        }
    })
}

fn probe_definitions(model: &str) -> Vec<(&'static str, Value, bool)> {
    vec![
        (
            "text",
            json!({
                "model": model,
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "Reply with exactly: pong"}]
            }),
            false,
        ),
        (
            "text_stream",
            json!({
                "model": model,
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "Reply with exactly: pong"}]
            }),
            true,
        ),
        (
            "tool",
            json!({
                "model": model,
                "max_tokens": 256,
                "tools": [weather_tool()],
                "tool_choice": {"type": "tool", "name": "get_weather"},
                "messages": [{"role": "user", "content": "What's the weather in Paris?"}]
            }),
            false,
        ),
        (
            "tool_stream",
            json!({
                "model": model,
                "max_tokens": 256,
                "tools": [weather_tool()],
                "tool_choice": {"type": "tool", "name": "get_weather"},
                "messages": [{"role": "user", "content": "What's the weather in Paris?"}]
            }),
            true,
        ),
        (
            "error",
            json!({
                "model": model,
                "max_tokens": -1,
                "messages": [{"role": "user", "content": "hi"}]
            }),
            false,
        ),
        (
            "thinking_stream",
            json!({
                "model": model,
                "max_tokens": 2048,
                "thinking": {"type": "enabled", "budget_tokens": 1024},
                "messages": [{"role": "user", "content": "What is 17*23? Answer with just the number."}]
            }),
            true,
        ),
    ]
}

fn headers_to_json(headers: &HeaderMap) -> Value {
    let mut map = serde_json::Map::new();
    for (k, v) in headers {
        if let Ok(val) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), Value::String(val.to_string()));
        }
    }
    Value::Object(map)
}

fn flush_sse_event(
    ev_name: &mut Option<String>,
    data_lines: &mut Vec<String>,
    events: &mut Vec<Value>,
    started: Instant,
) {
    if ev_name.is_none() && data_lines.is_empty() {
        return;
    }
    let data = data_lines.join("\n");
    let t = (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    let mut item = serde_json::Map::new();
    item.insert(
        "event".to_string(),
        ev_name
            .take()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    item.insert("raw".to_string(), Value::String(data.clone()));
    item.insert("t".to_string(), json!(t));
    if data.trim() == "[DONE]" {
        item.insert("done_marker".to_string(), Value::Bool(true));
    } else {
        let parsed = serde_json::from_str::<Value>(&data).unwrap_or(Value::Null);
        item.insert("data".to_string(), parsed);
    }
    events.push(Value::Object(item));
    data_lines.clear();
}

async fn parse_sse_response(
    resp: reqwest::Response,
    started: Instant,
) -> (Vec<Value>, f64) {
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    let mut first_byte: Option<f64> = None;
    let mut ev_name: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();
    let mut events: Vec<Value> = Vec::new();

    let mut process_line = |raw_line: &[u8]| {
        let line = String::from_utf8_lossy(raw_line);
        let line = line.trim_end_matches(&['\r', '\n'][..]);
        if line.is_empty() {
            flush_sse_event(&mut ev_name, &mut data_lines, &mut events, started);
        } else if line.starts_with(':') {
            // SSE comment / keepalive
        } else if let Some(rest) = line.strip_prefix("event:") {
            ev_name = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("data:") {
            let val = if rest.starts_with(' ') {
                rest.trim_start_matches(' ')
            } else {
                rest
            };
            data_lines.push(val.to_string());
        }
    };

    while let Some(chunk) = stream.next().await {
        let chunk = chunk.unwrap();
        if first_byte.is_none() && !chunk.is_empty() {
            first_byte = Some(started.elapsed().as_secs_f64());
        }
        buf.extend_from_slice(&chunk);
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            process_line(&line);
        }
    }
    if !buf.is_empty() {
        process_line(&buf);
    }
    flush_sse_event(&mut ev_name, &mut data_lines, &mut events, started);

    (events, first_byte.unwrap_or_else(|| started.elapsed().as_secs_f64()))
}

async fn run_probe_request(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    mut body: Value,
    stream: bool,
) -> Value {
    if stream {
        body.as_object_mut()
            .unwrap()
            .insert("stream".to_string(), Value::Bool(true));
    }

    let mut req = client
        .post(url)
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .header(
            "accept",
            if stream {
                "text/event-stream"
            } else {
                "application/json"
            },
        )
        .header("user-agent", "claude-format-probe/1.0")
        .header("x-api-key", api_key);

    if body.get("thinking").is_some() {
        req = req.header("anthropic-beta", "interleaved-thinking-2025-05-14");
    }

    let started = Instant::now();
    let resp = req.json(&body).send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = headers_to_json(resp.headers());
    let ctype = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();

    let mut out = serde_json::Map::new();
    out.insert("status".to_string(), json!(status));
    out.insert("headers".to_string(), headers);
    out.insert("request_body".to_string(), body);

    if stream && ctype.contains("event-stream") {
        let (events, first_byte) = parse_sse_response(resp, started).await;
        out.insert("events".to_string(), Value::Array(events));
        out.insert("first_byte".to_string(), json!(first_byte));
    } else {
        let bytes = resp.bytes().await.unwrap();
        let first_byte = started.elapsed().as_secs_f64();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed = serde_json::from_str::<Value>(&raw).unwrap_or(Value::Null);
        out.insert("first_byte".to_string(), json!(first_byte));
        out.insert("raw".to_string(), Value::String(raw));
        out.insert("json".to_string(), parsed);
    }
    out.insert("elapsed".to_string(), json!(started.elapsed().as_secs_f64()));
    Value::Object(out)
}

fn raw_json_or_null(raw: &str) -> &str {
    if serde_json::from_str::<Value>(raw).is_ok() {
        raw
    } else {
        "null"
    }
}

/// 按原始线缆键顺序序列化单个探针结果，避免 `serde_json::Value` (`BTreeMap`)
/// 重排非流式 `json` 与流式 `events[*].data` 的键顺序。
fn serialize_probe_result(result: &Value) -> String {
    let mut parts = Vec::new();
    parts.push(format!("      \"status\": {}", result["status"]));
    parts.push(format!(
        "      \"headers\": {}",
        serde_json::to_string(&result["headers"]).unwrap()
    ));
    parts.push(format!(
        "      \"request_body\": {}",
        serde_json::to_string(&result["request_body"]).unwrap()
    ));
    if let Some(events) = result.get("events").and_then(Value::as_array) {
        let mut ev_strs = Vec::with_capacity(events.len());
        for ev in events {
            let raw = ev["raw"].as_str().unwrap_or("");
            let mut fields = vec![
                format!("\"event\": {}", serde_json::to_string(&ev["event"]).unwrap()),
                format!("\"raw\": {}", serde_json::to_string(raw).unwrap()),
                format!("\"t\": {}", ev["t"]),
            ];
            if ev.get("done_marker").and_then(Value::as_bool) == Some(true) {
                fields.push("\"done_marker\": true".to_string());
            } else {
                fields.push(format!("\"data\": {}", raw_json_or_null(raw)));
            }
            ev_strs.push(format!("        {{{}}}", fields.join(", ")));
        }
        parts.push(format!("      \"events\": [\n{}\n      ]", ev_strs.join(",\n")));
        parts.push(format!("      \"first_byte\": {}", result["first_byte"]));
    } else {
        let raw = result["raw"].as_str().unwrap_or("");
        parts.push(format!("      \"first_byte\": {}", result["first_byte"]));
        parts.push(format!("      \"raw\": {}", serde_json::to_string(raw).unwrap()));
        parts.push(format!("      \"json\": {}", raw_json_or_null(raw)));
    }
    parts.push(format!("      \"elapsed\": {}", result["elapsed"]));
    format!("{{\n{}\n    }}", parts.join(",\n"))
}

#[tokio::test]
async fn offline_claude_format_probe_harness() {
    let server = start_probe_server().await;
    let url = format!("{}/v1/messages", server.base_url);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let probes = probe_definitions(PROBE_MODEL);
    let mut ordered_entries: Vec<(&'static str, Value)> = Vec::with_capacity(probes.len());
    for (name, body, stream) in probes {
        let result = run_probe_request(&client, &url, &server.api_key, body, stream).await;
        ordered_entries.push((name, result));
    }

    // 按 PROBES 定义顺序序列化顶层 JSON 对象，保证 --replay 表格顺序与键顺序与真实线上一致。
    let mut json_text = String::from("{\n");
    for (idx, (probe_name, probe_result)) in ordered_entries.iter().enumerate() {
        let body = serialize_probe_result(probe_result);
        json_text.push_str(&format!(
            "  {}: {{\n    {}: {}\n  }}",
            serde_json::to_string(probe_name).unwrap(),
            serde_json::to_string(TARGET_NAME).unwrap(),
            body
        ));
        if idx + 1 < ordered_entries.len() {
            json_text.push(',');
        }
        json_text.push('\n');
    }
    json_text.push_str("}\n");

    let out_path = Path::new(OUTPUT_JSON_PATH);
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(out_path, &json_text).unwrap();

    // 基本合理性断言：确保 6 个探针均产生预期形状
    let by_name = |name: &str| -> &Value {
        &ordered_entries
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap()
            .1
    };

    let text_res = by_name("text");
    assert_eq!(text_res["status"], 200);
    assert_eq!(text_res["json"]["content"][0]["text"], "pong");
    assert_eq!(text_res["json"]["stop_reason"], "end_turn");
    assert!(text_res["headers"]["request-id"].as_str().is_some());

    let text_stream_res = by_name("text_stream");
    assert_eq!(text_stream_res["status"], 200);
    let ts_text: String = text_stream_res["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| {
            let d = &e["data"];
            (d["type"] == "content_block_delta" && d["delta"]["type"] == "text_delta")
                .then(|| d["delta"]["text"].as_str())
                .flatten()
        })
        .collect();
    assert_eq!(ts_text, "pong");

    let tool_res = by_name("tool");
    assert_eq!(tool_res["status"], 200);
    assert_eq!(tool_res["json"]["stop_reason"], "tool_use");
    assert_eq!(tool_res["json"]["content"][0]["name"], "get_weather");
    assert_eq!(tool_res["json"]["content"][0]["input"], json!({"city": "Paris"}));

    let tool_stream_res = by_name("tool_stream");
    assert_eq!(tool_stream_res["status"], 200);
    let tool_deltas: Vec<&str> = tool_stream_res["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| {
            let d = &e["data"];
            (d["type"] == "content_block_delta" && d["delta"]["type"] == "input_json_delta")
                .then(|| d["delta"]["partial_json"].as_str())
                .flatten()
        })
        .collect();
    assert!(tool_deltas.len() >= 2, "expected >=2 input_json_delta events: {tool_deltas:?}");
    let tool_json: Value = serde_json::from_str(&tool_deltas.concat()).unwrap();
    assert_eq!(tool_json, json!({"city": "Paris"}));

    let err_res = by_name("error");
    assert_eq!(err_res["status"], StatusCode::BAD_REQUEST.as_u16());
    assert_eq!(err_res["json"]["type"], "error");
    assert_eq!(err_res["json"]["error"]["type"], "invalid_request_error");
    assert_eq!(
        err_res["headers"]["request-id"],
        err_res["json"]["request_id"]
    );

    let thinking_res = by_name("thinking_stream");
    assert_eq!(thinking_res["status"], 200);
    let events = thinking_res["events"].as_array().unwrap();
    assert!(events.iter().any(|e| {
        e["data"]["type"] == "content_block_delta" && e["data"]["delta"]["type"] == "thinking_delta"
    }));
    assert!(events.iter().any(|e| {
        e["data"]["type"] == "content_block_delta" && e["data"]["delta"]["type"] == "signature_delta"
    }));
    let think_text: String = events
        .iter()
        .filter_map(|e| {
            let d = &e["data"];
            (d["type"] == "content_block_delta" && d["delta"]["type"] == "text_delta")
                .then(|| d["delta"]["text"].as_str())
                .flatten()
        })
        .collect();
    assert_eq!(think_text, "391");
}
