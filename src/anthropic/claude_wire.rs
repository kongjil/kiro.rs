//! 直连 Claude 端点的出站整形
//!
//! `/v1/messages` 与 `/cc/v1/messages` 的响应在发给客户端之前经过这里，按官方
//! API 的形态重新序列化：
//!
//! - **键顺序**：serde_json 没开 `preserve_order`，`json!` 构造的对象一律按字母序输出
//!   （`content` 排在 `id` 前面），这里改回官方顺序。非流式消息与流式
//!   `message_start.message` 的顺序不同（后者 `model` 打头），分开处理。
//! - **官方固定字段**：补齐官方响应里总会出现、但上游 Kiro 没有对应概念的字段——
//!   `stop_details`（无细节时为 `null`，拒答时为 `{type: refusal, ...}`）、非流式的
//!   `context_management: null`、`usage.service_tier / inference_geo / speed`，以及
//!   `tool_use` 块的 `caller: {type: direct}`。已存在的字段一律不覆盖。
//! - **SSE 形态**：首个 `ping` 补在第一个 `content_block_start` 之后；每个 `tool_use`
//!   块开头先发一条空的 `input_json_delta`；`partial_json` 统一成官方 `": "` / `", "`
//!   分隔；`data` 行末尾 `}` 前带随机长度空格填充（官方流同样如此）。
//! - **`request-id` 响应头**：与错误体里的 `request_id` 一致，形如 `req_011...`。
//!
//! 不删除任何字段：`usage` 里的 Kiro 计费字段（`credit_*`）和缓存 TTL 拆分都要原样
//! 到达客户端，下游计费系统靠它们核算成本。
//!
//! 非 JSON 的响应（如请求体解析失败时 axum 的纯文本拒绝）原样放行。

use std::collections::HashMap;

use axum::{
    body::Body,
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Json, Response},
};
use bytes::Bytes;
use futures::{Stream, StreamExt, stream};
use serde_json::{Map, Value, json};

use super::types::ErrorResponse;

/// 非流式响应体的消息对象。
const MESSAGE_ORDER: &[&str] = &[
    "id",
    "type",
    "role",
    "model",
    "content",
    "stop_reason",
    "stop_sequence",
    "stop_details",
    "context_management",
    "usage",
];

/// 流式 `message_start.message`：官方流里 `model` 排在最前面。
const STREAM_MESSAGE_ORDER: &[&str] = &[
    "model",
    "id",
    "type",
    "role",
    "content",
    "stop_reason",
    "stop_sequence",
    "stop_details",
    "usage",
];

const USAGE_ORDER: &[&str] = &[
    "input_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
    "cache_creation",
    "output_tokens",
    "server_tool_use",
    "service_tier",
    "inference_geo",
    "speed",
    "iterations",
];

/// 响应扩展标记：当前客户端 Key 开启了 `hideCreditFields`，出站时剥离 `usage.credit_*`。
#[derive(Clone, Copy, Debug)]
pub(crate) struct HideCreditFields;

/// 流式事件、内容块、delta 与错误对象：`type` 打头，其余按官方示例的先后。
const EVENT_ORDER: &[&str] = &[
    "type",
    "index",
    "id",
    "tool_use_id",
    "name",
    "input",
    "content_block",
    "delta",
    "message",
    "error",
    "text",
    "thinking",
    "signature",
    "data",
    "partial_json",
    "citation",
    "citations",
    "content",
    "stop_reason",
    "stop_sequence",
    "stop_details",
    "category",
    "explanation",
    "usage",
];

/// `usage.cache_creation`：按 TTL 拆分的缓存写入量。
const CACHE_CREATION_ORDER: &[&str] =
    &["ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens"];

const WEB_SEARCH_RESULT_ORDER: &[&str] = &["type", "title", "url", "encrypted_content", "page_age"];

const CITATION_ORDER: &[&str] = &["type", "cited_text", "url", "title", "encrypted_index"];

/// 官方 `usage.service_tier`：未购买优先级通道的请求均为 standard。
const USAGE_SERVICE_TIER: &str = "standard";
/// 官方 `usage.inference_geo`：未使用数据驻留参数时的取值。
const USAGE_INFERENCE_GEO: &str = "not_available";
/// 官方 `usage.speed`：非 fast 模式均为 standard。
const USAGE_SPEED: &str = "standard";

/// 官方 ping 事件的原样写法（`type` 与值之间带空格）。
const PING_EVENT: &[u8] = b"event: ping\ndata: {\"type\": \"ping\"}\n\n";

/// 按 Claude 的形态重写响应体，并补齐 `request-id` 响应头。
pub(crate) async fn into_claude_wire(response: Response) -> Response {
    let hide_credits = response.extensions().get::<HideCreditFields>().is_some();
    let (is_sse, is_json) = {
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .trim();
        let starts_ignore_case = |prefix: &str| {
            content_type.len() >= prefix.len()
                && content_type.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        };
        (
            starts_ignore_case("text/event-stream"),
            starts_ignore_case("application/json"),
        )
    };

    if is_sse {
        let (mut parts, body) = response.into_parts();
        ensure_request_id(&mut parts.headers, None);
        return Response::from_parts(
            parts,
            Body::from_stream(rewrite_sse_body(body, true, hide_credits)),
        );
    }
    if !is_json {
        let mut response = response;
        ensure_request_id(response.headers_mut(), None);
        return response;
    }

    let (mut parts, body) = response.into_parts();
    let bytes = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!("failed to read response body for Claude wire rewrite: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse::new(
                    "api_error",
                    "Failed to read response body",
                )),
            )
                .into_response();
        }
    };
    let (body, body_request_id) = match serde_json::from_slice::<Value>(&bytes) {
        Ok(mut value) => {
            let request_id = value
                .get("request_id")
                .and_then(Value::as_str)
                .map(str::to_string);
            normalize_json_body(&mut value, hide_credits);
            (Bytes::from(to_claude_json(&value)), request_id)
        }
        Err(_) => (bytes, None),
    };
    ensure_request_id(&mut parts.headers, body_request_id.as_deref());
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(body))
}

/// 官方每个响应都带 `request-id` 头；错误体里有 `request_id` 时两者保持一致。
fn ensure_request_id(headers: &mut axum::http::HeaderMap, body_request_id: Option<&str>) {
    let name = HeaderName::from_static("request-id");
    if headers.contains_key(&name) {
        return;
    }
    let id = body_request_id
        .map(str::to_string)
        .unwrap_or_else(super::ids::request_id);
    if let Ok(value) = HeaderValue::from_str(&id) {
        headers.insert(name, value);
    }
}

#[cfg(test)]
fn rewrite_json(bytes: &[u8]) -> Option<String> {
    let mut value: Value = serde_json::from_slice(bytes).ok()?;
    normalize_json_body(&mut value, false);
    Some(to_claude_json(&value))
}

/// 非流式响应体：只整形消息对象，错误体等其它形态保持原字段。
fn normalize_json_body(value: &mut Value, hide_credits: bool) {
    if let Value::Object(map) = value
        && map.get("type").and_then(Value::as_str) == Some("message")
    {
        normalize_message(map, false, hide_credits);
    }
}

/// 补齐消息对象上的官方固定字段。`streaming` 为 `message_start.message`。
fn normalize_message(message: &mut Map<String, Value>, streaming: bool, hide_credits: bool) {
    // 剥离内部供 OpenAI / Responses 桥接消费的推理暂存字段，严禁向 Anthropic 客户端泄露内部键名
    message.remove("kiro_thinking");
    let refusal = message.get("stop_reason").and_then(Value::as_str) == Some("refusal");
    normalize_stop_details(message, refusal);
    if !streaming {
        message
            .entry("context_management")
            .or_insert(Value::Null);
    }
    if let Some(Value::Object(usage)) = message.get_mut("usage") {
        normalize_message_usage(usage, streaming, hide_credits);
    }
    if let Some(Value::Array(content)) = message.get_mut("content") {
        for block in content {
            if let Value::Object(block) = block {
                normalize_content_block(block);
            }
        }
    }
}

/// `stop_details`：无细节时为 `null`；拒答时为 `{type: refusal, category, explanation}`，
/// 缺失的 `category` / `explanation` 以 `null` 补齐（与官方 SDK 类型一致）。
fn normalize_stop_details(target: &mut Map<String, Value>, refusal: bool) {
    match target.get_mut("stop_details") {
        Some(Value::Object(details)) => {
            if details.get("type").and_then(Value::as_str) == Some("refusal") {
                details.entry("category").or_insert(Value::Null);
                details.entry("explanation").or_insert(Value::Null);
            }
        }
        Some(_) => {}
        None => {
            let details = if refusal {
                json!({"type": "refusal", "category": null, "explanation": null})
            } else {
                Value::Null
            };
            target.insert("stop_details".to_string(), details);
        }
    }
}

/// 消息级 `usage`（非流式与 `message_start`）补齐官方的通道 / 区域 / 速度字段；
/// 非流式 `message.usage` 同时包含 `iterations: null`，流式 `message_start.message.usage` 不含 `iterations`。
fn normalize_message_usage(usage: &mut Map<String, Value>, streaming: bool, hide_credits: bool) {
    if hide_credits {
        strip_credit_fields(usage);
    }
    if !(usage.contains_key("input_tokens") && usage.contains_key("output_tokens")) {
        return;
    }
    for (key, value) in [
        ("service_tier", USAGE_SERVICE_TIER),
        ("inference_geo", USAGE_INFERENCE_GEO),
        ("speed", USAGE_SPEED),
    ] {
        usage
            .entry(key)
            .or_insert_with(|| Value::String(value.to_string()));
    }
    if !streaming {
        usage.entry("iterations").or_insert(Value::Null);
    }
}

fn strip_credit_fields(usage: &mut Map<String, Value>) {
    usage.remove("credit_usage");
    usage.remove("credit_unit");
    usage.remove("credit_unit_plural");
}

/// 模型直接发起的工具调用带 `caller: {type: direct}`。
fn normalize_content_block(block: &mut Map<String, Value>) {
    if block.get("type").and_then(Value::as_str) == Some("tool_use") {
        block
            .entry("caller")
            .or_insert_with(|| json!({"type": "direct"}));
    }
}

fn to_claude_json(value: &Value) -> String {
    let mut out = Vec::with_capacity(256);
    write_value(&mut out, value, None);
    // `serde_json::to_writer` 与本函数仅写入合法 ASCII 标点及 UTF-8 JSON 字节。
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn write_value(out: &mut Vec<u8>, value: &Value, key: Option<&str>) {
    match value {
        // 工具参数保持模型给出的内容不动，直接写入字节缓冲避免中间 String 分配
        _ if key == Some("input") => {
            let _ = serde_json::to_writer(&mut *out, value);
        }
        Value::Object(map) => write_object(out, map, key_order(map, key)),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(out, item, None);
            }
            out.push(b']');
        }
        scalar => {
            let _ = serde_json::to_writer(&mut *out, scalar);
        }
    }
}

fn key_order(map: &Map<String, Value>, key: Option<&str>) -> &'static [&'static str] {
    match key {
        Some("usage") => return USAGE_ORDER,
        Some("cache_creation") => return CACHE_CREATION_ORDER,
        _ => {}
    }
    match map.get("type").and_then(Value::as_str) {
        // 流式 message_start 里的消息对象挂在 `message` 键下
        Some("message") if key == Some("message") => STREAM_MESSAGE_ORDER,
        Some("message") => MESSAGE_ORDER,
        Some("web_search_result") => WEB_SEARCH_RESULT_ORDER,
        Some("web_search_result_location") => CITATION_ORDER,
        _ => EVENT_ORDER,
    }
}

/// 先按 `order` 输出列出的键，未列出的键排在后面、保持原有顺序。
fn write_object(out: &mut Vec<u8>, map: &Map<String, Value>, order: &[&str]) {
    let listed = order
        .iter()
        .filter_map(|key| map.get(*key).map(|value| (*key, value)));
    let rest = map
        .iter()
        .filter(|(key, _)| !order.contains(&key.as_str()))
        .map(|(key, value)| (key.as_str(), value));

    out.push(b'{');
    for (i, (key, value)) in listed.chain(rest).enumerate() {
        if i > 0 {
            out.push(b',');
        }
        let _ = serde_json::to_writer(&mut *out, key);
        out.push(b':');
        write_value(out, value, Some(key));
    }
    out.push(b'}');
}

fn rewrite_sse_body(
    body: Body,
    pad: bool,
    hide_credits: bool,
) -> impl Stream<Item = Result<Bytes, axum::Error>> {
    stream::unfold(
        Some((body.into_data_stream(), SseRewriter::new_with_options(pad, hide_credits))),
        |state| async move {
            let (mut body, mut rewriter) = state?;
            loop {
                match body.next().await {
                    Some(Ok(chunk)) => {
                        let out = rewriter.push(&chunk);
                        if !out.is_empty() {
                            return Some((Ok(Bytes::from(out)), Some((body, rewriter))));
                        }
                    }
                    Some(Err(e)) => return Some((Err(e), None)),
                    None => {
                        let rest = rewriter.finish();
                        return (!rest.is_empty()).then(|| (Ok(Bytes::from(rest)), None));
                    }
                }
            }
        },
    )
}

/// 把工具参数分片统一成官方 `{"key": "value", "n": 1}` 的分隔写法。
///
/// 分片可能在任意位置切断（包括字符串中间和转义符之后），状态按块跨分片保留。
/// 字符串内的内容一字不改；字符串外的空白属于无意义空白，丢掉后按官方格式补回。
#[derive(Default)]
struct PartialJsonSpacer {
    in_string: bool,
    escaped: bool,
}

impl PartialJsonSpacer {
    fn feed(&mut self, fragment: &str) -> String {
        let mut out = String::with_capacity(fragment.len() + fragment.len() / 4);
        for c in fragment.chars() {
            if self.in_string {
                out.push(c);
                if self.escaped {
                    self.escaped = false;
                } else if c == '\\' {
                    self.escaped = true;
                } else if c == '"' {
                    self.in_string = false;
                }
                continue;
            }
            match c {
                '"' => {
                    self.in_string = true;
                    out.push(c);
                }
                ':' => out.push_str(": "),
                ',' => out.push_str(", "),
                c if c.is_whitespace() => {}
                c => out.push(c),
            }
        }
        out
    }
}

/// 逐个 SSE 事件重写；跨分片的事件攒齐再处理。
struct SseRewriter {
    pending: Vec<u8>,
    /// 是否在 `data` 行末尾 `}` 前填充空格（测试中关闭以便逐字节比对）
    pad: bool,
    /// 是否剥离出站 `usage.credit_*` 扩展字段
    hide_credits: bool,
    /// 已发出过 ping（上游保活 ping 或开头补发的 ping）
    ping_sent: bool,
    /// 各 tool_use 块的 `partial_json` 分隔整形状态
    spacers: HashMap<i64, PartialJsonSpacer>,
}

impl SseRewriter {
    #[cfg(test)]
    fn new(pad: bool) -> Self {
        Self::new_with_options(pad, false)
    }

    fn new_with_options(pad: bool, hide_credits: bool) -> Self {
        Self {
            pending: Vec::new(),
            pad,
            hide_credits,
            ping_sent: false,
            spacers: HashMap::new(),
        }
    }

    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        let mut pending = std::mem::take(&mut self.pending);
        let mut out = Vec::new();
        let mut cursor = 0usize;
        while cursor < pending.len() {
            let Some(frame_len) = find_sse_event_end(&pending[cursor..]) else {
                break;
            };
            let event = &pending[cursor..cursor + frame_len];
            cursor += frame_len;
            out.extend(self.rewrite_event(event));
        }
        if cursor > 0 {
            pending.drain(..cursor);
        }
        self.pending = pending;
        out
    }

    /// 流结束时处理尾部残余：若是完整 JSON `data:` 事件则仍执行整形（防隐藏字段泄露），
    /// 否则作为不完整片段原样发出。
    fn finish(&mut self) -> Vec<u8> {
        let rest = std::mem::take(&mut self.pending);
        if rest.is_empty() {
            return rest;
        }
        self.rewrite_event(&rest)
    }

    fn rewrite_event(&mut self, event: &[u8]) -> Vec<u8> {
        let Ok(text) = std::str::from_utf8(event) else {
            return event.to_vec();
        };
        // ping 保持官方的 `{"type": "ping"}` 写法（兼容 LF 与 CRLF）
        if text.starts_with("event: ping\n") || text.starts_with("event: ping\r\n") {
            self.ping_sent = true;
            return event.to_vec();
        }
        let mut out = String::with_capacity(text.len() + 32);
        let mut follow_up: Vec<u8> = Vec::new();
        for line in text.split_inclusive('\n') {
            let (content, line_end) = if let Some(content) = line.strip_suffix("\r\n") {
                (content, "\r\n")
            } else if let Some(content) = line.strip_suffix('\n') {
                (content, "\n")
            } else {
                (line, "")
            };
            let parsed = content
                .strip_prefix("data:")
                .map(str::trim_start)
                .and_then(|data| serde_json::from_str::<Value>(data).ok());
            match parsed {
                Some(mut value) => {
                    follow_up.extend(self.normalize_event(&mut value));
                    out.push_str("data: ");
                    out.push_str(&self.pad_json(to_claude_json(&value)));
                    out.push_str(line_end);
                }
                None => out.push_str(line),
            }
        }
        let mut bytes = out.into_bytes();
        if !follow_up.is_empty() && !bytes.ends_with(b"\n\n") && !bytes.ends_with(b"\r\n\r\n") {
            if bytes.ends_with(b"\r\n") {
                bytes.extend_from_slice(b"\r\n");
            } else if bytes.ends_with(b"\n") {
                bytes.push(b'\n');
            } else {
                bytes.extend_from_slice(b"\n\n");
            }
        }
        bytes.extend(follow_up);
        bytes
    }

    /// 整形单个事件的 data；返回需要紧跟在该事件之后发出的补充事件。
    fn normalize_event(&mut self, data: &mut Value) -> Vec<u8> {
        let Value::Object(event) = data else {
            return Vec::new();
        };
        event.remove("kiro_thinking");
        let event_type = event
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let index = event.get("index").and_then(Value::as_i64);
        let mut follow_up = Vec::new();
        match event_type.as_str() {
            "message_start" => {
                if let Some(Value::Object(message)) = event.get_mut("message") {
                    normalize_message(message, true, self.hide_credits);
                }
            }
            "content_block_start" => {
                let mut is_tool_use = false;
                if let Some(Value::Object(block)) = event.get_mut("content_block") {
                    normalize_content_block(block);
                    is_tool_use = block.get("type").and_then(Value::as_str) == Some("tool_use");
                }
                if !self.ping_sent {
                    self.ping_sent = true;
                    follow_up.extend_from_slice(PING_EVENT);
                }
                if is_tool_use && let Some(index) = index {
                    self.spacers.insert(index, PartialJsonSpacer::default());
                    let empty = json!({
                        "type": "content_block_delta",
                        "index": index,
                        "delta": {"type": "input_json_delta", "partial_json": ""},
                    });
                    follow_up.extend_from_slice(b"event: content_block_delta\ndata: ");
                    follow_up.extend_from_slice(self.pad_json(to_claude_json(&empty)).as_bytes());
                    follow_up.extend_from_slice(b"\n\n");
                }
            }
            "content_block_delta" => {
                if let (Some(index), Some(Value::Object(delta))) = (index, event.get_mut("delta"))
                    && delta.get("type").and_then(Value::as_str) == Some("input_json_delta")
                    && let Some(Value::String(partial)) = delta.get_mut("partial_json")
                {
                    let spacer = self.spacers.entry(index).or_default();
                    *partial = spacer.feed(partial);
                }
            }
            "content_block_stop" => {
                if let Some(index) = index {
                    self.spacers.remove(&index);
                }
            }
            "message_delta" => {
                if let Some(Value::Object(delta)) = event.get_mut("delta") {
                    let refusal =
                        delta.get("stop_reason").and_then(Value::as_str) == Some("refusal");
                    normalize_stop_details(delta, refusal);
                }
                if let Some(Value::Object(usage)) = event.get_mut("usage") {
                    if self.hide_credits {
                        strip_credit_fields(usage);
                    }
                    if usage.contains_key("output_tokens") {
                        usage.entry("iterations").or_insert(Value::Null);
                    }
                }
            }
            _ => {}
        }
        follow_up
    }

    /// 官方流的大部分 data 行在末尾 `}` 前带一段长度不定的空格。
    fn pad_json(&self, json: String) -> String {
        if !self.pad || !json.ends_with('}') || fastrand::u8(..7) == 0 {
            return json;
        }
        let spaces = fastrand::usize(1..=14);
        let mut padded = String::with_capacity(json.len() + spaces);
        padded.push_str(&json[..json.len() - 1]);
        padded.extend(std::iter::repeat_n(' ', spaces));
        padded.push('}');
        padded
    }
}

/// 在字节缓冲中查找首个完整 SSE 事件的结束偏移（含 `\n\n` 或 `\r\n\r\n` 分隔符）。
fn find_sse_event_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 2);
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    async fn body_string(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// 去掉 data 行末尾 `}` 前的随机空格填充，便于逐字节比对。
    fn strip_padding(sse: &str) -> String {
        sse.split_inclusive('\n')
            .map(|line| {
                let (content, end) = match line.strip_suffix('\n') {
                    Some(content) => (content, "\n"),
                    None => (line, ""),
                };
                if content.starts_with("data: ") && content.ends_with('}') {
                    let body = content[..content.len() - 1].trim_end_matches(' ');
                    format!("{body}}}{end}")
                } else {
                    line.to_string()
                }
            })
            .collect()
    }

    fn rewrite_all(raw: &str) -> String {
        let mut rewriter = SseRewriter::new(false);
        let mut out = rewriter.push(raw.as_bytes());
        out.extend(rewriter.finish());
        String::from_utf8(out).unwrap()
    }

    #[tokio::test]
    async fn json_message_matches_official_shape_and_keeps_billing_fields() {
        let body = json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "content": [
                { "type": "text", "text": "hi" },
                { "type": "tool_use", "id": "toolu_1", "name": "Bash", "input": { "command": "ls", "cwd": "/" } }
            ],
            "model": "claude-sonnet-4-5",
            "stop_reason": "tool_use",
            "stop_sequence": null,
            "usage": {
                "input_tokens": 10,
                "output_tokens": 5,
                "cache_creation_input_tokens": 3,
                "cache_read_input_tokens": 2,
                "cache_creation": { "ephemeral_1h_input_tokens": 1, "ephemeral_5m_input_tokens": 2 },
                "credit_usage": 0.42,
                "credit_unit": "credit",
                "credit_unit_plural": "credits"
            }
        });
        let response = into_claude_wire(Json(body).into_response()).await;
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/json"
        );
        let request_id = response.headers()["request-id"].to_str().unwrap().to_string();
        assert!(request_id.starts_with("req_011") && request_id.len() == 28, "{request_id}");
        assert_eq!(
            body_string(response).await,
            concat!(
                r#"{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-5","#,
                r#""content":[{"type":"text","text":"hi"},"#,
                r#"{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"ls","cwd":"/"},"caller":{"type":"direct"}}],"#,
                r#""stop_reason":"tool_use","stop_sequence":null,"stop_details":null,"context_management":null,"#,
                r#""usage":{"input_tokens":10,"cache_creation_input_tokens":3,"cache_read_input_tokens":2,"#,
                r#""cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":1},"#,
                r#""output_tokens":5,"service_tier":"standard","inference_geo":"not_available","speed":"standard","iterations":null,"#,
                r#""credit_unit":"credit","credit_unit_plural":"credits","credit_usage":0.42}}"#
            )
        );
    }

    #[test]
    fn existing_official_fields_are_never_overwritten() {
        let body = json!({
            "id": "msg_1", "type": "message", "role": "assistant", "content": [],
            "model": "m", "stop_reason": "refusal", "stop_sequence": null,
            "stop_details": {"type": "refusal", "category": "cyber"},
            "usage": {"input_tokens": 1, "output_tokens": 1, "service_tier": "priority"}
        });
        let out = rewrite_json(body.to_string().as_bytes()).unwrap();
        assert!(out.contains(r#""stop_details":{"type":"refusal","category":"cyber","explanation":null}"#), "{out}");
        assert!(out.contains(r#""service_tier":"priority""#), "{out}");
    }

    #[test]
    fn bare_refusal_gets_official_refusal_details() {
        let body = json!({
            "id": "msg_1", "type": "message", "role": "assistant", "content": [],
            "model": "m", "stop_reason": "refusal", "stop_sequence": null,
            "usage": {"input_tokens": 1, "output_tokens": 1}
        });
        let out = rewrite_json(body.to_string().as_bytes()).unwrap();
        assert!(out.contains(r#""stop_details":{"type":"refusal","category":null,"explanation":null}"#), "{out}");
    }

    #[tokio::test]
    async fn json_error_keeps_status_and_mirrors_request_id_header() {
        let response = (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse::new("invalid_request_error", "bad")),
        )
            .into_response();
        let response = into_claude_wire(response).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let header_id = response.headers()["request-id"].to_str().unwrap().to_string();
        let body = body_string(response).await;
        assert!(
            body.starts_with(
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"bad"},"request_id":"req_"#
            ),
            "{body}"
        );
        let value: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["request_id"], header_id);
        assert!(!body.contains("stop_details"), "{body}");
    }

    #[tokio::test]
    async fn non_json_response_passes_through() {
        let response = (StatusCode::UNSUPPORTED_MEDIA_TYPE, "plain text").into_response();
        let response = into_claude_wire(response).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(response.headers().contains_key("request-id"));
        assert_eq!(body_string(response).await, "plain text");
    }

    #[tokio::test]
    async fn sse_events_follow_official_order_across_chunk_boundaries() {
        let message_start = json!({
            "type": "message_start",
            "message": {
                "id": "msg_1", "type": "message", "role": "assistant", "content": [],
                "model": "claude-sonnet-4-5", "stop_reason": null, "stop_sequence": null,
                "usage": { "input_tokens": 10, "output_tokens": 1, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0 }
            }
        });
        let message_delta = json!({
            "type": "message_delta",
            "delta": { "stop_reason": "end_turn", "stop_sequence": null },
            "usage": {
                "input_tokens": 10, "output_tokens": 7,
                "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0,
                "credit_usage": 0.42, "credit_unit": "credit", "credit_unit_plural": "credits"
            }
        });
        let raw = format!(
            "event: message_start\ndata: {message_start}\n\n\
             event: content_block_start\ndata: {{\"content_block\":{{\"text\":\"\",\"type\":\"text\"}},\"index\":0,\"type\":\"content_block_start\"}}\n\n\
             event: content_block_stop\ndata: {{\"index\":0,\"type\":\"content_block_stop\"}}\n\n\
             event: message_delta\ndata: {message_delta}\n\n\
             event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
        );
        // 故意在事件中间切分
        let chunks: Vec<Result<Bytes, Infallible>> = raw
            .as_bytes()
            .chunks(37)
            .map(|chunk| Ok(Bytes::copy_from_slice(chunk)))
            .collect();
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .header("x-accel-buffering", "no")
            .body(Body::from_stream(stream::iter(chunks)))
            .unwrap();

        let response = into_claude_wire(response).await;
        assert_eq!(response.headers()["x-accel-buffering"], "no");
        assert!(response.headers().contains_key("request-id"));
        assert_eq!(
            strip_padding(&body_string(response).await),
            concat!(
                "event: message_start\n",
                r#"data: {"type":"message_start","message":{"model":"claude-sonnet-4-5","id":"msg_1","type":"message","role":"assistant","content":[],"stop_reason":null,"stop_sequence":null,"stop_details":null,"usage":{"input_tokens":10,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":1,"service_tier":"standard","inference_geo":"not_available","speed":"standard"}}}"#,
                "\n\n",
                "event: content_block_start\n",
                r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
                "\n\n",
                "event: ping\ndata: {\"type\": \"ping\"}\n\n",
                "event: content_block_stop\n",
                r#"data: {"type":"content_block_stop","index":0}"#,
                "\n\n",
                "event: message_delta\n",
                r#"data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null,"stop_details":null},"usage":{"input_tokens":10,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":7,"iterations":null,"credit_unit":"credit","credit_unit_plural":"credits","credit_usage":0.42}}"#,
                "\n\n",
                "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            )
        );
    }

    #[test]
    fn existing_ping_is_not_duplicated() {
        let out = rewrite_all(concat!(
            "event: ping\ndata: {\"type\": \"ping\"}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        ));
        assert_eq!(out.matches("event: ping").count(), 1, "{out}");
    }

    #[test]
    fn tool_use_stream_gets_caller_empty_delta_and_spaced_partial_json() {
        let out = rewrite_all(concat!(
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"get_weather\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":\\\"Pa\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"ris, FR\\\",\\\"n\\\":[1,2]}\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        ));
        assert_eq!(
            out,
            concat!(
                "event: content_block_start\n",
                r#"data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"get_weather","input":{},"caller":{"type":"direct"}}}"#,
                "\n\n",
                "event: ping\ndata: {\"type\": \"ping\"}\n\n",
                "event: content_block_delta\n",
                r#"data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":""}}"#,
                "\n\n",
                "event: content_block_delta\n",
                r#"data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"city\": \"Pa"}}"#,
                "\n\n",
                "event: content_block_delta\n",
                r#"data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"ris, FR\", \"n\": [1, 2]}"}}"#,
                "\n\n",
                "event: content_block_stop\n",
                r#"data: {"type":"content_block_stop","index":1}"#,
                "\n\n",
            )
        );
    }

    #[test]
    fn partial_json_spacer_keeps_strings_and_escapes_intact() {
        let mut spacer = PartialJsonSpacer::default();
        let pieces = [
            "{ \"a\" :\"x, y: \\\"",
            "z\\\\\" ,\n \"b\":{\"c\":true}",
            ",\"d\":\"\\u00e9\"}",
        ];
        let joined: String = pieces.iter().map(|p| spacer.feed(p)).collect();
        assert_eq!(
            joined,
            r#"{"a": "x, y: \"z\\", "b": {"c": true}, "d": "\u00e9"}"#
        );
        let original: Value = serde_json::from_str(&pieces.concat()).unwrap();
        let spaced: Value = serde_json::from_str(&joined).unwrap();
        assert_eq!(original, spaced);
    }

    #[test]
    fn refusal_message_delta_gets_refusal_details() {
        let out = rewrite_all(
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":1}}\n\n",
        );
        assert!(
            out.contains(r#""delta":{"stop_reason":"refusal","stop_sequence":null,"stop_details":{"type":"refusal","category":null,"explanation":null}}"#),
            "{out}"
        );
        // message_delta.usage 官方没有 service_tier 等字段
        assert!(!out.contains("service_tier"), "{out}");
    }

    #[test]
    fn padding_only_touches_trailing_brace() {
        let rewriter = SseRewriter::new(true);
        for _ in 0..200 {
            let padded = rewriter.pad_json(r#"{"type":"message_stop"}"#.to_string());
            assert!(padded.starts_with(r#"{"type":"message_stop""#));
            assert!(padded.ends_with('}'));
            let value: Value = serde_json::from_str(&padded).unwrap();
            assert_eq!(value, json!({"type": "message_stop"}));
        }
    }

    #[test]
    fn incomplete_trailing_event_is_flushed_unchanged() {
        let mut rewriter = SseRewriter::new(false);
        let out = rewriter.push(b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\nevent: err");
        assert_eq!(out, b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
        assert_eq!(rewriter.finish(), b"event: err");
    }

    #[test]
    fn web_search_blocks_follow_claude_order() {
        let block = json!({
            "type": "web_search_tool_result",
            "tool_use_id": "srvtoolu_1",
            "content": [{
                "type": "web_search_result",
                "title": "Example",
                "url": "https://example.com",
                "encrypted_content": "abc",
                "page_age": null
            }]
        });
        assert_eq!(
            to_claude_json(&block),
            concat!(
                r#"{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"#,
                r#""type":"web_search_result","title":"Example","url":"https://example.com","#,
                r#""encrypted_content":"abc","page_age":null}]}"#
            )
        );
    }

    #[tokio::test]
    async fn hide_credit_fields_strips_credit_keys_in_json_and_sse() {
        let json_body = json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "pong"}],
            "model": "claude-sonnet-4-5",
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": {
                "input_tokens": 10,
                "output_tokens": 5,
                "cache_creation_input_tokens": 0,
                "cache_read_input_tokens": 0,
                "credit_usage": 0.42,
                "credit_unit": "credit",
                "credit_unit_plural": "credits"
            }
        });
        let mut resp = Json(json_body).into_response();
        resp.extensions_mut().insert(HideCreditFields);
        let out_json = body_string(into_claude_wire(resp).await).await;
        assert!(!out_json.contains("credit_"), "{out_json}");
        assert!(out_json.contains(r#""iterations":null"#), "{out_json}");

        let raw_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-5\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0,\"credit_usage\":0.1}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0,\"credit_usage\":0.42,\"credit_unit\":\"credit\",\"credit_unit_plural\":\"credits\"}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        let mut sse_resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header("x-accel-buffering", "no")
            .body(Body::from(raw_sse))
            .unwrap();
        sse_resp.extensions_mut().insert(HideCreditFields);
        let out_sse = strip_padding(&body_string(into_claude_wire(sse_resp).await).await);
        assert!(!out_sse.contains("credit_"), "{out_sse}");
        assert!(!out_sse.lines().find(|l| l.contains("\"message_start\"")).unwrap().contains("\"iterations\""), "{out_sse}");
        assert!(out_sse.lines().find(|l| l.contains("\"message_delta\"")).unwrap().contains("\"iterations\":null"), "{out_sse}");
    }

    #[tokio::test]
    async fn claude_wire_always_strips_internal_kiro_thinking_bridge_field() {
        let json_body = json!({
            "id": "msg_bridge",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "result"}],
            "model": "claude-sonnet-4-6",
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "kiro_thinking": "internal bridge reasoning",
            "usage": {
                "input_tokens": 10,
                "output_tokens": 5,
                "cache_creation_input_tokens": 0,
                "cache_read_input_tokens": 0
            }
        });
        let out_json = body_string(into_claude_wire(Json(json_body).into_response()).await).await;
        assert!(!out_json.contains("kiro_thinking"), "{out_json}");

        let raw_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-6\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"},\"kiro_thinking\":\"secret\"}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"kiro_thinking\":\"secret2\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        let sse_resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header("x-accel-buffering", "no")
            .body(Body::from(raw_sse))
            .unwrap();
        let out_sse = body_string(into_claude_wire(sse_resp).await).await;
        assert!(!out_sse.contains("kiro_thinking"), "{out_sse}");
    }

    #[tokio::test]
    async fn sse_rewriter_handles_crlf_compact_data_and_eof_sanitization() {
        // 1. CRLF 分隔 + `data:{...}` 无空格 + 上游 CRLF ping + EOF 未带尾随空行的完整事件
        let mut rewriter = SseRewriter::new_with_options(false, true);
        let chunk = concat!(
            "event: message_start\r\n",
            "data:{\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-6\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":3,\"output_tokens\":1,\"credit_usage\":0.5}}}\r\n\r\n",
            "event: ping\r\n",
            "data: {\"type\": \"ping\"}\r\n\r\n",
            "event: message_delta\r\n",
            "data:{\"type\":\"message_delta\",\"kiro_thinking\":\"secret\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":2,\"credit_usage\":0.9,\"credit_unit\":\"credit\"}}"
        );
        let mut out = rewriter.push(chunk.as_bytes());
        out.extend(rewriter.finish());
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("credit_usage"), "{text}");
        assert!(!text.contains("credit_unit"), "{text}");
        assert!(!text.contains("kiro_thinking"), "{text}");
        assert!(text.contains("\"service_tier\":\"standard\""), "{text}");
        assert!(text.contains("\"iterations\":null"), "{text}");

        // 2. 大写 Content-Type 仍走 Claude 整形
        let json_resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "Application/JSON; charset=utf-8")
            .body(Body::from(
                json!({
                    "id": "msg_ct",
                    "type": "message",
                    "role": "assistant",
                    "content": [],
                    "model": "claude-sonnet-4-6",
                    "stop_reason": "end_turn",
                    "stop_sequence": null,
                    "kiro_thinking": "drop_me",
                    "usage": {"input_tokens": 1, "output_tokens": 1}
                })
                .to_string(),
            ))
            .unwrap();
        let body = body_string(into_claude_wire(json_resp).await).await;
        assert!(!body.contains("kiro_thinking"), "{body}");
        assert!(body.contains("\"context_management\":null"), "{body}");

        // 3. EOF 处未带空行的 content_block_start 触发 follow_up (ping + 空 input_json_delta) 时，
        //    必须在原事件与补充事件之间补齐 `\n\n` 帧边界。
        let mut eof_rewriter = SseRewriter::new_with_options(false, false);
        let raw_tail = "event: content_block_start\ndata:{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"Read\",\"input\":{}}}";
        let mut tail_out = eof_rewriter.push(raw_tail.as_bytes());
        tail_out.extend(eof_rewriter.finish());
        let tail_text = String::from_utf8(tail_out).unwrap();
        assert!(
            tail_text.contains("}\n\nevent: ping\n"),
            "missing SSE frame delimiter before follow_up: {tail_text:?}"
        );
    }
}
