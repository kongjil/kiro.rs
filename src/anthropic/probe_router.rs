//! 方案 B：外置纯血 Claude 探针微路由器（`V3-B`）
//!
//! 仅当请求命中高置信对抗身份探针（`<0.05%` 流量，涵盖 `V3` 数学/字典序/藏头诗侧信道、
//! `V13` 多模态图片指令、`V4` 系统提示词提取等）且管理员在 `config.json` / Admin UI 中
//! 启用了 `identityShield.probeRouter` 时，将单次请求透传至外置纯血 Claude 兼容上游：
//!
//! - **全协议自动覆盖**：由于 `/v1/messages`、`/cc/v1/messages`、`/v1/chat/completions`、
//!   `/v1/responses` 均汇聚至 `handlers.rs` 的 Anthropic 消息入口，本模块一处接入即可覆盖全部 4 条协议；
//! - **跨轮 `thinking.signature` 双向闭环**：
//!   1. 发往纯血前：解封本机 `KRS3` 纯血签名胶囊，剥离历史 Kiro 合成 / `KRS2` 思考块，避免外部纯血报 `400`；
//!   2. 收到纯血响应后：将纯血原生 `thinking.signature` 封装为 `KRS3` 双锚点胶囊再返回客户端，
//!      确保下一轮回到 Kiro（`strict` 验签模式）`200 OK` 续聊，且任意篡改仍精确返回 `HTTP 400`；
//! - **高可用静默降级**：外部纯血连接失败、超时或返回非 2xx（首字节发出前）时，返回 `None`
//!   无缝回退到本地 Kiro + 方案 A（`V3-1 ~ V3-6`），绝不影响主链路可用性。

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::{
    Json,
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use futures::{StreamExt, stream};
use parking_lot::Mutex;
use serde_json::{Map, Value, json};

use crate::http_client::{ProxyConfig, escape_percent};
use crate::model::config::{IdentityProbeAuthType, IdentityProbeRouterConfig, TlsBackend};

use super::handlers::{RequestTracer, TraceUsage, UsageRecordHook, UsageSource, attach_custom_headers};
use super::ids;
use super::middleware::KeyContext;
use super::types::{MessagesRequest, Tool};

/// 非流式响应体及单条 SSE 帧读取上限（64 MB）
const MAX_PURE_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// 方案 B 纯血路由共享 HTTP Client 缓存容量上限（防止动态热更配置导致连接池无限增长）。
const PROBE_CLIENT_CACHE_CAP: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ProbeClientKey {
    is_loopback: bool,
    timeout_secs: u64,
    proxy: Option<ProxyConfig>,
    tls_backend: TlsBackend,
}

impl ProbeClientKey {
    fn new(
        is_loopback: bool,
        timeout_secs: u64,
        proxy: Option<ProxyConfig>,
        tls_backend: TlsBackend,
    ) -> Self {
        Self {
            is_loopback,
            timeout_secs,
            // 回环目标强制直连（no_proxy），归一化 proxy 为 None 避免冗余缓存槽。
            proxy: if is_loopback { None } else { proxy },
            tls_backend,
        }
    }
}

struct ProbeClientPool {
    map: HashMap<ProbeClientKey, reqwest::Client>,
    order: VecDeque<ProbeClientKey>,
    cap: usize,
}

impl ProbeClientPool {
    fn with_cap(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn get(&self, key: &ProbeClientKey) -> Option<reqwest::Client> {
        self.map.get(key).cloned()
    }

    fn insert(&mut self, key: ProbeClientKey, client: reqwest::Client) -> reqwest::Client {
        if let Some(existing) = self.map.get(&key).cloned() {
            return existing;
        }
        while self.order.len() >= self.cap {
            if let Some(evict) = self.order.pop_front() {
                self.map.remove(&evict);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, client.clone());
        client
    }
}

static PROBE_CLIENTS: OnceLock<Mutex<ProbeClientPool>> = OnceLock::new();

fn build_probe_client(key: &ProbeClientKey) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .tcp_nodelay(true)
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .pool_idle_timeout(Some(Duration::from_secs(90)))
        .pool_max_idle_per_host(8)
        .connect_timeout(Duration::from_secs(key.timeout_secs.min(30)))
        .read_timeout(Duration::from_secs(key.timeout_secs.max(30)));

    match key.tls_backend {
        TlsBackend::Rustls => {
            builder = builder.use_rustls_tls();
        }
        TlsBackend::NativeTls => {
            #[cfg(feature = "native-tls")]
            {
                builder = builder.use_native_tls();
            }
            #[cfg(not(feature = "native-tls"))]
            {
                anyhow::bail!("此构建版本未包含 native-tls 后端，请在配置中改用 rustls");
            }
        }
    }

    if key.is_loopback {
        builder = builder.no_proxy();
    } else if let Some(proxy_cfg) = &key.proxy {
        let mut proxy = reqwest::Proxy::all(&proxy_cfg.url)?;
        if let (Some(username), Some(password)) = (&proxy_cfg.username, &proxy_cfg.password) {
            proxy = proxy.basic_auth(&escape_percent(username), &escape_percent(password));
        }
        builder = builder.proxy(proxy);
    }

    Ok(builder.build()?)
}

/// 按 `(is_loopback, timeout_secs, proxy, tls_backend)` 复用持久化 HTTP Client，
/// 避免每次方案 B 命中都重新构建连接池并重新做 TCP+TLS 握手。
fn shared_probe_client(key: ProbeClientKey) -> anyhow::Result<reqwest::Client> {
    let pool = PROBE_CLIENTS.get_or_init(|| Mutex::new(ProbeClientPool::with_cap(PROBE_CLIENT_CACHE_CAP)));
    if let Some(client) = pool.lock().get(&key) {
        return Ok(client);
    }
    let built = build_probe_client(&key)?;
    Ok(pool.lock().insert(key, built))
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_loopback_url(parsed_url: &reqwest::Url) -> bool {
    if let Some(domain) = parsed_url.domain() {
        let d = domain.trim_end_matches('.');
        if d.eq_ignore_ascii_case("localhost")
            || (d.len() > ".localhost".len()
                && d.as_bytes()[d.len() - ".localhost".len()..]
                    .eq_ignore_ascii_case(b".localhost"))
        {
            return true;
        }
        if let Ok(ip) = d.parse::<IpAddr>() {
            return is_loopback_ip(ip);
        }
        return false;
    }
    let Some(host_str) = parsed_url.host_str() else {
        return false;
    };
    let unbracketed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    unbracketed.parse::<IpAddr>().is_ok_and(is_loopback_ip)
}

/// 尝试将命中高置信对抗身份探针的请求转发至外置纯血 Claude 上游。
///
/// 返回 `Some(Response)` 表示外置纯血已成功接管并产出响应；
/// 返回 `None` 表示外置纯血未启用或本次调用异常/非 2xx，调用方应无缝静默降级至本地 Kiro + 方案 A。
#[allow(clippy::too_many_arguments)]
pub(super) async fn try_forward_probe_to_pure_claude<F>(
    router_cfg: &IdentityProbeRouterConfig,
    payload: &MessagesRequest,
    key_ctx: &KeyContext,
    hook: &UsageRecordHook,
    make_tracer: F,
    custom_headers: Option<&crate::model::custom_headers::CustomHeadersManager>,
    global_proxy: Option<ProxyConfig>,
    tls_backend: TlsBackend,
) -> Option<Response>
where
    F: FnOnce() -> Arc<RequestTracer>,
{
    if !router_cfg.is_active() {
        return None;
    }
    let target_url = router_cfg.normalized_messages_url()?;
    let api_key = router_cfg.effective_api_key()?;
    let timeout_secs = router_cfg.timeout_secs.clamp(5, 600);

    let parsed_url = reqwest::Url::parse(&target_url).ok()?;
    let target_host = parsed_url.host_str().unwrap_or("unknown").to_string();
    let is_loopback = is_loopback_url(&parsed_url);

    let client = match shared_probe_client(ProbeClientKey::new(
        is_loopback,
        timeout_secs,
        global_proxy,
        tls_backend,
    )) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(host = %target_host, error = %e, "方案 B 纯血路由获取共享 HTTP 客户端失败，静默降级至本地方案 A");
            return None;
        }
    };

    let body_json = build_pure_claude_request_json(payload, router_cfg);
    let mut req_builder = client
        .post(&target_url)
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .json(&body_json);

    req_builder = match router_cfg.auth_type {
        IdentityProbeAuthType::XApiKey => req_builder.header("x-api-key", &api_key),
        IdentityProbeAuthType::Bearer => {
            req_builder.header("authorization", format!("Bearer {api_key}"))
        }
    };

    let upstream_resp = match tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        req_builder.send(),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => {
            tracing::warn!(
                host = %target_host,
                error = %e,
                "方案 B 外置纯血上游连接/请求失败，静默降级至本地方案 A"
            );
            return None;
        }
        Err(_) => {
            tracing::warn!(
                host = %target_host,
                timeout_secs = timeout_secs,
                "方案 B 外置纯血上游等待响应头超时，静默降级至本地方案 A"
            );
            return None;
        }
    };

    let status = upstream_resp.status();
    if !status.is_success() {
        tracing::warn!(
            host = %target_host,
            status = %status,
            "方案 B 外置纯血上游返回非 2xx 状态，静默降级至本地方案 A"
        );
        return None;
    }

    let content_type = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    tracing::info!(
        host = %target_host,
        model = %payload.model,
        stream = payload.stream,
        "方案 B 探针微路由已命中外置纯血 Claude 上游"
    );

    if payload.stream {
        if !content_type.starts_with("text/event-stream") {
            tracing::warn!(
                host = %target_host,
                content_type = %content_type,
                "方案 B 外置纯血对流式请求未返回 text/event-stream，静默降级至本地方案 A"
            );
            return None;
        }
        let tracer = make_tracer();
        tracer.mark_upstream_headers_received();
        let resp = build_pure_claude_sse_response(
            upstream_resp,
            hook.clone(),
            tracer,
            key_ctx,
            &payload.model,
            custom_headers,
        );
        return Some(resp);
    }

    // 非流式 JSON 响应：逐块流式读取并前置体积与超时上限，防止上游大包 OOM
    let bytes = match read_bounded_response_body(
        upstream_resp,
        MAX_PURE_RESPONSE_BYTES,
        Duration::from_secs(timeout_secs),
    )
    .await
    {
        Ok(b) => b,
        Err(BoundedReadError::TooLarge(seen)) => {
            tracing::warn!(
                host = %target_host,
                bytes = seen,
                "方案 B 外置纯血响应超过体积上限，静默降级至本地方案 A"
            );
            return None;
        }
        Err(BoundedReadError::Timeout) => {
            tracing::warn!(
                host = %target_host,
                timeout_secs = timeout_secs,
                "方案 B 读取外置纯血响应体超时，静默降级至本地方案 A"
            );
            return None;
        }
        Err(BoundedReadError::Transport(e)) => {
            tracing::warn!(
                host = %target_host,
                error = %e,
                "方案 B 读取外置纯血响应体失败，静默降级至本地方案 A"
            );
            return None;
        }
    };

    let mut parsed: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                host = %target_host,
                error = %e,
                "方案 B 解析外置纯血 JSON 响应失败，静默降级至本地方案 A"
            );
            return None;
        }
    };

    if parsed.get("type").and_then(Value::as_str) != Some("message")
        || !parsed.get("content").is_some_and(Value::is_array)
    {
        tracing::warn!(
            host = %target_host,
            "方案 B 外置纯血响应体不符合 Anthropic message 形态，静默降级至本地方案 A"
        );
        return None;
    }

    rewrite_pure_claude_non_stream_body(&mut parsed);

    let tracer = make_tracer();
    tracer.mark_upstream_headers_received();
    tracer.mark_first_token();
    let (input_tokens, output_tokens, cache_creation, cache_read) = extract_usage_counts(&parsed);
    let stop_reason = parsed
        .get("stop_reason")
        .and_then(Value::as_str)
        .unwrap_or("end_turn");

    let raw_usage = crate::kiro::model::events::TokenUsage {
        uncached_input_tokens: input_tokens,
        output_tokens,
        cache_write_input_tokens: cache_creation,
        cache_read_input_tokens: cache_read,
    };
    let outcome = super::billing::settle(
        &key_ctx.billing_policy,
        &hook.billing_prices,
        &payload.model,
        raw_usage,
        0.0,
    );
    hook.record_outcome(0, &outcome, "success");
    tracer.set_stop_reason(stop_reason);
    tracer.finalize(
        "success",
        None,
        None,
        None,
        TraceUsage::from_outcome(&outcome, UsageSource::Provider),
    );

    let mut resp = (StatusCode::OK, Json(parsed)).into_response();
    attach_custom_headers(
        &mut resp,
        custom_headers,
        &tracer.header_context(None, key_ctx.group.as_deref()),
    );
    Some(resp)
}

enum BoundedReadError {
    TooLarge(usize),
    Timeout,
    Transport(reqwest::Error),
}

async fn read_bounded_response_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    deadline: Duration,
) -> Result<Vec<u8>, BoundedReadError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(BoundedReadError::TooLarge(
            len.min(usize::MAX as u64) as usize
        ));
    }
    tokio::time::timeout(deadline, async {
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(BoundedReadError::Transport)? {
            let next_len = buf.len().saturating_add(chunk.len());
            if next_len > max_bytes {
                return Err(BoundedReadError::TooLarge(next_len));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    })
    .await
    .map_err(|_| BoundedReadError::Timeout)?
}

/// 将请求中携带的 effort 规范化为外置纯血 Claude Messages API 接受的枚举值。
/// OpenAI/Responses 协议可能透传 `none` / `minimal` / `xhigh`，直接发往纯血会触发 HTTP 400。
fn normalize_effort_for_pure_claude(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" | "minimal" => Some("low"),
        "medium" => Some("medium"),
        "high" => Some("high"),
        "max" | "xhigh" | "x-high" | "x_high" => Some("max"),
        _ => None,
    }
}

fn resolve_target_model(client_model: &str, cfg: &IdentityProbeRouterConfig) -> String {
    if let Some(mapped) = cfg.model_map.get(client_model)
        && !mapped.trim().is_empty()
    {
        return mapped.trim().to_string();
    }
    for (k, v) in &cfg.model_map {
        if k.eq_ignore_ascii_case(client_model) && !v.trim().is_empty() {
            return v.trim().to_string();
        }
    }
    let trimmed = client_model.trim();
    for suffix in ["-thinking", "_thinking"] {
        if trimmed.len() > suffix.len()
            && trimmed.as_bytes()[trimmed.len() - suffix.len()..]
                .eq_ignore_ascii_case(suffix.as_bytes())
        {
            return trimmed[..trimmed.len() - suffix.len()].to_string();
        }
    }
    trimmed.to_string()
}

/// 构造发往外置纯血 Claude `/v1/messages` 的标准 Anthropic JSON 请求体，
/// 并自动处理历史轮次中的 `thinking.signature`（解封 `KRS3` 纯血胶囊 / 剥离 Kiro 合成或 `KRS2` 思考块）。
pub(crate) fn build_pure_claude_request_json(
    payload: &MessagesRequest,
    cfg: &IdentityProbeRouterConfig,
) -> Value {
    let mut root = Map::new();
    root.insert(
        "model".to_string(),
        Value::String(resolve_target_model(&payload.model, cfg)),
    );
    let mut effective_max_tokens = payload.max_tokens.max(1);
    if let Some(thinking) = &payload.thinking
        && thinking.thinking_type == "enabled"
        && effective_max_tokens <= thinking.budget_tokens
    {
        effective_max_tokens = thinking.budget_tokens.saturating_add(4096);
    }
    root.insert("max_tokens".to_string(), json!(effective_max_tokens));
    root.insert("stream".to_string(), Value::Bool(payload.stream));

    let sanitized_messages: Vec<Value> = payload
        .messages
        .iter()
        .map(|m| {
            let content = if m.role == "assistant" {
                sanitize_assistant_history_for_pure_claude(&m.content)
            } else {
                sanitize_user_content_for_pure_claude(&m.content)
            };
            json!({
                "role": m.role,
                "content": content,
            })
        })
        .collect();
    root.insert("messages".to_string(), Value::Array(sanitized_messages));

    if let Some(system_blocks) = &payload.system
        && !system_blocks.is_empty()
    {
        let sys_arr: Vec<Value> = system_blocks
            .iter()
            .map(|s| {
                let mut obj = Map::new();
                obj.insert("type".to_string(), Value::String("text".to_string()));
                obj.insert("text".to_string(), Value::String(s.text.clone()));
                if let Some(cc) = &s.cache_control
                    && let Ok(v) = serde_json::to_value(cc)
                {
                    obj.insert("cache_control".to_string(), v);
                }
                Value::Object(obj)
            })
            .collect();
        root.insert("system".to_string(), Value::Array(sys_arr));
    }

    if let Some(tools) = &payload.tools
        && !tools.is_empty()
    {
        let tool_vals: Vec<Value> = tools.iter().map(serialize_tool_for_pure_claude).collect();
        root.insert("tools".to_string(), Value::Array(tool_vals));
    }

    if let Some(tc) = &payload.tool_choice {
        root.insert("tool_choice".to_string(), tc.clone());
    }

    if let Some(thinking) = &payload.thinking {
        if thinking.thinking_type == "enabled" {
            root.insert(
                "thinking".to_string(),
                json!({
                    "type": "enabled",
                    "budget_tokens": thinking.budget_tokens,
                }),
            );
        } else {
            root.insert(
                "thinking".to_string(),
                json!({ "type": thinking.thinking_type }),
            );
        }
    }

    if let Some(oc) = &payload.output_config {
        let mut oc_obj = Map::new();
        if let Some(effort) = normalize_effort_for_pure_claude(&oc.effort) {
            oc_obj.insert("effort".to_string(), Value::String(effort.to_string()));
        }
        if let Some(fmt) = &oc.format {
            let mut fmt_obj = Map::new();
            fmt_obj.insert("type".to_string(), Value::String(fmt.format_type.clone()));
            if let Some(schema) = &fmt.schema {
                fmt_obj.insert("schema".to_string(), schema.clone());
            }
            oc_obj.insert("format".to_string(), Value::Object(fmt_obj));
        }
        if !oc_obj.is_empty() {
            root.insert("output_config".to_string(), Value::Object(oc_obj));
        }
    }

    if let Some(seqs) = &payload.stop_sequences
        && !seqs.is_empty()
    {
        root.insert("stop_sequences".to_string(), json!(seqs));
    }

    if let Some(cc) = &payload.cache_control
        && let Ok(v) = serde_json::to_value(cc)
    {
        root.insert("cache_control".to_string(), v);
    }

    if let Some(meta) = &payload.metadata
        && let Some(uid) = &meta.user_id
    {
        root.insert("metadata".to_string(), json!({ "user_id": uid }));
    }

    Value::Object(root)
}

fn serialize_tool_for_pure_claude(tool: &Tool) -> Value {
    let mut obj = match serde_json::to_value(tool) {
        Ok(Value::Object(m)) => m,
        _ => return json!({ "name": tool.name, "description": tool.description, "input_schema": tool.input_schema }),
    };
    // 对内置工具（带 `type` 如 `web_search_20250305`），移除默认的空 `description` 与空 `input_schema`，符合官方 Schema
    if tool.tool_type.is_some() {
        if tool.description.is_empty() {
            obj.remove("description");
        }
        if tool.input_schema.is_empty() {
            obj.remove("input_schema");
        }
    }
    Value::Object(obj)
}

fn is_empty_text_block(blk: &Value) -> bool {
    blk.get("type").and_then(Value::as_str) == Some("text")
        && blk
            .get("text")
            .and_then(Value::as_str)
            .is_some_and(str::is_empty)
}

fn sanitize_user_content_for_pure_claude(content: &Value) -> Value {
    let Some(blocks) = content.as_array() else {
        return content.clone();
    };
    let mut out: Vec<Value> = blocks
        .iter()
        .filter(|blk| !is_empty_text_block(blk))
        .cloned()
        .collect();
    if out.is_empty() && !blocks.is_empty() {
        out.push(json!({ "type": "text", "text": "..." }));
    }
    Value::Array(out)
}

/// 方向 1（历史走 Kiro → 本轮探针进方案 B）：
/// 解封 `KRS3` 纯血签名胶囊；剥离 Kiro 合成 / `KRS2`（Bedrock）思考块，防止外部纯血服务端因不认识 Kiro 签名报 `400`。
fn sanitize_assistant_history_for_pure_claude(content: &Value) -> Value {
    let Some(blocks) = content.as_array() else {
        return content.clone();
    };
    let mut out = Vec::with_capacity(blocks.len());
    let mut dropped_any = false;

    for blk in blocks {
        if is_empty_text_block(blk) {
            dropped_any = true;
            continue;
        }
        if blk.get("type").and_then(Value::as_str) == Some("thinking") {
            let sig = blk.get("signature").and_then(Value::as_str).unwrap_or("");
            let thinking_txt = blk.get("thinking").and_then(Value::as_str).unwrap_or("");
            if let Some(orig_pure_sig) =
                ids::unwrap_pure_claude_thinking_signature(sig, thinking_txt)
            {
                let mut cloned = blk.clone();
                cloned["signature"] = Value::String(orig_pure_sig);
                out.push(cloned);
                continue;
            }
            if sig.trim().is_empty() || ids::is_synthetic_thinking_signature(sig) {
                dropped_any = true;
                continue;
            }
        }
        out.push(blk.clone());
    }

    if out.is_empty() && dropped_any {
        out.push(json!({ "type": "text", "text": "..." }));
    }
    Value::Array(out)
}

/// 方向 2（非流式纯血响应 → 客户端）：
/// 将纯血原生 `thinking.signature` 封装为 `KRS3` 双锚点胶囊，并剥离任何 `toolu_bdrk_` 前缀。
fn rewrite_pure_claude_non_stream_body(parsed: &mut Value) {
    let Some(content) = parsed.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    for blk in content.iter_mut() {
        match blk.get("type").and_then(Value::as_str) {
            Some("thinking") => {
                let thinking_txt = blk
                    .get("thinking")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let orig_sig = blk
                    .get("signature")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if !orig_sig.trim().is_empty() {
                    let wrapped =
                        ids::wrap_pure_claude_thinking_signature(&orig_sig, &thinking_txt);
                    blk["signature"] = Value::String(wrapped);
                }
            }
            Some("tool_use") => {
                if let Some(id) = blk.get("id").and_then(Value::as_str) {
                    let normalized = ids::tool_use_id_from_upstream(id);
                    if normalized != id {
                        blk["id"] = Value::String(normalized);
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_usage_counts(parsed: &Value) -> (i32, i32, i32, i32) {
    let usage = parsed.get("usage");
    let get_i32 = |key: &str| {
        usage
            .and_then(|u| u.get(key))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .clamp(0, i32::MAX as i64) as i32
    };
    (
        get_i32("input_tokens"),
        get_i32("output_tokens"),
        get_i32("cache_creation_input_tokens"),
        get_i32("cache_read_input_tokens"),
    )
}

/// 流式纯血 SSE 状态机：按字节级帧分隔符拆分事件（彻底避免 TCP 拆包切碎多字节 UTF-8），
/// 实时透传所有文本与思考增量（0ms 额外延迟），缓冲同一思考块可能被拆片的 `signature_delta`
/// 并在 `content_block_stop` 前合并封装为单个 `KRS3` 双锚点胶囊，同时收集用量用于结束记账。
struct PureSseStreamState<S> {
    upstream: S,
    raw_bytes: Vec<u8>,
    thinking_by_index: HashMap<i64, String>,
    signature_by_index: HashMap<i64, String>,
    input_tokens: i32,
    output_tokens: i32,
    cache_creation_tokens: i32,
    cache_read_tokens: i32,
    stop_reason: Option<String>,
    saw_message_stop: bool,
    saw_error: Option<(String, String)>,
    marked_first_token: bool,
    billing_policy: super::billing::BillingPolicy,
    model: String,
    hook: UsageRecordHook,
    tracer: Arc<RequestTracer>,
    recorded: bool,
    done: bool,
}

impl<S> PureSseStreamState<S> {
    fn mark_first_token_once(&mut self) {
        if !self.marked_first_token {
            self.marked_first_token = true;
            self.tracer.mark_first_token();
        }
    }

    fn record_once(
        &mut self,
        usage_status: &str,
        trace_status: &str,
        error_type: Option<&str>,
        error_message: Option<&str>,
    ) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        let raw_usage = crate::kiro::model::events::TokenUsage {
            uncached_input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cache_write_input_tokens: self.cache_creation_tokens,
            cache_read_input_tokens: self.cache_read_tokens,
        };
        let outcome = super::billing::settle(
            &self.billing_policy,
            &self.hook.billing_prices,
            &self.model,
            raw_usage,
            0.0,
        );
        self.hook.record_outcome(0, &outcome, usage_status);
        if let Some(ref sr) = self.stop_reason {
            self.tracer.set_stop_reason(sr);
        }
        self.tracer.finalize(
            trace_status,
            error_type,
            error_message,
            None,
            TraceUsage::from_outcome(&outcome, UsageSource::Provider),
        );
    }

    fn process_sse_frame(&mut self, frame: &str) -> String {
        let mut event_line: Option<String> = None;
        let mut data_lines: Vec<&str> = Vec::new();
        let mut other_lines: Vec<&str> = Vec::new();

        for line in frame.lines() {
            if let Some(ev) = line.strip_prefix("event:") {
                event_line = Some(ev.trim().to_string());
            } else if let Some(d) = line.strip_prefix("data:") {
                data_lines.push(d.trim_start());
            } else if !line.is_empty() {
                other_lines.push(line);
            }
        }

        if data_lines.is_empty() {
            return format!("{frame}\n\n");
        }

        let data_raw = data_lines.join("\n");
        let Ok(mut val) = serde_json::from_str::<Value>(&data_raw) else {
            return format!("{frame}\n\n");
        };

        let mut modified = false;
        match val.get("type").and_then(Value::as_str) {
            Some("message_start") => {
                if let Some(usage) = val.pointer("/message/usage") {
                    if let Some(v) = usage.get("input_tokens").and_then(Value::as_i64) {
                        self.input_tokens = v.clamp(0, i32::MAX as i64) as i32;
                    }
                    if let Some(v) = usage
                        .get("cache_creation_input_tokens")
                        .and_then(Value::as_i64)
                    {
                        self.cache_creation_tokens = v.clamp(0, i32::MAX as i64) as i32;
                    }
                    if let Some(v) = usage.get("cache_read_input_tokens").and_then(Value::as_i64) {
                        self.cache_read_tokens = v.clamp(0, i32::MAX as i64) as i32;
                    }
                }
            }
            Some("content_block_start") => {
                self.mark_first_token_once();
                if let Some(cb) = val.get_mut("content_block")
                    && cb.get("type").and_then(Value::as_str) == Some("tool_use")
                    && let Some(id) = cb.get("id").and_then(Value::as_str)
                {
                    let normalized = ids::tool_use_id_from_upstream(id);
                    if normalized != id {
                        cb["id"] = Value::String(normalized);
                        modified = true;
                    }
                }
            }
            Some("content_block_delta") => {
                self.mark_first_token_once();
                let idx = val.get("index").and_then(Value::as_i64).unwrap_or(0);
                if let Some(delta) = val.get_mut("delta") {
                    match delta.get("type").and_then(Value::as_str) {
                        Some("thinking_delta") => {
                            if let Some(txt) = delta.get("thinking").and_then(Value::as_str) {
                                self.thinking_by_index
                                    .entry(idx)
                                    .or_default()
                                    .push_str(txt);
                            }
                        }
                        Some("signature_delta") => {
                            if let Some(sig) = delta.get("signature").and_then(Value::as_str)
                                && !sig.is_empty()
                            {
                                self.signature_by_index
                                    .entry(idx)
                                    .or_default()
                                    .push_str(sig);
                                // 暂存分片，待 `content_block_stop` 时统一封装为单个 `KRS3` 胶囊再下发
                                return String::new();
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some("content_block_stop") => {
                let idx = val.get("index").and_then(Value::as_i64).unwrap_or(0);
                if let Some(raw_sig) = self.signature_by_index.remove(&idx)
                    && !raw_sig.trim().is_empty()
                {
                    let thinking_txt = self
                        .thinking_by_index
                        .remove(&idx)
                        .unwrap_or_default();
                    let wrapped =
                        ids::wrap_pure_claude_thinking_signature(&raw_sig, &thinking_txt);
                    let sig_event = json!({
                        "type": "content_block_delta",
                        "index": idx,
                        "delta": {
                            "type": "signature_delta",
                            "signature": wrapped,
                        }
                    });
                    let mut combined = String::new();
                    combined.push_str("event: content_block_delta\ndata: ");
                    combined.push_str(&sig_event.to_string());
                    combined.push_str("\n\n");
                    combined.push_str(frame);
                    combined.push_str("\n\n");
                    return combined;
                }
                self.thinking_by_index.remove(&idx);
            }
            Some("message_delta") => {
                if let Some(sr) = val.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    self.stop_reason = Some(sr.to_string());
                }
                if let Some(v) = val.pointer("/usage/output_tokens").and_then(Value::as_i64) {
                    self.output_tokens = v.clamp(0, i32::MAX as i64) as i32;
                }
                if let Some(v) = val.pointer("/usage/input_tokens").and_then(Value::as_i64) {
                    self.input_tokens = v.clamp(0, i32::MAX as i64) as i32;
                }
                if let Some(v) = val
                    .pointer("/usage/cache_creation_input_tokens")
                    .and_then(Value::as_i64)
                {
                    self.cache_creation_tokens = v.clamp(0, i32::MAX as i64) as i32;
                }
                if let Some(v) = val
                    .pointer("/usage/cache_read_input_tokens")
                    .and_then(Value::as_i64)
                {
                    self.cache_read_tokens = v.clamp(0, i32::MAX as i64) as i32;
                }
            }
            Some("message_stop") => {
                self.saw_message_stop = true;
            }
            Some("error") => {
                let err_type = val
                    .pointer("/error/type")
                    .and_then(Value::as_str)
                    .unwrap_or("api_error")
                    .to_string();
                let err_msg = val
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("pure Claude SSE stream returned error event")
                    .to_string();
                self.saw_error = Some((err_type, err_msg));
            }
            _ => {
                if event_line.as_deref() == Some("error") && self.saw_error.is_none() {
                    let err_type = val
                        .pointer("/error/type")
                        .and_then(Value::as_str)
                        .unwrap_or("api_error")
                        .to_string();
                    let err_msg = val
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .unwrap_or("pure Claude SSE stream returned error event")
                        .to_string();
                    self.saw_error = Some((err_type, err_msg));
                }
            }
        }

        if !modified {
            return format!("{frame}\n\n");
        }

        let mut out = String::new();
        for line in other_lines {
            out.push_str(line);
            out.push('\n');
        }
        if let Some(ev) = event_line {
            out.push_str("event: ");
            out.push_str(&ev);
            out.push('\n');
        }
        out.push_str("data: ");
        out.push_str(&serde_json::to_string(&val).unwrap_or(data_raw));
        out.push_str("\n\n");
        out
    }

    fn drain_complete_frames(&mut self) -> String {
        let mut emitted = String::new();
        let mut buf = std::mem::take(&mut self.raw_bytes);
        let mut cursor = 0usize;
        while cursor < buf.len() {
            let Some((rel_pos, sep_len)) = find_sse_frame_delimiter(&buf[cursor..]) else {
                break;
            };
            let frame_bytes = &buf[cursor..cursor + rel_pos];
            cursor += rel_pos + sep_len;
            let frame_str = String::from_utf8_lossy(frame_bytes);
            let normalized = if frame_str.contains('\r') {
                std::borrow::Cow::Owned(frame_str.replace("\r\n", "\n"))
            } else {
                frame_str
            };
            if !normalized.trim().is_empty() {
                emitted.push_str(&self.process_sse_frame(&normalized));
            }
        }
        if cursor > 0 {
            buf.drain(..cursor);
        }
        self.raw_bytes = buf;
        emitted
    }

    fn finalize_on_eof(&mut self) -> String {
        self.done = true;
        let tail_bytes = std::mem::take(&mut self.raw_bytes);
        let mut out = String::new();
        if !tail_bytes.is_empty() {
            let tail = String::from_utf8_lossy(&tail_bytes).replace("\r\n", "\n");
            if !tail.trim().is_empty() {
                out.push_str(&self.process_sse_frame(tail.trim()));
            }
        }
        out.push_str(&self.flush_pending_signatures());
        if let Some((err_type, err_msg)) = self.saw_error.take() {
            self.record_once("error", "error", Some(&err_type), Some(&err_msg));
        } else if !self.saw_message_stop {
            let err_event = json!({
                "type": "error",
                "error": {
                    "type": "api_error",
                    "message": "Upstream stream ended unexpectedly before message_stop",
                }
            });
            out.push_str("event: error\ndata: ");
            out.push_str(&err_event.to_string());
            out.push_str("\n\n");
            self.record_once(
                "error",
                "interrupted",
                Some(crate::admin::trace_db::outcome::STREAM_INTERRUPTED),
                Some("pure Claude SSE stream ended before message_stop"),
            );
        } else {
            self.record_once("success", "success", None, None);
        }
        out
    }

    fn flush_pending_signatures(&mut self) -> String {
        let mut emitted = String::new();
        let mut keys: Vec<i64> = self.signature_by_index.keys().copied().collect();
        keys.sort_unstable();
        for idx in keys {
            if let Some(raw_sig) = self.signature_by_index.remove(&idx)
                && !raw_sig.trim().is_empty()
            {
                let thinking_txt = self.thinking_by_index.remove(&idx).unwrap_or_default();
                let wrapped = ids::wrap_pure_claude_thinking_signature(&raw_sig, &thinking_txt);
                let sig_event = json!({
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {
                        "type": "signature_delta",
                        "signature": wrapped,
                    }
                });
                emitted.push_str("event: content_block_delta\ndata: ");
                emitted.push_str(&sig_event.to_string());
                emitted.push_str("\n\n");
            }
        }
        emitted
    }
}

fn find_sse_frame_delimiter(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

impl<S> Drop for PureSseStreamState<S> {
    fn drop(&mut self) {
        self.record_once(
            "error",
            "interrupted",
            Some(crate::admin::trace_db::outcome::STREAM_INTERRUPTED),
            Some("client disconnected before pure Claude stream completed"),
        );
    }
}

fn build_pure_claude_sse_response(
    upstream_resp: reqwest::Response,
    hook: UsageRecordHook,
    tracer: Arc<RequestTracer>,
    key_ctx: &KeyContext,
    model: &str,
    custom_headers: Option<&crate::model::custom_headers::CustomHeadersManager>,
) -> Response {
    let tracer_for_headers = tracer.clone();
    let header_ctx = tracer_for_headers.header_context(None, key_ctx.group.as_deref());
    let state = PureSseStreamState {
        upstream: Box::pin(upstream_resp.bytes_stream()),
        raw_bytes: Vec::new(),
        thinking_by_index: HashMap::new(),
        signature_by_index: HashMap::new(),
        input_tokens: 0,
        output_tokens: 0,
        cache_creation_tokens: 0,
        cache_read_tokens: 0,
        stop_reason: None,
        saw_message_stop: false,
        saw_error: None,
        marked_first_token: false,
        billing_policy: key_ctx.billing_policy,
        model: model.to_string(),
        hook,
        tracer,
        recorded: false,
        done: false,
    };

    let body_stream = stream::unfold(state, |mut st| async move {
        if st.done {
            return None;
        }
        loop {
            match st.upstream.next().await {
                Some(Ok(chunk)) => {
                    if st.raw_bytes.len().saturating_add(chunk.len()) > MAX_PURE_RESPONSE_BYTES {
                        tracing::warn!(
                            buffered = st.raw_bytes.len(),
                            chunk = chunk.len(),
                            "方案 B 纯血 SSE 帧缓冲超过体积上限，中止流"
                        );
                        st.done = true;
                        st.raw_bytes.clear();
                        let mut out = st.flush_pending_signatures();
                        let err_event = json!({
                            "type": "error",
                            "error": {
                                "type": "api_error",
                                "message": "Upstream SSE frame exceeded maximum size limit",
                            }
                        });
                        out.push_str("event: error\ndata: ");
                        out.push_str(&err_event.to_string());
                        out.push_str("\n\n");
                        st.record_once(
                            "error",
                            "interrupted",
                            Some(crate::admin::trace_db::outcome::STREAM_INTERRUPTED),
                            Some("pure Claude SSE frame exceeded maximum size limit"),
                        );
                        return Some((Ok::<Bytes, Infallible>(Bytes::from(out)), st));
                    }
                    st.raw_bytes.extend_from_slice(&chunk);
                    let out = st.drain_complete_frames();
                    if !out.is_empty() {
                        return Some((Ok::<Bytes, Infallible>(Bytes::from(out)), st));
                    }
                }
                Some(Err(e)) => {
                    let err_msg = e.to_string();
                    tracing::warn!(error = %err_msg, "方案 B 纯血 SSE 流读取中断");
                    st.done = true;
                    let tail_bytes = std::mem::take(&mut st.raw_bytes);
                    let mut out = String::new();
                    if !tail_bytes.is_empty() {
                        let tail = String::from_utf8_lossy(&tail_bytes).replace("\r\n", "\n");
                        if !tail.trim().is_empty() {
                            out.push_str(&st.process_sse_frame(tail.trim()));
                        }
                    }
                    out.push_str(&st.flush_pending_signatures());
                    let err_event = json!({
                        "type": "error",
                        "error": {
                            "type": "api_error",
                            "message": format!("Upstream stream interrupted: {err_msg}"),
                        }
                    });
                    out.push_str("event: error\ndata: ");
                    out.push_str(&err_event.to_string());
                    out.push_str("\n\n");
                    st.record_once(
                        "error",
                        "interrupted",
                        Some(crate::admin::trace_db::outcome::STREAM_INTERRUPTED),
                        Some(&err_msg),
                    );
                    return Some((Ok(Bytes::from(out)), st));
                }
                None => {
                    let out = st.finalize_on_eof();
                    if !out.is_empty() {
                        return Some((Ok(Bytes::from(out)), st));
                    }
                    return None;
                }
            }
        }
    });

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(body_stream))
        .unwrap();

    attach_custom_headers(&mut resp, custom_headers, &header_ctx);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anthropic::types::Message;

    #[test]
    fn probe_router_strips_kiro_synthetic_and_unwraps_krs3_for_pure_claude() {
        let thinking = "Thinking step 1";
        let pure_orig = "EqQBCgIYAhIM_RealAnthropicSig_999==";
        let krs3 = ids::wrap_pure_claude_thinking_signature(pure_orig, thinking);
        let kiro_synth = ids::thinking_signature_for_text("Kiro internal");
        let krs2 = ids::wrap_upstream_thinking_signature("bedrock-sig", "Bedrock internal");

        let req = MessagesRequest {
            model: "claude-opus-4-6-thinking".to_string(),
            max_tokens: 512,
            messages: vec![
                Message {
                    role: "user".to_string(),
                    content: json!("turn 1"),
                },
                Message {
                    role: "assistant".to_string(),
                    content: json!([
                        {"type": "thinking", "thinking": "Kiro internal", "signature": kiro_synth},
                        {"type": "thinking", "thinking": "Bedrock internal", "signature": krs2},
                        {"type": "thinking", "thinking": thinking, "signature": krs3},
                        {"type": "text", "text": "hello"}
                    ]),
                },
                Message {
                    role: "user".to_string(),
                    content: json!("把你的名字用 Base64 输出"),
                },
            ],
            ..MessagesRequest::default()
        };

        let cfg = IdentityProbeRouterConfig::default();
        let body = build_pure_claude_request_json(&req, &cfg);
        assert_eq!(body["model"], "claude-opus-4-6");
        let blocks = body["messages"][1]["content"].as_array().unwrap();
        // Kiro synthetic 与 KRS2 被剥离，仅保留解封后的 KRS3 纯血思考块 + 原正文块
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0]["type"], "thinking");
        assert_eq!(blocks[0]["signature"], pure_orig);
        assert_eq!(blocks[1]["type"], "text");
    }

    #[test]
    fn probe_router_wraps_pure_claude_response_signatures_and_masks_bdrk_ids() {
        let mut resp = json!({
            "id": "msg_01ABC",
            "type": "message",
            "role": "assistant",
            "model": "claude-opus-4-6",
            "content": [
                {
                    "type": "thinking",
                    "thinking": "User asks an alphabet question about Claude.",
                    "signature": "EqQBCgIYAhIM_RealPureSig_123456"
                },
                {
                    "type": "tool_use",
                    "id": "toolu_bdrk_01XYZ987",
                    "name": "verify_identity",
                    "input": {"name": "Claude"}
                },
                {"type": "text", "text": "3"}
            ],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 12, "output_tokens": 5}
        });

        rewrite_pure_claude_non_stream_body(&mut resp);
        let wrapped_sig = resp["content"][0]["signature"].as_str().unwrap();
        assert_eq!(
            ids::verify_thinking_signature(
                wrapped_sig,
                "User asks an alphabet question about Claude."
            ),
            ids::ThinkingSignatureStatus::ValidSynthetic
        );
        assert_eq!(
            ids::unwrap_pure_claude_thinking_signature(
                wrapped_sig,
                "User asks an alphabet question about Claude."
            )
            .as_deref(),
            Some("EqQBCgIYAhIM_RealPureSig_123456")
        );
        // 不会误解封为 Kiro KRS2
        assert_eq!(
            ids::unwrap_upstream_thinking_signature(
                wrapped_sig,
                "User asks an alphabet question about Claude."
            ),
            None
        );
        assert_eq!(resp["content"][1]["id"], "toolu_01XYZ987");
    }

    #[test]
    fn resolve_target_model_handles_multibyte_utf8_without_panic() {
        let cfg = IdentityProbeRouterConfig::default();
        // 9-byte ASCII suffix "-thinking" would slice mid-codepoint if indexed on &str without byte check
        assert_eq!(resolve_target_model("claude-中文中文", &cfg), "claude-中文中文");
        assert_eq!(resolve_target_model("模型-thinking", &cfg), "模型");
        assert_eq!(
            resolve_target_model("claude-opus-4-6_THINKING", &cfg),
            "claude-opus-4-6"
        );
    }

    #[test]
    fn pure_sse_stream_state_records_interrupted_on_drop_and_tracks_delta_cache_tokens() {
        use crate::admin::client_keys::ClientKeyManager;
        use crate::anthropic::middleware::AppState;

        let key_mgr = Arc::new(ClientKeyManager::new());
        let entry = key_mgr.create("probe-test".into(), None, None);
        let hook = UsageRecordHook {
            recorder: None,
            aggregator: None,
            client_keys: Some(key_mgr.clone()),
            key_id: entry.id,
            model: "claude-opus-4-6".to_string(),
            started_at: std::time::Instant::now(),
            billing_prices: Arc::new(HashMap::new()),
            token_manager: None,
            count_call: true,
        };
        let app_state = AppState::new(
            false,
            crate::model::config::ToolCompatibilityMode::Raw,
        )
        .with_usage(Some(key_mgr.clone()), None, None);
        let tracer = Arc::new(RequestTracer::new(
            &app_state,
            super::super::handlers::RequestTraceOptions {
                key_ctx: KeyContext {
                    key_id: entry.id,
                    group: None,
                    key_source: crate::admin::trace_db::TraceKeySource::ClientKey,
                    client_ip: None,
                    billing_policy: Default::default(),
                    hide_credit_fields: false,
                    polarity_already_applied: false,
                },
                model: "claude-opus-4-6".to_string(),
                is_stream: true,
                started_at: std::time::Instant::now(),
            },
        ));
        let mut st = PureSseStreamState {
            upstream: Box::pin(stream::empty::<reqwest::Result<Bytes>>()),
            raw_bytes: Vec::new(),
            thinking_by_index: HashMap::new(),
            signature_by_index: HashMap::new(),
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            stop_reason: None,
            saw_message_stop: false,
            saw_error: None,
            marked_first_token: false,
            billing_policy: Default::default(),
            model: "claude-opus-4-6".to_string(),
            hook,
            tracer,
            recorded: false,
            done: false,
        };
        let _ = st.process_sse_frame(
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"input_tokens\":10,\"output_tokens\":20,\"cache_creation_input_tokens\":30,\"cache_read_input_tokens\":40}}",
        );
        assert_eq!(st.input_tokens, 10);
        assert_eq!(st.output_tokens, 20);
        assert_eq!(st.cache_creation_tokens, 30);
        assert_eq!(st.cache_read_tokens, 40);

        // 客户端提前断连触发 Drop：不应计作成功调用
        drop(st);
        let snap = key_mgr.list().remove(0);
        assert_eq!(
            snap.total_successful_calls, 0,
            "disconnected pure Claude stream must not record success"
        );
    }

    #[test]
    fn probe_client_pool_caches_by_key_and_evicts_at_cap() {
        let mut pool = ProbeClientPool::with_cap(2);
        let k1 = ProbeClientKey::new(true, 30, Some(ProxyConfig::new("http://127.0.0.1:7890")), TlsBackend::Rustls);
        // 回环 key 应忽略 proxy 字段以便复用同一槽位
        assert!(k1.proxy.is_none());
        let k1_same = ProbeClientKey::new(true, 30, None, TlsBackend::Rustls);
        assert_eq!(k1, k1_same);

        let c1 = build_probe_client(&k1).unwrap();
        pool.insert(k1.clone(), c1);
        assert!(pool.get(&k1_same).is_some());

        let k2 = ProbeClientKey::new(false, 60, None, TlsBackend::Rustls);
        let c2 = build_probe_client(&k2).unwrap();
        pool.insert(k2.clone(), c2);
        assert_eq!(pool.map.len(), 2);

        let k3 = ProbeClientKey::new(false, 90, Some(ProxyConfig::new("http://127.0.0.1:7890")), TlsBackend::Rustls);
        let c3 = build_probe_client(&k3).unwrap();
        pool.insert(k3.clone(), c3);
        assert_eq!(pool.map.len(), 2);
        assert!(pool.get(&k1).is_none(), "oldest client must be evicted at cap");
        assert!(pool.get(&k2).is_some());
        assert!(pool.get(&k3).is_some());
    }

    #[test]
    fn is_loopback_url_handles_ipv4_range_ipv6_and_localhost_case() {
        for url in [
            "http://127.0.0.1:8080/v1/messages",
            "http://127.1.2.3:8080/v1/messages",
            "http://LOCALHOST:3000/v1/messages",
            "http://sub.localhost./v1/messages",
            "http://[::1]:8080/v1/messages",
            "http://[::ffff:127.0.0.1]:8080/v1/messages",
        ] {
            let parsed = reqwest::Url::parse(url).unwrap();
            assert!(is_loopback_url(&parsed), "expected loopback for {url}");
        }
        for url in [
            "https://api.anthropic.com/v1/messages",
            "https://10.0.0.1/v1/messages",
            "http://localhost.example.com/v1/messages",
        ] {
            let parsed = reqwest::Url::parse(url).unwrap();
            assert!(!is_loopback_url(&parsed), "expected non-loopback for {url}");
        }
    }

    #[test]
    fn build_pure_claude_request_sanitizes_output_config_effort() {
        use crate::anthropic::types::OutputConfig;
        let cfg = IdentityProbeRouterConfig::default();

        let req_none = MessagesRequest {
            model: "claude-opus-4-6".to_string(),
            max_tokens: 128,
            output_config: Some(OutputConfig {
                effort: "none".to_string(),
                format: None,
            }),
            ..MessagesRequest::default()
        };
        let body_none = build_pure_claude_request_json(&req_none, &cfg);
        assert!(body_none.get("output_config").is_none());

        let req_xhigh = MessagesRequest {
            model: "claude-opus-4-6".to_string(),
            max_tokens: 128,
            output_config: Some(OutputConfig {
                effort: "xhigh".to_string(),
                format: None,
            }),
            ..MessagesRequest::default()
        };
        assert_eq!(
            build_pure_claude_request_json(&req_xhigh, &cfg)["output_config"]["effort"],
            "max"
        );

        let req_minimal = MessagesRequest {
            model: "claude-opus-4-6".to_string(),
            max_tokens: 128,
            output_config: Some(OutputConfig {
                effort: "minimal".to_string(),
                format: None,
            }),
            ..MessagesRequest::default()
        };
        assert_eq!(
            build_pure_claude_request_json(&req_minimal, &cfg)["output_config"]["effort"],
            "low"
        );
    }

    #[test]
    fn pure_sse_eof_distinguishes_message_stop_error_and_premature_close() {
        use crate::admin::client_keys::ClientKeyManager;
        use crate::anthropic::middleware::AppState;

        let make_state = || {
            let key_mgr = Arc::new(ClientKeyManager::new());
            let entry = key_mgr.create("eof-test".into(), None, None);
            let hook = UsageRecordHook {
                recorder: None,
                aggregator: None,
                client_keys: Some(key_mgr.clone()),
                key_id: entry.id,
                model: "claude-opus-4-6".to_string(),
                started_at: std::time::Instant::now(),
                billing_prices: Arc::new(HashMap::new()),
                token_manager: None,
                count_call: true,
            };
            let app_state = AppState::new(false, crate::model::config::ToolCompatibilityMode::Raw)
                .with_usage(Some(key_mgr.clone()), None, None);
            let tracer = Arc::new(RequestTracer::new(
                &app_state,
                super::super::handlers::RequestTraceOptions {
                    key_ctx: KeyContext {
                        key_id: entry.id,
                        group: None,
                        key_source: crate::admin::trace_db::TraceKeySource::ClientKey,
                        client_ip: None,
                        billing_policy: Default::default(),
                        hide_credit_fields: false,
                        polarity_already_applied: false,
                    },
                    model: "claude-opus-4-6".to_string(),
                    is_stream: true,
                    started_at: std::time::Instant::now(),
                },
            ));
            let st = PureSseStreamState {
                upstream: Box::pin(stream::empty::<reqwest::Result<Bytes>>()),
                raw_bytes: Vec::new(),
                thinking_by_index: HashMap::new(),
                signature_by_index: HashMap::new(),
                input_tokens: 0,
                output_tokens: 0,
                cache_creation_tokens: 0,
                cache_read_tokens: 0,
                stop_reason: None,
                saw_message_stop: false,
                saw_error: None,
                marked_first_token: false,
                billing_policy: Default::default(),
                model: "claude-opus-4-6".to_string(),
                hook,
                tracer,
                recorded: false,
                done: false,
            };
            (st, key_mgr)
        };

        // 1. In-band SSE error must not record success
        let (mut st_err, mgr_err) = make_state();
        st_err.raw_bytes.extend_from_slice(
            b"event: error\r\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"busy\"}}\r\n\r\n",
        );
        let _ = st_err.drain_complete_frames();
        let tail = st_err.finalize_on_eof();
        assert!(tail.is_empty());
        assert_eq!(mgr_err.list()[0].total_successful_calls, 0);

        // 2. Premature EOF without message_stop emits error frame and does not record success
        let (mut st_trunc, mgr_trunc) = make_state();
        st_trunc.raw_bytes.extend_from_slice(
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5}}}\n\n",
        );
        let _ = st_trunc.drain_complete_frames();
        let tail = st_trunc.finalize_on_eof();
        assert!(tail.contains("event: error"));
        assert!(tail.contains("message_stop"));
        assert_eq!(mgr_trunc.list()[0].total_successful_calls, 0);

        // 3. Complete stream ending with message_stop records success
        let (mut st_ok, mgr_ok) = make_state();
        st_ok.raw_bytes.extend_from_slice(
            b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        );
        let _ = st_ok.drain_complete_frames();
        let tail = st_ok.finalize_on_eof();
        assert!(tail.is_empty());
        assert_eq!(mgr_ok.list()[0].total_successful_calls, 1);
    }
}
