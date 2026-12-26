//! WebSearch 工具处理模块
//!
//! 实现 Anthropic WebSearch 请求到 Kiro MCP 的转换和响应生成

use std::convert::Infallible;

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Json, Response},
};
use bytes::Bytes;
use futures::{Stream, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::admin::trace_db::TraceSink;
use crate::kiro::model::events::TokenUsage;

use super::stream::SseEvent;
use super::types::{ErrorResponse, MessagesRequest};

/// MCP 请求
#[derive(Debug, Serialize)]
pub struct McpRequest {
    pub id: String,
    pub jsonrpc: String,
    pub method: String,
    pub params: McpParams,
}

/// MCP 请求参数
#[derive(Debug, Serialize)]
pub struct McpParams {
    pub name: String,
    pub arguments: McpArguments,
}

/// MCP 参数
#[derive(Debug, Serialize)]
pub struct McpArguments {
    pub query: String,
}

/// MCP 响应
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct McpResponse {
    pub error: Option<McpError>,
    pub id: String,
    pub jsonrpc: String,
    pub result: Option<McpResult>,
}

/// MCP 错误
#[derive(Debug, Deserialize)]
pub struct McpError {
    pub code: Option<i32>,
    pub message: Option<String>,
}

/// MCP 结果
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct McpResult {
    pub content: Vec<McpContent>,
    #[serde(rename = "isError")]
    pub is_error: bool,
}

/// MCP 内容
#[derive(Debug, Deserialize)]
pub struct McpContent {
    #[serde(rename = "type")]
    pub content_type: String,
    pub text: String,
}

/// WebSearch 搜索结果
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct WebSearchResults {
    pub results: Vec<WebSearchResult>,
    #[serde(rename = "totalResults")]
    pub total_results: Option<i32>,
    pub query: Option<String>,
    pub error: Option<String>,
}

/// 单个搜索结果
#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct WebSearchResult {
    pub title: String,
    pub url: String,
    pub snippet: Option<String>,
    #[serde(rename = "publishedDate")]
    pub published_date: Option<i64>,
    pub id: Option<String>,
    pub domain: Option<String>,
    #[serde(rename = "maxVerbatimWordLimit")]
    pub max_verbatim_word_limit: Option<i32>,
    #[serde(rename = "publicDomain")]
    pub public_domain: Option<bool>,
}

/// Claude Code 旧版搜索子代理专用提示词前缀。
const SUBAGENT_SEARCH_PREFIX: &str = "Perform a web search for the query: ";

pub(crate) fn is_native_web_search_tool(t: &crate::anthropic::types::Tool) -> bool {
    t.name == "web_search"
        && t.tool_type
            .as_deref()
            .is_some_and(|typ| typ.starts_with("web_search_"))
}

/// 抽取最后一条 user 消息里的首个文本块原文（不裁前缀）。
fn extract_last_user_first_text(req: &MessagesRequest) -> Option<String> {
    let last_user = req.messages.iter().rev().find(|m| m.role == "user")?;
    match &last_user.content {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(arr) => arr
            .iter()
            .find(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
            .and_then(|b| b.get("text"))
            .and_then(|t| t.as_str())
            .map(str::to_string),
        _ => None,
    }
}

/// 请求是否显式携带 Claude Code 搜索子代理前缀（且前缀后有非空查询词）。
fn has_explicit_subagent_search_prefix(req: &MessagesRequest) -> bool {
    extract_last_user_first_text(req).is_some_and(|text| {
        text.strip_prefix(SUBAGENT_SEARCH_PREFIX)
            .is_some_and(|rest| !rest.trim().is_empty())
    })
}

/// 检查请求是否应走直连 Kiro MCP 快路径（不调大模型）。
///
/// 仅当同时满足以下条件时启用快路径：
/// 1. `tool_choice` 未设为 `none`；
/// 2. `tools` 有且只有一个 Anthropic 原生 `web_search_*` 工具；
/// 3. 最后一条 user 消息显式以 `"Perform a web search for the query: "` 开头。
///
/// 常规官方 Claude API 请求（即使只声明了 1 个 `web_search` 工具）都返回 `false`，
/// 统一进入 [`needs_server_tool_loop`] 由大模型生成搜索词并基于结果作答，与官方行为一致。
pub fn has_web_search_tool(req: &MessagesRequest) -> bool {
    !super::converter::tool_choice_is_none(req)
        && req.tools.as_ref().is_some_and(|tools| {
            tools.len() == 1 && tools.first().is_some_and(is_native_web_search_tool)
        })
        && has_explicit_subagent_search_prefix(req)
}

/// 是否需要进入内部 agentic 循环：工具集里含 web_search 或 web_fetch。
///
/// 与 [`has_web_search_tool`] 互补——那个仅服务显式带子代理搜索前缀的直连 MCP 快路径；
/// 所有常规单 `web_search`、单 `web_fetch` 以及服务端工具与客户端工具混用的请求均走此处。
pub(crate) fn needs_server_tool_loop(req: &MessagesRequest) -> bool {
    if super::converter::tool_choice_is_none(req) {
        return false;
    }
    req.tools.as_ref().is_some_and(|tools| {
        tools
            .iter()
            .any(|t| is_native_web_search_tool(t) || super::webfetch::is_native_web_fetch_tool(t))
    })
}

fn has_uri_scheme(raw: &str) -> bool {
    let Some((scheme, _)) = raw.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// 规范化域名过滤规则（剥离大小写不敏感协议头、用户信息、路径/查询/锚点、端口与前导 `*.` / `.`，并做 IDNA punycode 归一化）。
fn normalize_domain_pattern(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = if has_uri_scheme(trimmed) {
        trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest)
    } else {
        trimmed
    };
    let without_wild = without_scheme
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.');
    if without_wild.is_empty() {
        return None;
    }
    let candidate = format!("https://{without_wild}");
    let host = if let Ok(parsed) = reqwest::Url::parse(&candidate) {
        parsed.host_str()?.to_string()
    } else {
        let authority = without_wild
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(without_wild);
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        if let Some(bracketed) = host_port.strip_prefix('[') {
            let end = bracketed.find(']')?;
            format!("[{}]", &bracketed[..end])
        } else {
            host_port.split(':').next().unwrap_or(host_port).to_string()
        }
    };
    let cleaned = host
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// 判断目标主机名是否命中域名模式（精确匹配或任意子域名匹配，支持 IDNA punycode 归一化）。
pub(crate) fn domain_matches_pattern(host: &str, pattern: &str) -> bool {
    let Some(pat) = normalize_domain_pattern(pattern) else {
        return false;
    };
    let trimmed_host = host.trim().trim_end_matches('.');
    let normalized_host = if trimmed_host.is_ascii() {
        trimmed_host.to_ascii_lowercase()
    } else {
        reqwest::Url::parse(&format!("https://{trimmed_host}"))
            .ok()
            .and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()))
            .unwrap_or_else(|| trimmed_host.to_ascii_lowercase())
    };
    if normalized_host == pat {
        return true;
    }
    normalized_host.len() > pat.len()
        && normalized_host.ends_with(&pat)
        && normalized_host.as_bytes()[normalized_host.len() - pat.len() - 1] == b'.'
}

/// 按 `allowed_domains` / `blocked_domains` 判定 URL 是否允许访问或保留。
pub(crate) fn is_url_allowed_by_domain_policy(
    raw_url: &str,
    allowed_domains: Option<&[String]>,
    blocked_domains: Option<&[String]>,
) -> bool {
    let has_allowed = allowed_domains
        .is_some_and(|list| list.iter().any(|p| normalize_domain_pattern(p).is_some()));
    let has_blocked = blocked_domains
        .is_some_and(|list| list.iter().any(|p| normalize_domain_pattern(p).is_some()));
    if !has_allowed && !has_blocked {
        return true;
    }

    let trimmed = raw_url.trim();
    let candidate = if has_uri_scheme(trimmed) {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let Ok(parsed) = reqwest::Url::parse(&candidate) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };

    if has_blocked
        && blocked_domains
            .into_iter()
            .flatten()
            .any(|pat| domain_matches_pattern(host, pat))
    {
        return false;
    }
    if has_allowed
        && !allowed_domains
            .into_iter()
            .flatten()
            .any(|pat| domain_matches_pattern(host, pat))
    {
        return false;
    }
    true
}

/// 按域名白名单/黑名单过滤搜索结果条目。
pub(crate) fn filter_search_results_by_domain(
    results: Option<WebSearchResults>,
    allowed_domains: Option<&[String]>,
    blocked_domains: Option<&[String]>,
) -> Option<WebSearchResults> {
    let mut results = results?;
    if results.error.is_some() {
        return Some(results);
    }
    results.results.retain(|item| {
        is_url_allowed_by_domain_policy(&item.url, allowed_domains, blocked_domains)
    });
    results.total_results = Some(results.results.len() as i32);
    Some(results)
}

/// 把 `user_location`、`allowed_domains`、`blocked_domains` 提示注入发给上游模型的 `web_search` 描述。
pub(crate) fn enrich_web_search_description(
    tool: &crate::anthropic::types::Tool,
    mut base: String,
) -> String {
    if let Some(loc) = tool
        .user_location
        .as_ref()
        .and_then(|u| u.summary())
    {
        base.push_str(&format!(
            " The user's approximate location is {loc}; include location terms in the query when relevant."
        ));
    }
    if let Some(allowed) = tool.allowed_domains.as_ref() {
        let list: Vec<String> = allowed
            .iter()
            .filter_map(|d| normalize_domain_pattern(d))
            .collect();
        if !list.is_empty() {
            base.push_str(&format!(
                " Search results are restricted to these domains: {}.",
                list.join(", ")
            ));
        }
    }
    if let Some(blocked) = tool.blocked_domains.as_ref() {
        let list: Vec<String> = blocked
            .iter()
            .filter_map(|d| normalize_domain_pattern(d))
            .collect();
        if !list.is_empty() {
            base.push_str(&format!(
                " Search results exclude these domains: {}.",
                list.join(", ")
            ));
        }
    }
    base
}

/// 从消息中提取搜索查询
///
/// 读取最后一条 user 消息里的第一个文本块（多轮对话里要搜的是最新的问题，不是第一条），
/// 并去除 "Perform a web search for the query: " 前缀
pub fn extract_search_query(req: &MessagesRequest) -> Option<String> {
    let text = extract_last_user_first_text(req)?;
    let query = if let Some(rest) = text.strip_prefix(SUBAGENT_SEARCH_PREFIX) {
        rest.to_string()
    } else {
        text
    };

    if query.is_empty() { None } else { Some(query) }
}

/// 生成22位大小写字母和数字的随机字符串
fn generate_random_id_22() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    (0..22)
        .map(|_| {
            let idx = fastrand::usize(..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// 生成8位小写字母和数字的随机字符串
fn generate_random_id_8() -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..8)
        .map(|_| {
            let idx = fastrand::usize(..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// 创建 MCP 请求
///
/// ID 格式: web_search_tooluse_{22位随机}_{毫秒时间戳}_{8位随机}
pub fn create_mcp_request(query: &str) -> (String, McpRequest) {
    let random_22 = generate_random_id_22();
    let timestamp = chrono::Utc::now().timestamp_millis();
    let random_8 = generate_random_id_8();

    let request_id = format!(
        "web_search_tooluse_{}_{}_{}",
        random_22, timestamp, random_8
    );

    // 客户端可见的 server_tool_use id，与官方 `srvtoolu_01...` 同形
    let tool_use_id = super::ids::server_tool_use_id();

    let request = McpRequest {
        id: request_id,
        jsonrpc: "2.0".to_string(),
        method: "tools/call".to_string(),
        params: McpParams {
            name: "web_search".to_string(),
            arguments: McpArguments {
                query: query.to_string(),
            },
        },
    };

    (tool_use_id, request)
}

/// 解析 MCP 响应中的搜索结果
pub fn parse_search_results(mcp_response: &McpResponse) -> Option<WebSearchResults> {
    let result = mcp_response.result.as_ref()?;
    let content = result.content.first()?;

    if content.content_type != "text" {
        return None;
    }

    serde_json::from_str(&content.text).ok()
}

/// 生成 WebSearch SSE 响应流
pub fn create_websearch_sse_stream(
    model: String,
    query: String,
    tool_use_id: String,
    search_results: Option<WebSearchResults>,
    usage: TokenUsage,
) -> impl Stream<Item = Result<Bytes, Infallible>> {
    let events = generate_websearch_events(&model, &query, &tool_use_id, search_results, usage);

    stream::iter(
        events
            .into_iter()
            .map(|e| Ok(Bytes::from(e.to_sse_string()))),
    )
}

/// 生成 WebSearch SSE 事件序列。`usage` 为计费后口径（已应用 Key 计费策略）。
fn generate_websearch_events(
    model: &str,
    query: &str,
    tool_use_id: &str,
    search_results: Option<WebSearchResults>,
    usage: TokenUsage,
) -> Vec<SseEvent> {
    let mut events = Vec::new();
    let message_id = super::ids::message_id();

    // 1. message_start
    events.push(SseEvent::new(
        "message_start",
        json!({
            "type": "message_start",
            "message": {
                "id": message_id,
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [],
                "stop_reason": null,
                "usage": {
                    "input_tokens": usage.uncached_input_tokens,
                    "output_tokens": 0,
                    "cache_creation_input_tokens": usage.cache_write_input_tokens,
                    "cache_read_input_tokens": usage.cache_read_input_tokens
                }
            }
        }),
    ));

    // 这条路径没有调用模型，回包里的文字全是网关生成的；不替模型写
    // "I'll search for …" 这类它没说过的话，只给工具调用、结果和结果列表。

    // 2. content_block_start (server_tool_use, index 0)
    // server_tool_use 是服务端工具，input 在 content_block_start 中一次性完整发送，
    // 不像客户端 tool_use 需要通过 input_json_delta 增量传输。
    events.push(SseEvent::new(
        "content_block_start",
        json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {
                "id": tool_use_id,
                "type": "server_tool_use",
                "name": "web_search",
                "input": {"query": query}
            }
        }),
    ));

    // 3. content_block_stop (server_tool_use)
    events.push(SseEvent::new(
        "content_block_stop",
        json!({
            "type": "content_block_stop",
            "index": 0
        }),
    ));

    // 4. content_block_start (web_search_tool_result, index 1)
    // 官方 API 要求 tool_use_id 指向对应的 server_tool_use，AI SDK 等严格客户端缺了会解析失败
    let search_content = websearch_result_content(&search_results);

    events.push(SseEvent::new(
        "content_block_start",
        json!({
            "type": "content_block_start",
            "index": 1,
            "content_block": {
                "type": "web_search_tool_result",
                "tool_use_id": tool_use_id,
                "content": search_content
            }
        }),
    ));

    // 5. content_block_stop (web_search_tool_result)
    events.push(SseEvent::new(
        "content_block_stop",
        json!({
            "type": "content_block_stop",
            "index": 1
        }),
    ));

    // 6. content_block_start (text, index 2)
    events.push(SseEvent::new(
        "content_block_start",
        json!({
            "type": "content_block_start",
            "index": 2,
            "content_block": {
                "type": "text",
                "text": ""
            }
        }),
    ));

    // 7. content_block_delta (text_delta) - 搜索结果列表
    let summary = generate_search_summary(query, &search_results);

    // 分块发送文本（按 UTF-8 字符边界零 Vec<char> 切片）
    let chunk_size = 100;
    let mut start = 0usize;
    while start < summary.len() {
        let end = summary[start..]
            .char_indices()
            .nth(chunk_size)
            .map(|(offset, _)| start + offset)
            .unwrap_or(summary.len());
        let text = &summary[start..end];
        start = end;
        events.push(SseEvent::new(
            "content_block_delta",
            json!({
                "type": "content_block_delta",
                "index": 2,
                "delta": {
                    "type": "text_delta",
                    "text": text
                }
            }),
        ));
    }

    // 8. content_block_stop (text)
    events.push(SseEvent::new(
        "content_block_stop",
        json!({
            "type": "content_block_stop",
            "index": 2
        }),
    ));

    // 9. message_delta
    // 官方 API 的 message_delta.delta 中没有 stop_sequence 字段
    events.push(SseEvent::new(
        "message_delta",
        json!({
            "type": "message_delta",
            "delta": {
                "stop_reason": "end_turn"
            },
            "usage": {
                "output_tokens": usage.output_tokens,
                "server_tool_use": {
                    "web_search_requests": 1
                }
            }
        }),
    ));

    // 10. message_stop
    events.push(SseEvent::new(
        "message_stop",
        json!({
            "type": "message_stop"
        }),
    ));

    events
}

/// 搜索摘要里单条结果保留的最大字符数：摘要是调用方拿到的唯一正文，过短会丢信息。
const SEARCH_SUMMARY_SNIPPET_MAX_CHARS: usize = 1000;

/// 生成搜索结果列表文字（纯 WebSearch 回包的正文，也是 websearch_loop 回给上游的 tool_result）。
/// 只列结果，不加网关自己的评论或免责声明。
pub(crate) fn generate_search_summary(query: &str, results: &Option<WebSearchResults>) -> String {
    let mut summary = format!("Search results for \"{}\":\n\n", query);

    if let Some(results) = results {
        for (i, result) in results.results.iter().enumerate() {
            summary.push_str(&format!("{}. **{}**\n", i + 1, result.title));
            if let Some(ref snippet) = result.snippet {
                // 截断过长的摘要（安全处理 UTF-8 多字节字符）
                let truncated = match snippet.char_indices().nth(SEARCH_SUMMARY_SNIPPET_MAX_CHARS) {
                    Some((idx, _)) => format!("{}...", &snippet[..idx]),
                    None => snippet.clone(),
                };
                summary.push_str(&format!("   {}\n", truncated));
            }
            summary.push_str(&format!("   Source: {}\n\n", result.url));
        }
    } else {
        summary.push_str("No results found.\n");
    }

    summary
}

pub(crate) fn websearch_result_content(search_results: &Option<WebSearchResults>) -> Vec<Value> {
    search_results
        .as_ref()
        .map(|results| {
            results
                .results
                .iter()
                .map(|result| {
                    let page_age = result.published_date.and_then(|ms| {
                        chrono::DateTime::from_timestamp_millis(ms)
                            .map(|dt| dt.format("%B %-d, %Y").to_string())
                    });
                    let encrypted = super::ids::encrypt_web_search_snippet(
                        result.snippet.as_deref().unwrap_or_default(),
                    );
                    json!({
                        "type": "web_search_result",
                        "title": result.title,
                        "url": result.url,
                        "encrypted_content": encrypted,
                        "page_age": page_age
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn build_websearch_content(
    query: &str,
    tool_use_id: &str,
    search_results: &Option<WebSearchResults>,
) -> Vec<Value> {
    vec![
        json!({
            "id": tool_use_id,
            "type": "server_tool_use",
            "name": "web_search",
            "input": {"query": query}
        }),
        json!({
            "type": "web_search_tool_result",
            "tool_use_id": tool_use_id,
            "content": websearch_result_content(search_results)
        }),
        json!({"type": "text", "text": generate_search_summary(query, search_results)}),
    ]
}

fn finish_mcp_call(
    result: anyhow::Result<McpResponse>,
) -> Result<Option<WebSearchResults>, Response> {
    match result {
        Ok(response) => Ok(parse_search_results(&response)),
        // 「无结果」是正常的搜索结论，与 agentic loop 同口径按空结果渲染，不能报 502。
        Err(error) if is_no_results_mcp_error(&error) => {
            tracing::info!("MCP 搜索无结果: {}", error);
            Ok(None)
        }
        Err(error) => {
            tracing::warn!("MCP API 调用失败: {}", error);
            Err(super::handlers::map_provider_error(error))
        }
    }
}

/// 搜索摘要的输出 token 估算（摘要就是这条回复的正文）。
fn summary_output_tokens(query: &str, search_results: &Option<WebSearchResults>) -> i32 {
    (generate_search_summary(query, search_results).len() as i32 + 3) / 4
}

/// `usage` 为计费后口径（已应用 Key 计费策略）。
fn render_websearch_response(
    stream_response: bool,
    model: String,
    query: String,
    tool_use_id: String,
    search_results: Option<WebSearchResults>,
    usage: TokenUsage,
) -> Response {
    if stream_response {
        let stream = create_websearch_sse_stream(model, query, tool_use_id, search_results, usage);
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .header("x-accel-buffering", "no")
            .header(header::CONNECTION, "keep-alive")
            .body(Body::from_stream(stream))
            .unwrap()
    } else {
        let content = build_websearch_content(&query, &tool_use_id, &search_results);
        // 本地 WebSearch 不走上游，不会收到 meteringEvent，因此也不带 credit_* 字段。
        super::websearch_loop::render_json(
            &model,
            content,
            "end_turn",
            usage,
            "",
            None,
            Default::default(),
        )
    }
}

/// 处理 WebSearch 请求。
///
/// 成功时同时返回结算结果（原始 + 计费后），由调用方记账；失败时为 None。
pub async fn handle_websearch_request(
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    payload: &MessagesRequest,
    input_tokens: i32,
    group: Option<&str>,
    billing_policy: &super::billing::BillingPolicy,
    billing_prices: &std::collections::HashMap<String, crate::model::config::BillingPrice>,
) -> (Response, Option<super::billing::BillingOutcome>) {
    // 1. 提取搜索查询
    let query = match extract_search_query(payload) {
        Some(q) => q,
        None => {
            let response = (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse::new(
                    "invalid_request_error",
                    "messages: unable to extract a search query from the request",
                )),
            )
                .into_response();
            return (response, None);
        }
    };

    tracing::info!(query = %query, "处理 WebSearch 请求");

    // 2. 创建 MCP 请求
    let (tool_use_id, mcp_request) = create_mcp_request(&query);

    // 3. 调用 Kiro MCP API（并按工具声明的域名黑白名单过滤）
    let ws_tool = payload
        .tools
        .as_ref()
        .and_then(|ts| ts.iter().find(|t| is_native_web_search_tool(t)));
    let allowed_domains = ws_tool.and_then(|t| t.allowed_domains.as_deref());
    let blocked_domains = ws_tool.and_then(|t| t.blocked_domains.as_deref());
    let search_results =
        match finish_mcp_call(call_mcp_api(&provider, &mcp_request, None, group).await) {
            Ok(results) => {
                filter_search_results_by_domain(results, allowed_domains, blocked_domains)
            }
            Err(response) => return (response, None),
        };

    // 4. 结算后按请求模式生成响应
    let raw = TokenUsage {
        uncached_input_tokens: input_tokens,
        output_tokens: summary_output_tokens(&query, &search_results),
        cache_read_input_tokens: 0,
        cache_write_input_tokens: 0,
    };
    let outcome =
        super::billing::settle(billing_policy, billing_prices, &payload.model, raw, 0.0);
    let response = render_websearch_response(
        payload.stream,
        payload.model.clone(),
        query,
        tool_use_id,
        search_results,
        outcome.billed,
    );
    (response, Some(outcome))
}

/// 调用 Kiro MCP API
pub(crate) async fn call_mcp_api(
    provider: &crate::kiro::provider::KiroProvider,
    request: &McpRequest,
    sink: Option<&dyn TraceSink>,
    group: Option<&str>,
) -> anyhow::Result<McpResponse> {
    let request_body = serde_json::to_string(request)?;

    tracing::debug!("MCP request: {}", request_body);

    if let Some(sink) = sink {
        return provider
            .call_mcp_with_trace(
                &request_body,
                sink,
                group,
                parse_mcp_response,
                is_no_results_mcp_error,
            )
            .await;
    }

    let result = provider.call_mcp(&request_body, group).await?;
    let _in_flight = result._in_flight;
    let body = result.response.text().await?;
    parse_mcp_response(&body)
}

fn parse_mcp_response(body: &str) -> anyhow::Result<McpResponse> {
    tracing::debug!("MCP response: {}", body);

    let mcp_response: McpResponse = serde_json::from_str(body)?;

    if let Some(ref error) = mcp_response.error {
        anyhow::bail!(
            "MCP error: {} - {}",
            error.code.unwrap_or(-1),
            error.message.as_deref().unwrap_or("Unknown error")
        );
    }

    Ok(mcp_response)
}

pub(crate) fn is_no_results_mcp_error(error: &anyhow::Error) -> bool {
    error
        .to_string()
        .contains("MCP error: -32602 - Tool returned no results")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_rate_limit_is_not_converted_to_empty_results() {
        let error = crate::kiro::error::UpstreamRateLimitError::new(Some("60".to_string()));
        let response = finish_mcp_call(Err(error.into())).unwrap_err();

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "60");
    }

    #[test]
    fn test_mcp_no_results_renders_as_empty_results() {
        let error = parse_mcp_response(
            r#"{"jsonrpc":"2.0","id":"1","error":{"code":-32602,"message":"Tool returned no results"}}"#,
        )
        .unwrap_err();
        assert!(is_no_results_mcp_error(&error));

        let results = finish_mcp_call(Err(error)).unwrap();
        assert!(results.is_none());
    }

    #[test]
    fn test_mcp_other_errors_still_fail() {
        let error = parse_mcp_response(
            r#"{"jsonrpc":"2.0","id":"1","error":{"code":-32603,"message":"search failed"}}"#,
        )
        .unwrap_err();

        assert!(finish_mcp_call(Err(error)).is_err());
    }

    #[test]
    fn parse_mcp_response_rejects_json_rpc_errors() {
        let error = parse_mcp_response(
            r#"{"jsonrpc":"2.0","id":"1","error":{"code":-32603,"message":"search failed"}}"#,
        )
        .unwrap_err();

        assert_eq!(error.to_string(), "MCP error: -32603 - search failed");
    }

    #[test]
    fn parse_mcp_response_rejects_malformed_bodies() {
        assert!(parse_mcp_response("not-json").is_err());
    }

    #[test]
    fn parse_mcp_response_accepts_successful_results() {
        let response = parse_mcp_response(
            r#"{"jsonrpc":"2.0","id":"1","error":null,"result":{"content":[],"isError":false}}"#,
        )
        .unwrap();

        assert!(response.error.is_none());
        assert!(response.result.is_some());
    }

    #[tokio::test]
    async fn test_non_stream_websearch_response_is_json() {
        let response = render_websearch_response(
            false,
            "claude-sonnet-4".to_string(),
            "rust".to_string(),
            "srvtoolu_test".to_string(),
            None,
            TokenUsage {
                uncached_input_tokens: 12,
                ..TokenUsage::default()
            },
        );

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["type"], "message");
        assert_eq!(body["stop_reason"], "end_turn");
        assert!(
            body["content"].as_array().unwrap().iter().any(|block| {
                block["type"] == "server_tool_use" && block["name"] == "web_search"
            })
        );
    }

    #[test]
    fn test_has_web_search_tool_only_one() {
        use crate::anthropic::types::{Message, Tool};

        // 常规用户问题（哪怕只有 1 个 web_search 工具）必须进入模型驱动的 agentic loop，
        // 不能跳过大模型直接吐原始搜索列表。
        let normal_req = MessagesRequest {
            model: "claude-sonnet-4".to_string(),
            max_tokens: 1024,
            messages: vec![Message {
                role: "user".to_string(),
                content: serde_json::json!("What is the weather in Tokyo today?"),
            }],
            stream: true,
            system: None,
            tools: Some(vec![Tool {
                tool_type: Some("web_search_20250305".to_string()),
                name: "web_search".to_string(),
                description: String::new(),
                input_schema: Default::default(),
                max_uses: Some(8),
                cache_control: None,
                ..Default::default()
            }]),
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: None,
            cache_control: None,
            mcp_servers: None,
            stop_sequences: None,
        };
        assert!(!has_web_search_tool(&normal_req));
        assert!(needs_server_tool_loop(&normal_req));

        // 显式携带 Claude Code 搜索子代理前缀时保留直连 MCP 快路径。
        let mut subagent_req = normal_req;
        subagent_req.messages = vec![Message {
            role: "user".to_string(),
            content: serde_json::json!("Perform a web search for the query: rust 1.92 release"),
        }];
        assert!(has_web_search_tool(&subagent_req));
    }

    #[test]
    fn test_has_web_search_tool_multiple_tools() {
        use crate::anthropic::types::{Message, Tool};

        let req = MessagesRequest {
            model: "claude-sonnet-4".to_string(),
            max_tokens: 1024,
            messages: vec![Message {
                role: "user".to_string(),
                content: serde_json::json!("test"),
            }],
            stream: true,
            system: None,
            tools: Some(vec![
                Tool {
                    tool_type: Some("web_search_20250305".to_string()),
                    name: "web_search".to_string(),
                    description: String::new(),
                    input_schema: Default::default(),
                    max_uses: Some(8),
                    cache_control: None,
                    ..Default::default()
                },
                Tool {
                    tool_type: None,
                    name: "other_tool".to_string(),
                    description: "Other tool".to_string(),
                    input_schema: Default::default(),
                    max_uses: None,
                    cache_control: None,
                    ..Default::default()
                },
            ]),
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: None,
            cache_control: None,
            mcp_servers: None,
            stop_sequences: None,
        };

        // 多个工具时不应该被识别为纯 websearch 请求，但仍应进入内部循环
        assert!(!has_web_search_tool(&req));
        assert!(needs_server_tool_loop(&req));
    }

    #[test]
    fn test_regular_tool_named_web_search_does_not_trigger_native_websearch() {
        use crate::anthropic::types::{Message, Tool};

        let req = MessagesRequest {
            model: "claude-sonnet-4".to_string(),
            max_tokens: 1024,
            messages: vec![Message {
                role: "user".to_string(),
                content: serde_json::json!("test"),
            }],
            stream: true,
            system: None,
            tools: Some(vec![
                Tool {
                    tool_type: None,
                    name: "web_search".to_string(),
                    description: "Regular client-side search tool".to_string(),
                    input_schema: Default::default(),
                    max_uses: None,
                    cache_control: None,
                    ..Default::default()
                },
                Tool {
                    tool_type: None,
                    name: "other_tool".to_string(),
                    description: "Other tool".to_string(),
                    input_schema: Default::default(),
                    max_uses: None,
                    cache_control: None,
                    ..Default::default()
                },
            ]),
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: None,
            cache_control: None,
            mcp_servers: None,
            stop_sequences: None,
        };

        // A regular client-defined tool can be named web_search, but only
        // Anthropic's native web search tool has type=web_search_*.
        assert!(!has_web_search_tool(&req));
        assert!(!needs_server_tool_loop(&req));
    }

    #[test]
    fn test_extract_search_query_with_prefix() {
        use crate::anthropic::types::Message;

        let req = MessagesRequest {
            model: "claude-sonnet-4".to_string(),
            max_tokens: 1024,
            messages: vec![Message {
                role: "user".to_string(),
                content: serde_json::json!([{
                    "type": "text",
                    "text": "Perform a web search for the query: rust latest version 2026"
                }]),
            }],
            stream: true,
            system: None,
            tools: None,
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: None,
            cache_control: None,
            mcp_servers: None,
            stop_sequences: None,
        };

        let query = extract_search_query(&req);
        // 前缀应该被去除
        assert_eq!(query, Some("rust latest version 2026".to_string()));
    }

    #[test]
    fn test_extract_search_query_plain_text() {
        use crate::anthropic::types::Message;

        let req = MessagesRequest {
            model: "claude-sonnet-4".to_string(),
            max_tokens: 1024,
            messages: vec![Message {
                role: "user".to_string(),
                content: serde_json::json!("What is the weather today?"),
            }],
            stream: true,
            system: None,
            tools: None,
            tool_choice: None,
            thinking: None,
            output_config: None,
            metadata: None,
            cache_control: None,
            mcp_servers: None,
            stop_sequences: None,
        };

        let query = extract_search_query(&req);
        assert_eq!(query, Some("What is the weather today?".to_string()));
    }

    #[test]
    fn test_create_mcp_request() {
        let (tool_use_id, request) = create_mcp_request("test query");

        assert!(tool_use_id.starts_with("srvtoolu_"));
        assert_eq!(request.jsonrpc, "2.0");
        assert_eq!(request.method, "tools/call");
        assert_eq!(request.params.name, "web_search");
        assert_eq!(request.params.arguments.query, "test query");

        // 验证 ID 格式: web_search_tooluse_{22位}_{时间戳}_{8位}
        assert!(request.id.starts_with("web_search_tooluse_"));
    }

    #[test]
    fn test_mcp_request_id_format() {
        let (_, request) = create_mcp_request("test");

        // 格式: web_search_tooluse_{22位}_{毫秒时间戳}_{8位}
        let id = &request.id;
        assert!(id.starts_with("web_search_tooluse_"));

        let suffix = &id["web_search_tooluse_".len()..];
        let parts: Vec<&str> = suffix.split('_').collect();
        assert_eq!(parts.len(), 3, "应该有3个部分: 22位随机_时间戳_8位随机");

        // 第一部分: 22位大小写字母和数字
        assert_eq!(parts[0].len(), 22);
        assert!(parts[0].chars().all(|c| c.is_ascii_alphanumeric()));

        // 第二部分: 毫秒时间戳
        assert!(parts[1].parse::<i64>().is_ok());

        // 第三部分: 8位小写字母和数字
        assert_eq!(parts[2].len(), 8);
        assert!(
            parts[2]
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );
    }

    #[test]
    fn test_parse_search_results() {
        let response = McpResponse {
            error: None,
            id: "test_id".to_string(),
            jsonrpc: "2.0".to_string(),
            result: Some(McpResult {
                content: vec![McpContent {
                    content_type: "text".to_string(),
                    text: r#"{"results":[{"title":"Test","url":"https://example.com","snippet":"Test snippet"}],"totalResults":1}"#.to_string(),
                }],
                is_error: false,
            }),
        };

        let results = parse_search_results(&response);
        assert!(results.is_some());
        let results = results.unwrap();
        assert_eq!(results.results.len(), 1);
        assert_eq!(results.results[0].title, "Test");
    }

    #[test]
    fn test_generate_search_summary() {
        let results = WebSearchResults {
            results: vec![WebSearchResult {
                title: "Test Result".to_string(),
                url: "https://example.com".to_string(),
                snippet: Some("This is a test snippet".to_string()),
                published_date: None,
                id: None,
                domain: None,
                max_verbatim_word_limit: None,
                public_domain: None,
            }],
            total_results: Some(1),
            query: Some("test".to_string()),
            error: None,
        };

        let summary = generate_search_summary("test", &Some(results));

        assert!(summary.contains("Test Result"));
        assert!(summary.contains("https://example.com"));
        assert!(summary.contains("This is a test snippet"));
    }

    #[test]
    fn web_search_tool_result_references_server_tool_use_id() {
        let events = generate_websearch_events(
            "claude-sonnet-4.5",
            "q",
            "srvtoolu_abc",
            None,
            TokenUsage {
                uncached_input_tokens: 1,
                ..TokenUsage::default()
            },
        );
        let result_block = events
            .iter()
            .find(|e| e.data["content_block"]["type"] == "web_search_tool_result")
            .expect("web_search_tool_result block");
        assert_eq!(result_block.data["content_block"]["tool_use_id"], "srvtoolu_abc");

        let content = build_websearch_content("q", "srvtoolu_abc", &None);
        let block = content
            .iter()
            .find(|b| b["type"] == "web_search_tool_result")
            .expect("web_search_tool_result block");
        assert_eq!(block["tool_use_id"], "srvtoolu_abc");
    }

    // ---- fix-req L8：查询取最后一条 user，网关不替模型写话 ----
    #[test]
    fn fixreq_l8_query_comes_from_last_user_message() {
        let req: MessagesRequest = serde_json::from_value(json!({
            "model": "claude-sonnet-4",
            "max_tokens": 1024,
            "messages": [
                {"role": "user", "content": "first question"},
                {"role": "assistant", "content": [{"type": "text", "text": "answer"}]},
                {"role": "user", "content": [
                    {"type": "text", "text": "Perform a web search for the query: rust 1.90 release"}
                ]}
            ]
        }))
        .unwrap();
        assert_eq!(extract_search_query(&req).as_deref(), Some("rust 1.90 release"));
    }

    #[test]
    fn fixreq_l8_no_fabricated_assistant_text() {
        let content = build_websearch_content("q", "srvtoolu_x", &None);
        assert!(
            !content
                .iter()
                .filter_map(|b| b["text"].as_str())
                .any(|t| t.contains("I'll search for")),
            "{content:?}"
        );
        assert!(!generate_search_summary("q", &None).contains("Please note"));

        let events = generate_websearch_events(
            "m",
            "q",
            "srvtoolu_x",
            None,
            TokenUsage {
                uncached_input_tokens: 1,
                ..TokenUsage::default()
            },
        );
        assert!(!events.iter().any(|e| e.data.to_string().contains("I'll search for")));
        let starts: Vec<(i64, String)> = events
            .iter()
            .filter(|e| e.data["type"] == "content_block_start")
            .map(|e| {
                (
                    e.data["index"].as_i64().unwrap(),
                    e.data["content_block"]["type"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            starts,
            vec![
                (0, "server_tool_use".to_string()),
                (1, "web_search_tool_result".to_string()),
                (2, "text".to_string()),
            ]
        );
    }

    #[test]
    fn domain_policy_matches_exact_and_subdomains_only() {
        assert!(domain_matches_pattern("rust-lang.org", "rust-lang.org"));
        assert!(domain_matches_pattern("doc.rust-lang.org", "rust-lang.org"));
        assert!(domain_matches_pattern("a.b.rust-lang.org", "*.rust-lang.org"));
        assert!(!domain_matches_pattern("fakerrust-lang.org", "rust-lang.org"));

        let sample = Some(WebSearchResults {
            results: vec![
                WebSearchResult {
                    title: "Rust Docs".to_string(),
                    url: "https://doc.rust-lang.org/std/".to_string(),
                    snippet: Some("std".to_string()),
                    published_date: None,
                    id: None,
                    domain: None,
                    max_verbatim_word_limit: None,
                    public_domain: None,
                },
                WebSearchResult {
                    title: "Other".to_string(),
                    url: "https://example.org/post".to_string(),
                    snippet: Some("other".to_string()),
                    published_date: None,
                    id: None,
                    domain: None,
                    max_verbatim_word_limit: None,
                    public_domain: None,
                },
            ],
            total_results: Some(2),
            query: Some("rust".to_string()),
            error: None,
        });

        let allowed = vec!["rust-lang.org".to_string()];
        let filtered_allow =
            filter_search_results_by_domain(None, Some(&allowed), None);
        assert!(filtered_allow.is_none());

        let results = WebSearchResults {
            results: sample.unwrap().results,
            total_results: Some(2),
            query: Some("rust".to_string()),
            error: None,
        };
        let only_rust =
            filter_search_results_by_domain(Some(results), Some(&allowed), None).unwrap();
        assert_eq!(only_rust.results.len(), 1);
        assert_eq!(only_rust.results[0].url, "https://doc.rust-lang.org/std/");
    }

    #[test]
    fn domain_policy_handles_uppercase_scheme_query_userinfo_idn_and_schemeless_query_urls() {
        // 大写协议头 / 端口 / 查询串 / 用户信息均须正常归约，避免黑名单绕过
        assert_eq!(
            normalize_domain_pattern("HTTPS://EVIL.COM:8443/path?a=1"),
            Some("evil.com".to_string())
        );
        assert_eq!(
            normalize_domain_pattern("http://user:pass@evil.com/x"),
            Some("evil.com".to_string())
        );
        assert_eq!(
            normalize_domain_pattern("evil.com?foo=bar"),
            Some("evil.com".to_string())
        );
        assert_eq!(
            normalize_domain_pattern("HTTPS://*.Evil.Com/"),
            Some("evil.com".to_string())
        );

        let blocked = vec!["HTTPS://evil.com".to_string()];
        assert!(!is_url_allowed_by_domain_policy(
            "https://sub.evil.com/page",
            None,
            Some(&blocked)
        ));

        // 无协议头但 query 中包含 `://` 的 URL 不得误判为已带协议头
        let allowed = vec!["example.com".to_string()];
        assert!(is_url_allowed_by_domain_policy(
            "example.com/?next=https://other.com",
            Some(&allowed),
            None
        ));

        // IDNA Unicode 域名与 punycode URL 必须一致命中黑/白名单
        let blocked_idn = vec!["bücher.example".to_string()];
        assert!(!is_url_allowed_by_domain_policy(
            "https://xn--bcher-kva.example/book",
            None,
            Some(&blocked_idn)
        ));
        assert!(!is_url_allowed_by_domain_policy(
            "https://bücher.example/book",
            None,
            Some(&blocked_idn)
        ));

        // 非 http(s) 协议一律拒绝
        assert!(!is_url_allowed_by_domain_policy(
            "file:///etc/passwd",
            Some(&allowed),
            None
        ));
    }
}
