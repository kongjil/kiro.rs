//! `web_fetch` 服务端工具
//!
//! Anthropic 的 `web_fetch_*` 工具由服务端抓取 URL，把正文作为 document 块返回。
//! Kiro 没有这个能力，原样转发只会得到一个没人执行的空调用，所以代理自己实现：
//! 抓取、转成纯文本，以 `server_tool_use` + `web_fetch_tool_result` 呈现给客户端，
//! 并以 `tool_result` 的形式回喂给模型。
//!
//! 抓取目标是模型给出的任意 URL，属于不可信输入，因此：
//! - 只允许 http / https；
//! - 目标主机解析后落在回环、私网、链路本地、ULA 或云元数据网段一律拒绝；
//! - 重定向手动跟随，每一跳重新校验；
//! - 响应体与正文都有上限，避免被超大文件拖死。

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::time::Duration;

use serde_json::{Value, json};

use super::stream::CompletedToolUse;

/// 单次抓取最多读取的响应体字节数。
const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
/// 单张直链图片最多允许下载的字节数（20 MiB）。
const MAX_IMAGE_BYTES: usize = 20 * 1024 * 1024;
/// 回喂给模型 / 返回给客户端的正文上限（字符）。
const MAX_TEXT_CHARS: usize = 100_000;
/// 最多跟随的重定向次数。
const MAX_REDIRECTS: usize = 5;
const REQUEST_TIMEOUT_SECS: u64 = 30;
const USER_AGENT: &str = "kiro-rs-webfetch/1.0";

/// 是否是 Anthropic 原生的 web_fetch 工具（`web_fetch_20250910` 等）。
///
/// 与 web_search 一样按前缀匹配，后续版本号无需改代码。
pub(crate) fn is_native_web_fetch_tool(t: &super::types::Tool) -> bool {
    t.name == "web_fetch"
        && t.tool_type
            .as_deref()
            .is_some_and(|typ| typ.starts_with("web_fetch_"))
}

/// 单次请求中 `web_fetch` 工具的运行策略（来自请求 `tools` 列表里的配置项）。
#[derive(Debug, Clone, Default)]
pub(crate) struct WebFetchPolicy {
    pub max_uses: Option<usize>,
    pub allowed_domains: Option<Vec<String>>,
    pub blocked_domains: Option<Vec<String>>,
    pub citations_enabled: bool,
    pub max_content_tokens: Option<usize>,
}

impl WebFetchPolicy {
    pub(crate) fn from_tools(tools: Option<&[super::types::Tool]>) -> Self {
        let Some(tool) = tools.and_then(|ts| ts.iter().find(|t| is_native_web_fetch_tool(t)))
        else {
            return Self::default();
        };
        Self {
            max_uses: tool.max_uses.filter(|&n| n > 0).map(|n| n as usize),
            allowed_domains: tool.allowed_domains.clone(),
            blocked_domains: tool.blocked_domains.clone(),
            citations_enabled: tool.citations.as_ref().is_some_and(|c| c.enabled),
            max_content_tokens: tool
                .max_content_tokens
                .filter(|&n| n > 0)
                .map(|n| n as usize),
        }
    }

    fn max_text_chars(&self) -> usize {
        match self.max_content_tokens {
            Some(tokens) => tokens.saturating_mul(4).clamp(256, MAX_TEXT_CHARS),
            None => MAX_TEXT_CHARS,
        }
    }
}

/// 将域名黑白名单说明补充进发给上游模型的 `web_fetch` 描述。
pub(crate) fn enrich_web_fetch_description(
    tool: &super::types::Tool,
    mut base: String,
) -> String {
    if let Some(allowed) = tool.allowed_domains.as_ref() {
        let list: Vec<&str> = allowed
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            base.push_str(&format!(
                " Only URLs on these domains (and their subdomains) may be fetched: {}.",
                list.join(", ")
            ));
        }
    }
    if let Some(blocked) = tool.blocked_domains.as_ref() {
        let list: Vec<&str> = blocked
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            base.push_str(&format!(
                " URLs on these domains (and their subdomains) are blocked: {}.",
                list.join(", ")
            ));
        }
    }
    base
}

/// 抓取结果。失败不抛错——一个抓不到的页面不该让整个请求失败。
#[derive(Debug, Clone)]
pub(crate) enum FetchOutcome {
    Fetched {
        url: String,
        media_type: String,
        text: String,
        truncated: bool,
        citations_enabled: bool,
    },
    Failed {
        url: String,
        error_code: &'static str,
    },
}

impl FetchOutcome {
    /// 回喂给模型的 `tool_result` 文本。
    pub(crate) fn model_content(&self) -> String {
        match self {
            Self::Fetched {
                url,
                media_type,
                text,
                truncated,
                ..
            } => {
                let mut out = format!("Contents of {url} ({media_type}):\n\n{text}");
                if *truncated {
                    out.push_str(
                        "\n\n[content truncated: the page is longer than the fetch limit]",
                    );
                }
                out
            }
            Self::Failed { url, error_code } => {
                if *error_code == "max_uses_exceeded" {
                    format!(
                        "Web fetch limit reached ({error_code}); {url} was not fetched. \
                         Do not call web_fetch again; answer with the information you already have."
                    )
                } else {
                    format!(
                        "Web fetch for {url} failed ({error_code}). \
                         Continue without it and tell the user the page could not be fetched."
                    )
                }
            }
        }
    }

    /// 呈现给客户端的 `web_fetch_tool_result.content`（对齐官方 `WebFetchResultBlock` / `WebFetchToolResultErrorBlock`）。
    pub(crate) fn client_block(&self) -> Value {
        match self {
            Self::Fetched {
                url,
                media_type,
                text,
                truncated,
                citations_enabled,
            } => json!({
                "type": "web_fetch_result",
                "url": url,
                "retrieved_at": chrono::Utc::now().to_rfc3339(),
                "content": {
                    "type": "document",
                    "source": { "type": "text", "media_type": "text/plain", "data": text },
                    "title": null,
                    "citations": { "enabled": citations_enabled },
                    "truncated": truncated,
                    "media_type": media_type
                }
            }),
            Self::Failed { error_code, .. } => json!({
                "type": "web_fetch_tool_result_error",
                "error_code": error_code
            }),
        }
    }

    pub(crate) fn is_error(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }
}

/// 从工具调用里取 URL。
pub(crate) fn tool_url(tu: &CompletedToolUse) -> Option<String> {
    tu.input
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// 按默认策略执行一次抓取（供无附加策略场景与单测使用）。
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn fetch(tool_use: &CompletedToolUse) -> FetchOutcome {
    fetch_with_policy(tool_use, &WebFetchPolicy::default()).await
}

/// 按给定 [`WebFetchPolicy`] 执行一次抓取。
pub(crate) async fn fetch_with_policy(
    tool_use: &CompletedToolUse,
    policy: &WebFetchPolicy,
) -> FetchOutcome {
    let Some(raw_url) = tool_url(tool_use) else {
        tracing::warn!(tool_use_id = %tool_use.id, "web_fetch input has no url");
        return FetchOutcome::Failed {
            url: String::new(),
            error_code: "invalid_tool_input",
        };
    };

    match fetch_text(&raw_url, policy).await {
        Ok((url, media_type, text, truncated)) => FetchOutcome::Fetched {
            url,
            media_type,
            text,
            truncated,
            citations_enabled: policy.citations_enabled,
        },
        Err(code) => {
            tracing::warn!(url = %raw_url, error_code = code, "web_fetch failed");
            FetchOutcome::Failed {
                url: raw_url,
                error_code: code,
            }
        }
    }
}

async fn fetch_text(
    raw_url: &str,
    policy: &WebFetchPolicy,
) -> Result<(String, String, String, bool), &'static str> {
    if raw_url.len() > 8192 {
        return Err("url_too_long");
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        // 重定向自己跟随：每一跳都要重新做域名策略与内网校验。
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "unavailable")?;

    let mut current = normalize_url(raw_url)?;

    let mut hops = 0usize;
    let response = loop {
        if !super::websearch::is_url_allowed_by_domain_policy(
            &current,
            policy.allowed_domains.as_deref(),
            policy.blocked_domains.as_deref(),
        ) {
            return Err("url_not_allowed");
        }
        let target = parse_and_check(&current)?;
        let response = client
            .get(target.clone())
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .send()
            .await
            .map_err(|_| "url_not_accessible")?;

        if !response.status().is_redirection() {
            break (target, response);
        }
        if hops >= MAX_REDIRECTS {
            return Err("url_not_accessible");
        }
        hops += 1;
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or("url_not_accessible")?;
        current = target
            .join(location)
            .map_err(|_| "url_not_accessible")?
            .to_string();
    };
    let (final_url, response) = response;

    if !response.status().is_success() {
        return Err("url_not_accessible");
    }

    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("text/html")
        .to_ascii_lowercase();
    let is_pdf = content_type.contains("pdf");
    let is_text = content_type.starts_with("text/")
        || content_type.contains("json")
        || content_type.contains("xml")
        || content_type.contains("javascript");
    if !is_text && !is_pdf {
        return Err("unsupported_content_type");
    }

    let mut body = Vec::new();
    let mut response = response;
    while let Some(chunk) = response.chunk().await.map_err(|_| "url_not_accessible")? {
        body.extend_from_slice(&chunk);
        if body.len() >= MAX_BODY_BYTES {
            break;
        }
    }
    let truncated_by_size = body.len() >= MAX_BODY_BYTES;
    body.truncate(MAX_BODY_BYTES);

    let text = if is_pdf {
        super::pdf_text::extract_pdf_text(&body).ok_or("unavailable")?
    } else if content_type.contains("html") {
        html_to_text(&String::from_utf8_lossy(&body))
    } else {
        String::from_utf8_lossy(&body).into_owned()
    };

    let (text, truncated_by_chars) = truncate_chars(text, policy.max_text_chars());
    Ok((
        final_url.to_string(),
        content_type,
        text,
        truncated_by_size || truncated_by_chars,
    ))
}

fn normalize_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Ok(trimmed.to_string());
    }
    if trimmed.contains("://") {
        return Err("url_not_accessible");
    }
    // 没写协议的按 https 处理
    Ok(format!("https://{trimmed}"))
}

/// 解析并校验目标：只允许 http/https，且解析结果不得落在内网。
fn parse_and_check(url: &str) -> Result<reqwest::Url, &'static str> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "url_not_accessible")?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err("url_not_accessible"),
    }
    let host = parsed.host_str().ok_or("url_not_accessible")?;

    // IP 字面量直接判定；域名解析后逐个判定（避免 DNS 指向内网）。
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_blocked_ip(ip) {
            Err("url_not_accessible")
        } else {
            Ok(parsed)
        };
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    let mut resolved = false;
    for addr in (host, port)
        .to_socket_addrs()
        .map_err(|_| "url_not_accessible")?
    {
        resolved = true;
        if is_blocked_ip(addr.ip()) {
            return Err("url_not_accessible");
        }
    }
    if !resolved {
        return Err("url_not_accessible");
    }
    Ok(parsed)
}

/// 回环、私网、链路本地、ULA、云元数据网段一律拒绝。
fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_v4(mapped);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 链路本地
        }
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_documentation()
        || a == 0
        // 100.64.0.0/10：运营商级 NAT，常被用作内网跳板
        || (a == 100 && (64..128).contains(&b))
}

/// 极简 HTML 转文本：去掉脚本 / 样式 / 注释与标签，压缩空白，还原常见实体。
fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut index = 0usize;

    while index < html.len() {
        let rest = &html[index..];

        if rest.starts_with('<') {
            let head = rest.get(..16).unwrap_or(rest).to_ascii_lowercase();
            // 整段跳过的内容：脚本、样式、注释
            let skip_to = ["<script", "<style", "<noscript", "<!--"]
                .iter()
                .find(|tag| head.starts_with(*tag))
                .map(|tag| match *tag {
                    "<script" => "</script",
                    "<style" => "</style",
                    "<noscript" => "</noscript",
                    _ => "-->",
                });
            if let Some(closing) = skip_to {
                let consumed = rest
                    .to_ascii_lowercase()
                    .find(closing)
                    .map(|pos| pos + closing.len())
                    .unwrap_or(rest.len());
                index += consumed;
                out.push(' ');
                continue;
            }

            let block = head.as_str();
            let is_block = [
                "<br", "<p", "<div", "<li", "<tr", "<h1", "<h2", "<h3", "<h4", "<h5", "<h6",
                "</p", "</div", "</li", "</tr", "</h1", "</h2", "</h3", "</h4", "</h5", "</h6",
            ]
            .iter()
            .any(|tag| block.starts_with(tag));
            index += rest.find('>').map(|pos| pos + 1).unwrap_or(rest.len());
            out.push(if is_block { '\n' } else { ' ' });
            continue;
        }

        // 实体
        if rest.starts_with('&')
            && let Some(end) = rest.find(';').filter(|pos| *pos <= 10)
            && let Some(ch) = decode_entity(&rest[1..end])
        {
            out.push(ch);
            index += end + 1;
            continue;
        }

        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        index += ch.len_utf8();
    }

    collapse_whitespace(&out)
}

fn decode_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" | "#39" => Some('\''),
        "nbsp" => Some(' '),
        other => other
            .strip_prefix('#')
            .and_then(|num| match num.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => num.parse::<u32>().ok(),
            })
            .and_then(char::from_u32),
    }
}

fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank_lines = 0;
    for line in text.lines() {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            blank_lines += 1;
            if blank_lines > 1 {
                continue;
            }
        } else {
            blank_lines = 0;
        }
        out.push_str(&line);
        out.push('\n');
    }
    out.trim().to_string()
}

fn truncate_chars(text: String, limit: usize) -> (String, bool) {
    if text.chars().count() <= limit {
        return (text, false);
    }
    (text.chars().take(limit).collect(), true)
}

fn detect_supported_image_media_type(bytes: &[u8], content_type_hdr: Option<&str>) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    let ct = content_type_hdr?
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match ct.as_str() {
        "image/jpeg" | "image/jpg" => Some("image/jpeg"),
        "image/png" => Some("image/png"),
        "image/gif" => Some("image/gif"),
        "image/webp" => Some("image/webp"),
        _ => None,
    }
}

fn parse_and_check_image_url(url: &str, allow_loopback: bool) -> Result<reqwest::Url, String> {
    let parsed = reqwest::Url::parse(url.trim())
        .map_err(|_| "Invalid image URL: must be a valid http or https URL".to_string())?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err("Invalid image URL: scheme must be http or https".to_string());
        }
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Invalid image URL: missing host".to_string())?;

    let is_disallowed = |ip: IpAddr| {
        if allow_loopback && ip.is_loopback() {
            false
        } else {
            is_blocked_ip(ip)
        }
    };

    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_disallowed(ip) {
            Err("Unable to download image from URL: target address is not allowed".to_string())
        } else {
            Ok(parsed)
        };
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    let mut resolved = false;
    for addr in (host, port)
        .to_socket_addrs()
        .map_err(|_| "Unable to download image from URL: DNS resolution failed".to_string())?
    {
        resolved = true;
        if is_disallowed(addr.ip()) {
            return Err(
                "Unable to download image from URL: target address is not allowed".to_string(),
            );
        }
    }
    if !resolved {
        return Err("Unable to download image from URL: DNS resolution failed".to_string());
    }
    Ok(parsed)
}

async fn fetch_image_as_base64_with_policy(
    raw_url: &str,
    allow_loopback: bool,
) -> Result<(String, String), String> {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("image.source.url must not be empty".to_string());
    }
    if trimmed.len() > 8192 {
        return Err("image.source.url exceeds maximum length".to_string());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "Unable to initialize HTTP client for image download".to_string())?;

    let mut current = trimmed.to_string();
    let mut hops = 0usize;
    let mut response = loop {
        let target = parse_and_check_image_url(&current, allow_loopback)?;
        let resp = client
            .get(target.clone())
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .send()
            .await
            .map_err(|_| "Unable to download image from URL".to_string())?;
        if !resp.status().is_redirection() {
            break resp;
        }
        if hops >= MAX_REDIRECTS {
            return Err("Unable to download image from URL: too many redirects".to_string());
        }
        hops += 1;
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| "Unable to download image from URL: invalid redirect".to_string())?;
        current = target
            .join(location)
            .map_err(|_| "Unable to download image from URL: invalid redirect".to_string())?
            .to_string();
    };

    if !response.status().is_success() {
        return Err(format!(
            "Unable to download image from URL: upstream returned HTTP {}",
            response.status().as_u16()
        ));
    }

    let content_type_hdr = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Unable to read image body from URL".to_string())?
    {
        if body.len().saturating_add(chunk.len()) > MAX_IMAGE_BYTES {
            return Err("Image at URL exceeds maximum allowed size (20 MB)".to_string());
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err("Unable to download image from URL: response body is empty".to_string());
    }

    let media_type = detect_supported_image_media_type(&body, content_type_hdr.as_deref())
        .ok_or_else(|| {
            "Unsupported image format at URL: only image/jpeg, image/png, image/gif, and image/webp are supported".to_string()
        })?;

    Ok((media_type.to_string(), STANDARD.encode(&body)))
}

async fn resolve_url_image_block(
    block: &mut Value,
    allow_loopback: bool,
) -> Result<(), super::types::ErrorResponse> {
    if block.get("type").and_then(Value::as_str) != Some("image") {
        return Ok(());
    }
    let is_url_source = block
        .get("source")
        .and_then(|s| s.get("type"))
        .and_then(Value::as_str)
        == Some("url");
    if !is_url_source {
        return Ok(());
    }
    let raw_url = block
        .get("source")
        .and_then(|s| s.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let (media_type, data_b64) = fetch_image_as_base64_with_policy(&raw_url, allow_loopback)
        .await
        .map_err(|msg| super::types::ErrorResponse::new("invalid_request_error", msg))?;
    block["source"] = json!({
        "type": "base64",
        "media_type": media_type,
        "data": data_b64,
    });
    Ok(())
}

async fn resolve_url_images_with_policy(
    payload: &mut super::types::MessagesRequest,
    allow_loopback: bool,
) -> Result<(), super::types::ErrorResponse> {
    let has_any_url_image = payload.messages.iter().any(|msg| {
        msg.content.as_array().is_some_and(|blocks| {
            blocks.iter().any(|b| match b.get("type").and_then(Value::as_str) {
                Some("image") => b.pointer("/source/type").and_then(Value::as_str) == Some("url"),
                Some("tool_result") => b
                    .get("content")
                    .and_then(Value::as_array)
                    .is_some_and(|inner| {
                        inner.iter().any(|ib| {
                            ib.get("type").and_then(Value::as_str) == Some("image")
                                && ib.pointer("/source/type").and_then(Value::as_str) == Some("url")
                        })
                    }),
                _ => false,
            })
        })
    });
    if !has_any_url_image {
        return Ok(());
    }

    for msg in &mut payload.messages {
        let Some(blocks) = msg.content.as_array_mut() else {
            continue;
        };
        for block in blocks {
            match block.get("type").and_then(Value::as_str) {
                Some("image") => resolve_url_image_block(block, allow_loopback).await?,
                Some("tool_result") => {
                    if let Some(inner) = block.get_mut("content").and_then(Value::as_array_mut) {
                        for ib in inner {
                            resolve_url_image_block(ib, allow_loopback).await?;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// 扫描请求消息（含 `tool_result` 内嵌图片）中的 `image.source.type == "url"`，
/// 通过带 SSRF 防护的 HTTP 客户端拉取并原地改写为 `base64` 数据源。
pub(crate) async fn resolve_url_images_in_request(
    payload: &mut super::types::MessagesRequest,
) -> Result<(), super::types::ErrorResponse> {
    resolve_url_images_with_policy(payload, false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(input: Value) -> CompletedToolUse {
        CompletedToolUse {
            id: "toolu_1".to_string(),
            name: "web_fetch".to_string(),
            input,
        }
    }

    fn typed(name: &str, tool_type: Option<&str>) -> super::super::types::Tool {
        super::super::types::Tool {
            tool_type: tool_type.map(str::to_string),
            name: name.to_string(),
            description: String::new(),
            input_schema: Default::default(),
            max_uses: None,
            cache_control: None,
            ..Default::default()
        }
    }

    #[test]
    fn detects_only_typed_web_fetch() {
        assert!(is_native_web_fetch_tool(&typed(
            "web_fetch",
            Some("web_fetch_20250910")
        )));
        // 普通同名工具由客户端执行，不算原生工具
        assert!(!is_native_web_fetch_tool(&typed("web_fetch", None)));
        // web_search 不走这里
        assert!(!is_native_web_fetch_tool(&typed(
            "web_search",
            Some("web_search_20250305")
        )));
    }

    #[test]
    fn private_and_metadata_addresses_are_blocked() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(is_blocked_ip(ip.parse().unwrap()), "{ip} 应被拒绝");
        }
        for ip in ["93.184.216.34", "1.1.1.1", "2606:4700::1111"] {
            assert!(!is_blocked_ip(ip.parse().unwrap()), "{ip} 应被放行");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_is_checked_as_ipv4() {
        // ::ffff:127.0.0.1 等价于 127.0.0.1
        assert!(is_blocked_ip("::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn url_without_scheme_defaults_to_https() {
        assert_eq!(
            normalize_url("example.com/a").unwrap(),
            "https://example.com/a"
        );
        assert!(normalize_url("ftp://example.com").is_err());
        assert!(normalize_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn internal_hosts_are_rejected_before_any_request() {
        assert!(parse_and_check("http://127.0.0.1:8080/").is_err());
        assert!(parse_and_check("http://localhost/").is_err());
        assert!(parse_and_check("http://169.254.169.254/latest/meta-data/").is_err());
    }

    #[test]
    fn html_strips_scripts_styles_and_keeps_text() {
        let html = r#"<html><head><style>.a{color:red}</style>
            <script>var x = "</p>";</script></head>
            <body><h1>Title</h1><p>Hello&nbsp;<b>world</b> &amp; friends</p>
            <ul><li>one</li><li>two</li></ul></body></html>"#;
        let text = html_to_text(html);
        assert!(text.contains("Title"), "{text}");
        assert!(text.contains("Hello world & friends"), "{text}");
        assert!(text.contains("one"), "{text}");
        assert!(!text.contains("var x"), "{text}");
        assert!(!text.contains("color:red"), "{text}");
        assert!(!text.contains('<'), "{text}");
    }

    #[test]
    fn html_handles_multibyte_text_without_panicking() {
        let html = "<p>中文标题</p><p>段落内容，包含标点。</p>";
        let text = html_to_text(html);
        assert!(text.contains("中文标题"), "{text}");
        assert!(text.contains("段落内容"), "{text}");
    }

    #[test]
    fn fetched_outcome_shape_matches_contract() {
        let outcome = FetchOutcome::Fetched {
            url: "https://example.com".to_string(),
            media_type: "text/html".to_string(),
            text: "hello".to_string(),
            truncated: false,
            citations_enabled: true,
        };
        let block = outcome.client_block();
        assert_eq!(block["type"], "web_fetch_result");
        assert_eq!(block["content"]["type"], "document");
        assert_eq!(block["content"]["source"]["media_type"], "text/plain");
        assert_eq!(block["content"]["source"]["data"], "hello");
        assert_eq!(block["content"]["citations"]["enabled"], true);
        assert!(outcome.model_content().contains("https://example.com"));
        assert!(!outcome.is_error());
    }

    #[test]
    fn failed_outcome_carries_error_code() {
        let outcome = FetchOutcome::Failed {
            url: "https://example.com".to_string(),
            error_code: "url_not_accessible",
        };
        assert_eq!(outcome.client_block()["type"], "web_fetch_tool_result_error");
        assert_eq!(outcome.client_block()["error_code"], "url_not_accessible");
        assert!(outcome.model_content().contains("url_not_accessible"));
        assert!(outcome.is_error());
    }

    #[test]
    fn missing_url_is_invalid_input() {
        let outcome = futures::executor::block_on(fetch(&tool(json!({"prompt": "x"}))));
        assert!(matches!(
            outcome,
            FetchOutcome::Failed {
                error_code: "invalid_tool_input",
                ..
            }
        ));
    }

    #[test]
    fn domain_policy_blocks_disallowed_urls_before_network_io() {
        let allow_policy = WebFetchPolicy {
            allowed_domains: Some(vec!["docs.rs".to_string()]),
            ..Default::default()
        };
        let blocked = futures::executor::block_on(fetch_with_policy(
            &tool(json!({"url": "https://example.com/page"})),
            &allow_policy,
        ));
        assert!(matches!(
            blocked,
            FetchOutcome::Failed {
                error_code: "url_not_allowed",
                ..
            }
        ));
        assert_eq!(blocked.client_block()["type"], "web_fetch_tool_result_error");
        assert_eq!(blocked.client_block()["error_code"], "url_not_allowed");

        let deny_policy = WebFetchPolicy {
            blocked_domains: Some(vec!["evil.example.com".to_string()]),
            ..Default::default()
        };
        let sub_blocked = futures::executor::block_on(fetch_with_policy(
            &tool(json!({"url": "https://api.evil.example.com/data"})),
            &deny_policy,
        ));
        assert!(matches!(
            sub_blocked,
            FetchOutcome::Failed {
                error_code: "url_not_allowed",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn url_image_resolver_downloads_valid_png_and_blocks_ssrf() {
        use axum::{Router, http::header, routing::get};
        use base64::{Engine, engine::general_purpose::STANDARD};

        // 最小合法 1x1 PNG 魔数头 + 载荷
        let png_bytes: Vec<u8> = vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
        ];
        let served = png_bytes.clone();
        let app = Router::new().route(
            "/dot.bin",
            get(move || {
                let body = served.clone();
                async move {
                    // 故意返回 application/octet-stream，验证魔数识别生效
                    ([(header::CONTENT_TYPE, "application/octet-stream")], body)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let img_url = format!("http://{addr}/dot.bin");

        // 1. 生产默认策略：127.0.0.1 必须被 SSRF 守卫拦截并返回 invalid_request_error
        let mut blocked_req: super::super::types::MessagesRequest = serde_json::from_value(json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 64,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "url", "url": img_url.clone()}},
                    {"type": "text", "text": "describe"}
                ]
            }]
        }))
        .unwrap();
        let err = resolve_url_images_in_request(&mut blocked_req)
            .await
            .expect_err("loopback URL must be blocked by SSRF guard");
        assert_eq!(err.error.error_type, "invalid_request_error");

        // 2. 允许测试回环时：成功拉取并原地转换为 base64 image/png（含 tool_result 内嵌图片）
        let mut ok_req: super::super::types::MessagesRequest = serde_json::from_value(json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 64,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "url", "url": img_url.clone()}},
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_01",
                        "content": [
                            {"type": "image", "source": {"type": "url", "url": img_url}}
                        ]
                    }
                ]
            }]
        }))
        .unwrap();
        resolve_url_images_with_policy(&mut ok_req, true)
            .await
            .expect("valid PNG download should succeed");

        let expected_b64 = STANDARD.encode(&png_bytes);
        let blocks = ok_req.messages[0].content.as_array().unwrap();
        assert_eq!(blocks[0]["source"]["type"], "base64");
        assert_eq!(blocks[0]["source"]["media_type"], "image/png");
        assert_eq!(blocks[0]["source"]["data"], expected_b64);
        assert_eq!(blocks[1]["content"][0]["source"]["type"], "base64");
        assert_eq!(blocks[1]["content"][0]["source"]["media_type"], "image/png");
        assert_eq!(blocks[1]["content"][0]["source"]["data"], expected_b64);

        server.abort();
    }
}
