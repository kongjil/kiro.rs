//! 代理 IP 池管理
//!
//! 独立于凭据管理，存储为 proxy_pool.json
//!
//! 除增删改查外，还提供主动健康检查：周期性（或按需）通过每个代理请求一个
//! 轻量公网探测端点，记录连通性与延迟；连续探测失败达阈值的代理会被自动禁用。
//!
//! 健康检查覆盖两类条目：
//! - 手动登记的代理；
//! - 由 [`ProxyPoolManager::register_detected`] 自动登记的、凭据实际在用但未登记
//!   到池内的代理（含全局代理）。这类条目带 `autoDetected` 标记。
//!
//! 被自动禁用的条目仍会继续探测，恢复连通后自动重新启用；用户手动禁用的条目
//! 不参与探测，也不会被自动启用。

use crate::http_client::{ProxyConfig, build_client};
pub(crate) use crate::http_client::mask_proxy_url;
use crate::model::config::TlsBackend;
use futures::stream::{self, StreamExt};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// 健康检查探测端点：返回 204 No Content 的轻量公网地址，不依赖上游 Kiro。
const PROXY_HEALTH_CHECK_URL: &str = "https://www.gstatic.com/generate_204";
/// 单次探测超时（秒）
const PROXY_PROBE_TIMEOUT_SECS: u64 = 8;
/// 连续探测失败阈值：达到后自动禁用（与凭据的 MAX_FAILURES_PER_CREDENTIAL 对齐）
const MAX_PROXY_PROBE_FAILURES: u32 = 3;
/// 纯净度检查默认每 100 分钟执行一次。
pub const DEFAULT_QUALITY_INTERVAL_SECS: u64 = 6_000;
pub const DEFAULT_QUALITY_CONCURRENCY: usize = 10;
pub const DEFAULT_QUALITY_MIN_SCORE: u8 = 50;
const DEFAULT_IP_ECHO_URL: &str = "https://api.ipify.org?format=json";
const FALLBACK_IP_ECHO_URL: &str = "https://checkip.amazonaws.com";
const LEGACY_DEFAULT_QUALITY_URL: &str = "https://proxycheck.io/v2/{ip}?vpn=1&asn=1";
const DEFAULT_QUALITY_URL: &str = "https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1";
const FALLBACK_IP_API_URL: &str = "http://ip-api.com/json/{ip}?fields=status,message,countryCode,isp,org,as,asname,mobile,proxy,hosting,query";
const FALLBACK_IPWHOIS_URL: &str = "https://ipwho.is/{ip}";
/// 同一出口 IP 风控评分缓存有效期（6 小时），大幅节省外部纯净度 API 日配额。
const IP_SCORE_CACHE_TTL_SECS: i64 = 6 * 3600;
const IP_SCORE_CACHE_MAX_ENTRIES: usize = 4096;
/// 主纯净度接口配额耗尽后的直连冷却时间（1 小时）。
const PRIMARY_QUOTA_COOLDOWN: Duration = Duration::from_secs(3600);
const SID_PLACEHOLDER: &str = "{sid}";

/// 代理健康状态
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyHealth {
    /// 尚未探测
    #[default]
    Unknown,
    /// 最近一次探测成功
    Healthy,
    /// 最近一次探测失败
    Unhealthy,
}

/// 出口 IP 纯净度检查状态。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyQualityStatus {
    #[default]
    Unknown,
    Clean,
    Dirty,
    Error,
}

/// 持久化的代理条目
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEntry {
    pub id: u64,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 健康状态（健康检查结果）
    #[serde(default)]
    pub health: ProxyHealth,
    /// 最近一次成功探测的延迟（毫秒）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    /// 最近一次探测时间（RFC3339）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<String>,
    /// 连续探测失败计数（成功后清零）
    #[serde(default)]
    pub consecutive_failures: u32,
    /// 是否由健康检查自动禁用（区别于用户手动禁用）
    #[serde(default)]
    pub auto_disabled: bool,
    /// 经该代理访问公网后观测到的出口 IP。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_ip: Option<String>,
    /// 质量评分（0-100，越高越干净）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_score: Option<u8>,
    #[serde(default)]
    pub quality_status: ProxyQualityStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_quality_checked_at: Option<String>,
    /// 从代理 URL 推导出的可生成模板，例如 sid-{sid}。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_template: Option<String>,
    /// 是否由自动检测登记（凭据或全局配置在用、但此前未登记到池内）
    #[serde(default)]
    pub auto_detected: bool,
    #[serde(skip)]
    runtime_proxy: Option<ProxyConfig>,
}

fn default_true() -> bool {
    true
}

/// 纯净度插件配置，单独落盘以避免破坏主 config.json 的兼容性。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQualityConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_quality_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_quality_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_quality_min_score")]
    pub min_score: u8,
    /// 预检时至少保持的干净且出口 IP 唯一的备用数量。
    #[serde(default)]
    pub precheck_min_ips: usize,
    #[serde(default = "default_ip_echo_url")]
    pub ip_echo_url: String,
    #[serde(default = "default_quality_url")]
    pub quality_url: String,
    /// 可选的纯净度服务 API Key（如 proxycheck.io 免费 1,000 次/日密钥）；不在配置查询接口明文回显。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_api_key: Option<String>,
    #[serde(default = "default_true")]
    pub auto_assign: bool,
}

fn default_quality_interval() -> u64 { DEFAULT_QUALITY_INTERVAL_SECS }
fn default_quality_concurrency() -> usize { DEFAULT_QUALITY_CONCURRENCY }
fn default_quality_min_score() -> u8 { DEFAULT_QUALITY_MIN_SCORE }
fn default_ip_echo_url() -> String { DEFAULT_IP_ECHO_URL.to_string() }
fn default_quality_url() -> String { DEFAULT_QUALITY_URL.to_string() }

impl Default for ProxyQualityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: DEFAULT_QUALITY_INTERVAL_SECS,
            concurrency: DEFAULT_QUALITY_CONCURRENCY,
            min_score: DEFAULT_QUALITY_MIN_SCORE,
            precheck_min_ips: 0,
            ip_echo_url: default_ip_echo_url(),
            quality_url: default_quality_url(),
            quality_api_key: None,
            auto_assign: true,
        }
    }
}

impl ProxyQualityConfig {
    pub fn normalized(mut self) -> Self {
        self.interval_secs = self.interval_secs.clamp(60, 86_400);
        self.concurrency = self.concurrency.clamp(1, 64);
        self.min_score = self.min_score.min(100);
        self.precheck_min_ips = self.precheck_min_ips.min(100_000);
        self.ip_echo_url = self.ip_echo_url.trim().to_string();
        self.quality_url = self.quality_url.trim().to_string();
        if self.ip_echo_url.is_empty() { self.ip_echo_url = default_ip_echo_url(); }
        let (stripped_url, embedded_key) = extract_and_strip_api_key_from_url(&self.quality_url);
        self.quality_url = stripped_url;
        if self.quality_url.is_empty() || self.quality_url == LEGACY_DEFAULT_QUALITY_URL {
            self.quality_url = default_quality_url();
        }
        let explicit_key = self
            .quality_api_key
            .take()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        self.quality_api_key = explicit_key.or(embedded_key);
        self
    }

    pub fn masked_api_key(&self) -> Option<String> {
        self.quality_api_key.as_deref().map(mask_api_key)
    }
}

fn mask_api_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.is_empty() {
        String::new()
    } else if chars.len() <= 6 {
        "***".to_string()
    } else {
        let prefix: String = chars[..2].iter().collect();
        let suffix: String = chars[chars.len() - 2..].iter().collect();
        format!("{prefix}***{suffix}")
    }
}

/// 若用户在 `qualityUrl` 中直接粘贴了 `?key=xxx` / `&api_key=xxx`，自动提取到独立的
/// `quality_api_key` 字段并从 URL 模板剥离，避免 `GET /api/admin/proxy-quality` 明文回显密钥。
fn extract_and_strip_api_key_from_url(raw: &str) -> (String, Option<String>) {
    let Some((base, rest)) = raw.split_once('?') else {
        return (raw.to_string(), None);
    };
    let (query, fragment) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let mut kept = Vec::new();
    let mut extracted: Option<String> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=')
            && matches!(k.trim().to_ascii_lowercase().as_str(), "key" | "api_key" | "apikey")
        {
            let decoded = urlencoding::decode(v)
                .map(|cow| cow.into_owned())
                .unwrap_or_else(|_| v.to_string());
            let trimmed = decoded.trim().to_string();
            if !trimmed.is_empty() && extracted.is_none() {
                extracted = Some(trimmed);
            }
            continue;
        }
        kept.push(pair);
    }
    let mut rebuilt = base.to_string();
    if !kept.is_empty() {
        rebuilt.push('?');
        rebuilt.push_str(&kept.join("&"));
    }
    if let Some(frag) = fragment {
        rebuilt.push('#');
        rebuilt.push_str(frag);
    }
    (rebuilt, extracted)
}

fn validate_quality_endpoint_url(raw: &str, field: &str, require_ip_placeholder: bool) -> anyhow::Result<()> {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        anyhow::bail!("{} 不能包含空白或控制字符", field);
    }
    if require_ip_placeholder && !raw.contains("{ip}") {
        anyhow::bail!("{} 必须包含 {{ip}} 占位符", field);
    }
    let sample = raw.replace("{ip}", "1.1.1.1");
    let parsed = reqwest::Url::parse(&sample)
        .map_err(|e| anyhow::anyhow!("{} 不是有效的 URL: {}", field, e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("{} 仅支持 http/https 协议", field);
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("{} 缺少主机名", field);
    }
    Ok(())
}

/// 代理分配结果
pub enum GetUrlResult {
    /// 代理存在且已启用，返回 URL
    Ok(String),
    /// 代理不存在
    NotFound,
    /// 代理存在但已被禁用
    Disabled,
    NotShareable,
}

/// 一次全量健康检查的摘要
#[derive(Debug, Clone, Default)]
pub struct CheckSummary {
    /// 探测成功数
    pub healthy: usize,
    /// 探测失败数
    pub unhealthy: usize,
    /// 本轮新增的自动禁用数
    pub auto_disabled: usize,
    /// 本轮从自动禁用状态恢复启用的数量
    pub auto_recovered: usize,
}

/// 某个代理 URL 在池内的可用性判定
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAvailability {
    /// 已登记且可用（启用且最近一次探测未失败）
    Available,
    /// 已登记且仍启用，但最近探测出现偶发抖动（失败次数未达连续自动禁用阈值 `MAX_PROXY_PROBE_FAILURES`）。
    /// 不应据此立即把在线凭据切走换 IP，也不应把临时直连凭据恢复回该代理。
    Degraded,
    /// 已登记且确认不可用（手动禁用，或连续探测失败达阈值 / 纯净度判脏而自动禁用）
    Unavailable,
    /// 未登记，无判定依据
    Untracked,
}

/// 一次纯净度调度的统计结果。
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QualityRunSummary {
    pub checked: usize,
    pub clean: usize,
    pub dirty: usize,
    pub errors: usize,
    /// 第二阶段（已成功经代理拿到出口 IP，但外部纯净度 API 全部失败/限流）错误数。
    /// 用于区分「代理本身断连」与「外部纯净度服务故障」，防止风控接口故障时无休止生成 `{sid}` 候选。
    #[serde(skip)]
    pub stage2_errors: usize,
    pub disabled: usize,
    pub generated: usize,
}

/// 单个代理探测结果
enum ProbeResult {
    Ok { latency_ms: u32 },
    Err { error: String },
}

#[derive(Debug, Clone, Default)]
struct QualityResult {
    ip: Option<String>,
    score: Option<u8>,
    dirty: bool,
    reason: Option<String>,
}

enum InspectOutcome {
    Ok(QualityResult),
    Stage1Error(String),
    Stage2Error { ip: String, error: String },
}

#[derive(Debug, Clone)]
struct CachedIpQuality {
    checked_at_epoch: i64,
    cache_sig: String,
    score: Option<u8>,
    dirty: bool,
    reason: Option<String>,
}

#[derive(Debug, Default)]
struct QualityQuotaCooldown {
    /// 本机直连请求主源（如免 Key proxycheck.io 100 次/日）配额耗尽冷却截止时刻。
    direct_until: Option<Instant>,
    /// 主源全局冷却截止时刻（如绑定 API Key 后账号级 1,000 次/日配额耗尽）。
    global_until: Option<Instant>,
}

/// 一次探测回写后的状态迁移结果，用于摘要统计
#[derive(Debug, Clone, Copy, Default)]
struct ProbeOutcome {
    /// 本次探测判定为不可用
    unhealthy: bool,
    /// 本次新增自动禁用
    newly_disabled: bool,
    /// 本次从自动禁用状态恢复启用
    recovered: bool,
}

pub struct ProxyPoolManager {
    entries: Mutex<Vec<ProxyEntry>>,
    // 仅需原子自增，不需要与 entries 联锁；约定独立使用，无锁顺序问题
    next_id: AtomicU64,
    path: Option<PathBuf>,
    /// TLS 后端，构建探测用 HTTP client 时需要
    tls_backend: TlsBackend,
    /// 可生成的代理模板，独立于当前已通过检查的条目保存。
    templates: Mutex<Vec<String>>,
    templates_path: Option<PathBuf>,
    quality_config: Mutex<ProxyQualityConfig>,
    quality_config_path: Option<PathBuf>,
    /// 出口 IP 固有风控结果缓存（6 小时 TTL），跨轮与重启复用，避免重复消耗外部 API 配额。
    ip_score_cache: Mutex<HashMap<String, CachedIpQuality>>,
    /// 主纯净度接口配额耗尽冷却状态。
    quota_cooldown: Mutex<QualityQuotaCooldown>,
    #[cfg(test)]
    test_fallback_override: Mutex<Option<(String, String)>>,
    /// 串行化纯净度调度：一轮结束会删除旧链接，与另一轮并发会误删对方刚检出的链接。
    quality_run_lock: tokio::sync::Mutex<()>,
}

fn proxy_address(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => format!("{scheme}://{}", rest.rsplit('@').next().unwrap_or(rest)),
        None => url.to_string(),
    }
}

/// 校验代理 URL 的 scheme 是否合法
fn validate_proxy_url(url: &str) -> anyhow::Result<()> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| anyhow::anyhow!("代理 URL 格式无效: {}", mask_proxy_url(url)))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let valid_schemes = ["http", "https", "socks4", "socks4a", "socks5", "socks5h"];
    if !valid_schemes.contains(&scheme.as_str()) {
        anyhow::bail!(
            "代理 URL scheme 无效，支持: http/https/socks4/socks4a/socks5/socks5h（收到: {}）",
            mask_proxy_url(url)
        );
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("代理 URL 缺少主机: {}", mask_proxy_url(url));
    }
    if parsed.port().is_none() {
        anyhow::bail!("代理 URL 缺少端口号: {}", mask_proxy_url(url));
    }
    Ok(())
}

/// 把示例中的 `sid-XXXXXXXX` / `session-XXXXXXXX` / `sessid-XXXXXXXX` 变成可轮换模板；
/// 若输入本身已含 `{sid}` 占位符则原样保留；无会话标识的静态代理仍可手工使用，但不会被自动复制生成。
fn derive_template(url: &str) -> Option<String> {
    if url.contains(SID_PLACEHOLDER) {
        return Some(url.to_string());
    }
    let bytes = url.as_bytes();
    for marker in [&b"sid-"[..], &b"session-"[..], &b"sessid-"[..]] {
        let Some(start) = bytes
            .windows(marker.len())
            .position(|w| w.eq_ignore_ascii_case(marker))
        else {
            continue;
        };
        let value_start = start + marker.len();
        let value_end = bytes[value_start..]
            .iter()
            .position(|b| !b.is_ascii_alphanumeric())
            .map(|offset| value_start + offset)
            .unwrap_or(bytes.len());
        if value_end.saturating_sub(value_start) < 4 {
            continue;
        }
        let mut out = String::with_capacity(url.len());
        out.push_str(&url[..value_start]);
        out.push_str(SID_PLACEHOLDER);
        out.push_str(&url[value_end..]);
        return Some(out);
    }
    None
}

fn generate_from_template(template: &str) -> String {
    let sid: String = (0..8).map(|_| {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        ALPHABET[fastrand::usize(..ALPHABET.len())] as char
    }).collect();
    template.replace(SID_PLACEHOLDER, &sid)
}

impl ProxyPoolManager {
    pub fn new(path: Option<PathBuf>, tls_backend: TlsBackend) -> Self {
        let entries = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<Vec<ProxyEntry>>(&s).ok())
            .unwrap_or_default();

        let templates_path = path.as_ref().map(|p| p.with_file_name("proxy_templates.json"));
        let mut templates = templates_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default();
        for entry in entries.iter().filter(|entry| !entry.auto_detected) {
            if let Some(template) = entry.source_template.clone().or_else(|| derive_template(&entry.url)) {
                if !templates.iter().any(|existing| existing == &template) {
                    templates.push(template);
                }
            }
        }
        let quality_config_path = path.as_ref().map(|p| p.with_file_name("proxy_quality.json"));
        let quality_config = quality_config_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<ProxyQualityConfig>(&s).ok())
            .unwrap_or_default()
            .normalized();

        let next_id = entries.iter().map(|e| e.id).max().unwrap_or(0) + 1;
        let ip_score_cache = hydrate_ip_score_cache(&entries, &quality_config);

        Self {
            entries: Mutex::new(entries),
            next_id: AtomicU64::new(next_id),
            path,
            tls_backend,
            templates: Mutex::new(templates),
            templates_path,
            quality_config: Mutex::new(quality_config),
            quality_config_path,
            ip_score_cache: Mutex::new(ip_score_cache),
            quota_cooldown: Mutex::new(QualityQuotaCooldown::default()),
            #[cfg(test)]
            test_fallback_override: Mutex::new(None),
            quality_run_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn list(&self) -> Vec<ProxyEntry> {
        self.entries.lock().clone()
    }

    pub fn add(&self, url: String, label: Option<String>) -> anyhow::Result<ProxyEntry> {
        let url = url.trim().to_string();
        if url.is_empty() {
            anyhow::bail!("代理 URL 不能为空");
        }
        validate_proxy_url(&url)?;

        let mut entries = self.entries.lock();

        if entries.iter().any(|e| e.url == url) {
            anyhow::bail!("代理 URL 已存在: {}", mask_proxy_url(&url));
        }

        let source_template = derive_template(&url);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = ProxyEntry {
            id,
            url,
            label,
            enabled: true,
            health: ProxyHealth::Unknown,
            latency_ms: None,
            last_checked_at: None,
            consecutive_failures: 0,
            auto_disabled: false,
            observed_ip: None,
            quality_score: None,
            quality_status: ProxyQualityStatus::Unknown,
            quality_reason: None,
            last_quality_checked_at: None,
            source_template,
            auto_detected: false,
            runtime_proxy: None,
        };
        let template = entry.source_template.clone();
        entries.push(entry.clone());
        drop(entries);

        self.remember_template(template);
        self.persist()?;
        Ok(entry)
    }

    /// 批量添加：在单次加锁内完成所有插入，最后统一持久化一次
    pub fn batch_add(&self, urls: Vec<String>) -> (Vec<ProxyEntry>, Vec<String>) {
        let mut added = vec![];
        let mut errors = vec![];
        let mut templates_added = false;

        let mut entries = self.entries.lock();
        for url in urls {
            let url = url.trim().to_string();
            if url.is_empty() || url.starts_with('#') {
                continue;
            }
            if let Err(e) = validate_proxy_url(&url) {
                errors.push(e.to_string());
                continue;
            }
            if entries.iter().any(|e| e.url == url) {
                errors.push(format!("代理 URL 已存在: {}", mask_proxy_url(&url)));
                continue;
            }
            let source_template = derive_template(&url);
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let entry = ProxyEntry {
                id,
                url,
                label: None,
                enabled: true,
                health: ProxyHealth::Unknown,
                latency_ms: None,
                last_checked_at: None,
                consecutive_failures: 0,
                auto_disabled: false,
                observed_ip: None,
                quality_score: None,
                quality_status: ProxyQualityStatus::Unknown,
                quality_reason: None,
                last_quality_checked_at: None,
                source_template,
                auto_detected: false,
                runtime_proxy: None,
            };
            if let Some(template) = entry.source_template.clone() {
                let mut templates = self.templates.lock();
                if !templates.iter().any(|existing| existing == &template) {
                    templates.push(template);
                    templates_added = true;
                }
            }
            entries.push(entry.clone());
            added.push(entry);
        }
        drop(entries);

        if templates_added {
            if let Err(e) = self.persist_templates() {
                tracing::warn!("批量添加代理后保存生成模板失败: {}", e);
            }
        }
        if !added.is_empty() {
            if let Err(e) = self.persist() {
                tracing::warn!("批量添加代理后持久化失败: {}", e);
            }
        }

        (added, errors)
    }

    pub fn delete(&self, id: u64) -> anyhow::Result<()> {
        let mut entries = self.entries.lock();
        let deleted_template = entries
            .iter()
            .find(|e| e.id == id && !e.auto_detected)
            .and_then(|e| e.source_template.clone().or_else(|| derive_template(&e.url)));
        let len_before = entries.len();
        entries.retain(|e| e.id != id);
        if entries.len() == len_before {
            anyhow::bail!("代理不存在: {}", id);
        }
        let still_referenced = deleted_template.as_ref().is_some_and(|tpl| {
            entries.iter().any(|e| {
                !e.auto_detected
                    && e.source_template
                        .clone()
                        .or_else(|| derive_template(&e.url))
                        .as_deref()
                        == Some(tpl.as_str())
            })
        });
        drop(entries);
        if let Some(tpl) = deleted_template
            && !still_referenced
        {
            let removed_tpl = {
                let mut templates = self.templates.lock();
                let before = templates.len();
                templates.retain(|existing| existing != &tpl);
                templates.len() != before
            };
            if removed_tpl && let Err(e) = self.persist_templates() {
                tracing::warn!("删除代理后清理生成模板落盘失败: {}", e);
            }
        }
        self.persist()?;
        Ok(())
    }

    /// 设置代理启用/禁用状态
    ///
    /// 用户手动启用时清除「健康检查自动禁用」标记与连续失败计数，
    /// 若此前处于纯净度判脏/检查错误状态也重置为 `Unknown`，让该代理重新参与探测与分配。
    pub fn set_enabled(&self, id: u64, enabled: bool) -> anyhow::Result<()> {
        let mut entries = self.entries.lock();
        let entry = entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| anyhow::anyhow!("代理不存在: {}", id))?;
        entry.enabled = enabled;
        entry.auto_disabled = false;
        if enabled {
            entry.consecutive_failures = 0;
            if matches!(
                entry.quality_status,
                ProxyQualityStatus::Dirty | ProxyQualityStatus::Error
            ) {
                entry.quality_status = ProxyQualityStatus::Unknown;
                entry.quality_reason = None;
            }
        }
        drop(entries);
        self.persist()?;
        Ok(())
    }

    /// 获取代理 URL，区分"不存在"和"已禁用"两种情况
    pub fn get_url(&self, id: u64) -> GetUrlResult {
        match self.entries.lock().iter().find(|e| e.id == id) {
            None => GetUrlResult::NotFound,
            Some(e) if !e.enabled => GetUrlResult::Disabled,
            Some(e) if e.auto_detected && e.runtime_proxy.as_ref().is_none_or(|proxy| {
                proxy.username.is_some() || proxy.password.is_some() || proxy_address(&proxy.url) != proxy.url
            }) => GetUrlResult::NotShareable,
            Some(e) => GetUrlResult::Ok(e.url.clone()),
        }
    }

    /// 自动登记条目能否作为普通池代理分配给其他凭据：已探测健康、且运行时代理
    /// 不带独立认证（URL 即完整地址），否则把它的 URL 分给别人会丢失认证信息。
    fn detected_entry_shareable(entry: &ProxyEntry) -> bool {
        entry.health == ProxyHealth::Healthy
            && entry.runtime_proxy.as_ref().is_some_and(|proxy| {
                proxy.username.is_none()
                    && proxy.password.is_none()
                    && proxy_address(&proxy.url) == proxy.url
            })
    }

    /// 获取所有「可用于分配」的代理 URL：已启用且非 Unhealthy。
    ///
    /// 开启纯净度检查时优先只返回 `Clean` 代理；仅当全池无任何 `Clean` 代理且存在连通健康但
    /// 外部纯净度接口报错（`Error`）的代理时，才将这类健康非脏代理作为降级兜底，防止第三方风控
    /// 服务全部故障时凭据故障转移无代理可换而掉回直连。
    pub fn assignable_urls(&self) -> Vec<String> {
        let quality_enabled = self.quality_config.lock().enabled;
        let entries = self.entries.lock();
        let primary: Vec<String> = entries
            .iter()
            .filter(|e| {
                e.enabled
                    && e.health != ProxyHealth::Unhealthy
                    && (!quality_enabled || e.quality_status == ProxyQualityStatus::Clean)
                    && (!e.auto_detected || Self::detected_entry_shareable(e))
            })
            .map(|e| e.url.clone())
            .collect();
        if !primary.is_empty() || !quality_enabled {
            return primary;
        }
        entries
            .iter()
            .filter(|e| {
                e.enabled
                    && e.health == ProxyHealth::Healthy
                    && e.quality_status == ProxyQualityStatus::Error
                    && (!e.auto_detected || Self::detected_entry_shareable(e))
            })
            .map(|e| e.url.clone())
            .collect()
    }

    /// 判定指定 URL 在池内的可用性。
    ///
    /// 未登记的 URL 返回 [`ProxyAvailability::Untracked`]：没有探测记录时不做任何
    /// 推断，调用方不应据此轮换凭据。
    #[cfg(test)]
    pub fn availability(&self, url: &str) -> ProxyAvailability {
        match self.entries.lock().iter().find(|e| e.url == url) {
            None => ProxyAvailability::Untracked,
            Some(e) if !e.enabled => ProxyAvailability::Unavailable,
            Some(e) if e.health == ProxyHealth::Unhealthy => ProxyAvailability::Degraded,
            Some(_) => ProxyAvailability::Available,
        }
    }

    pub fn availability_for_proxy(&self, proxy: &ProxyConfig) -> ProxyAvailability {
        match self.entries.lock().iter().find(|entry| {
            if entry.auto_detected {
                entry.runtime_proxy.as_ref() == Some(proxy)
            } else {
                entry.url == proxy.url && proxy.username.is_none() && proxy.password.is_none()
            }
        }) {
            None => ProxyAvailability::Untracked,
            Some(entry) if !entry.enabled => ProxyAvailability::Unavailable,
            Some(entry) if entry.auto_detected && entry.health == ProxyHealth::Unknown => {
                ProxyAvailability::Untracked
            }
            Some(entry) if entry.health == ProxyHealth::Unhealthy => ProxyAvailability::Degraded,
            Some(_) => ProxyAvailability::Available,
        }
    }

    /// 把「实际在用但未登记」的代理 URL 自动登记进池，纳入后续健康检查。
    ///
    /// 已登记的 URL 原样保留（不改动其 enabled / health 等状态）；非法 URL 跳过。
    /// 返回本次新登记的条目数。
    pub fn register_detected(&self, proxies: &[ProxyConfig]) -> usize {
        let mut added = 0usize;
        {
            let mut entries = self.entries.lock();
            for proxy in proxies {
                let url = proxy.url.trim();
                if url.is_empty() || validate_proxy_url(url).is_err() {
                    continue;
                }
                if entries.iter().any(|entry| {
                    if entry.auto_detected {
                        entry.runtime_proxy.as_ref() == Some(proxy)
                    } else {
                        entry.url == url && proxy.username.is_none() && proxy.password.is_none()
                    }
                }) {
                    continue;
                }
                let address = proxy_address(url);
                if let Some(entry) = entries.iter_mut().find(|entry| entry.auto_detected && entry.url == address && entry.runtime_proxy.is_none()) {
                    entry.runtime_proxy = Some(proxy.clone());
                    entry.health = ProxyHealth::Unknown;
                    entry.consecutive_failures = 0;
                    continue;
                }
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                entries.push(ProxyEntry {
                    id,
                    url: address,
                    label: None,
                    enabled: true,
                    health: ProxyHealth::Unknown,
                    latency_ms: None,
                    last_checked_at: None,
                    consecutive_failures: 0,
                    auto_disabled: false,
                    observed_ip: None,
                    quality_score: None,
                    quality_status: ProxyQualityStatus::Unknown,
                    quality_reason: None,
                    last_quality_checked_at: None,
                    // 自动登记条目只记录主机地址，不参与 sid 模板生成
                    source_template: None,
                    auto_detected: true,
                    runtime_proxy: Some(proxy.clone()),
                });
                added += 1;
                tracing::info!("检测到在用但未登记的代理，已自动登记进池: {}", mask_proxy_url(url));
            }
        }

        if added > 0
            && let Err(e) = self.persist()
        {
            tracing::warn!("自动登记代理后持久化失败: {}", e);
        }
        added
    }

    fn persist(&self) -> anyhow::Result<()> {
        let path = match &self.path {
            Some(p) => p,
            None => return Ok(()),
        };
        let entries = self.entries.lock();
        let json = serde_json::to_string_pretty(&*entries)?;
        crate::model::config::atomic_write_file(path, json.as_bytes())?;
        Ok(())
    }
}

// ============ 健康检查 ============

impl ProxyPoolManager {
    /// 探测单个代理 URL 的连通性与延迟。
    ///
    /// 通过该代理请求 `PROXY_HEALTH_CHECK_URL`，成功（HTTP 2xx/3xx）即视为连通，
    /// 返回往返延迟；任何网络错误或非预期状态码视为失败。
    async fn probe_one(&self, proxy: &ProxyConfig) -> ProbeResult {
        self.probe_with_url(proxy, PROXY_HEALTH_CHECK_URL).await
    }

    async fn probe_with_url(&self, proxy: &ProxyConfig, check_url: &str) -> ProbeResult {
        let client = match build_client(Some(proxy), PROXY_PROBE_TIMEOUT_SECS, self.tls_backend) {
            Ok(c) => c,
            Err(e) => {
                return ProbeResult::Err {
                    error: format!("构建探测 client 失败: {}", e),
                };
            }
        };

        let started = Instant::now();
        match client.get(check_url).send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() || status.is_redirection() {
                    ProbeResult::Ok {
                        latency_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
                    }
                } else {
                    ProbeResult::Err {
                        error: format!("探测端点返回非预期状态: {}", status),
                    }
                }
            }
            Err(e) => ProbeResult::Err {
                error: e.to_string(),
            },
        }
    }

    /// 将一次探测结果回写到指定条目，并按需触发自动禁用或自动恢复。
    fn apply_probe_result(entry: &mut ProxyEntry, result: &ProbeResult) -> ProbeOutcome {
        entry.last_checked_at = Some(chrono::Utc::now().to_rfc3339());
        match result {
            ProbeResult::Ok { latency_ms } => {
                entry.health = ProxyHealth::Healthy;
                entry.latency_ms = Some(*latency_ms);
                entry.consecutive_failures = 0;
                // 自动禁用的条目恢复连通后自动重新启用；手动禁用的条目保持禁用
                // 纯净度检查判脏而禁用的条目也带 auto_disabled，连通恢复不代表 IP 变干净，
                // 不在这里重新启用（交给下一轮纯净度检查 / 手动启用）。
                let recovered =
                    entry.auto_disabled && entry.quality_status != ProxyQualityStatus::Dirty;
                if recovered {
                    entry.enabled = true;
                    entry.auto_disabled = false;
                    tracing::info!("代理 #{} 探测恢复连通，已自动重新启用", entry.id);
                }
                ProbeOutcome {
                    unhealthy: false,
                    newly_disabled: false,
                    recovered,
                }
            }
            ProbeResult::Err { error } => {
                entry.health = ProxyHealth::Unhealthy;
                entry.latency_ms = None;
                entry.consecutive_failures += 1;
                tracing::warn!(
                    "代理 #{} 探测失败（{}/{}）: {}",
                    entry.id,
                    entry.consecutive_failures,
                    MAX_PROXY_PROBE_FAILURES,
                    error
                );
                let mut newly_disabled = false;
                if entry.consecutive_failures >= MAX_PROXY_PROBE_FAILURES && entry.enabled {
                    entry.enabled = false;
                    entry.auto_disabled = true;
                    newly_disabled = true;
                    tracing::error!(
                        "代理 #{} 连续探测失败 {} 次，已自动禁用",
                        entry.id,
                        entry.consecutive_failures
                    );
                }
                ProbeOutcome {
                    unhealthy: true,
                    newly_disabled,
                    recovered: false,
                }
            }
        }
    }

    /// 全量健康检查：并发探测所有「已启用」及「自动禁用」代理，回写结果并持久化一次。
    ///
    /// 自动禁用的条目一并探测，以便恢复连通后自动重新启用；用户手动禁用的条目跳过
    /// （手动重新启用会清零计数）。
    pub async fn check_all(&self) -> CheckSummary {
        self.check_all_for_url(PROXY_HEALTH_CHECK_URL).await
    }

    pub(crate) async fn check_all_for_url(&self, check_url: &str) -> CheckSummary {
        // 快照待探测的 (id, url)，避免长时间持锁
        let targets: Vec<(u64, ProxyConfig)> = self
            .entries
            .lock()
            .iter()
            .filter(|e| e.enabled || e.auto_disabled)
            .filter_map(|e| {
                let proxy = if e.auto_detected { e.runtime_proxy.clone()? } else { ProxyConfig::new(&e.url) };
                Some((e.id, proxy))
            })
            .collect();

        if targets.is_empty() {
            return CheckSummary::default();
        }

        let results: Vec<(u64, ProbeResult)> = stream::iter(targets)
            .map(|(id, proxy)| async move { (id, self.probe_with_url(&proxy, check_url).await) })
            .buffer_unordered(32)
            .collect()
            .await;

        let mut summary = CheckSummary::default();
        {
            let mut entries = self.entries.lock();
            for (id, result) in &results {
                if let Some(entry) = entries.iter_mut().find(|e| e.id == *id) {
                    let outcome = Self::apply_probe_result(entry, result);
                    if outcome.unhealthy {
                        summary.unhealthy += 1;
                    } else {
                        summary.healthy += 1;
                    }
                    if outcome.newly_disabled {
                        summary.auto_disabled += 1;
                    }
                    if outcome.recovered {
                        summary.auto_recovered += 1;
                    }
                }
            }
        }

        if let Err(e) = self.persist() {
            tracing::warn!("健康检查后持久化失败: {}", e);
        }
        summary
    }

    /// 单个代理即时探测（供 UI「测试」按钮调用），回写结果并持久化。
    pub async fn check_one(&self, id: u64) -> anyhow::Result<ProxyEntry> {
        let proxy = self
            .entries
            .lock()
            .iter()
            .find(|e| e.id == id)
            .and_then(|e| if e.auto_detected { e.runtime_proxy.clone() } else { Some(ProxyConfig::new(&e.url)) })
            .ok_or_else(|| anyhow::anyhow!("代理不存在: {}", id))?;

        let result = self.probe_one(&proxy).await;

        let entry = {
            let mut entries = self.entries.lock();
            let entry = entries
                .iter_mut()
                .find(|e| e.id == id)
                .ok_or_else(|| anyhow::anyhow!("代理不存在: {}", id))?;
            Self::apply_probe_result(entry, &result);
            entry.clone()
        };

        self.persist()?;
        Ok(entry)
    }

    fn remember_template(&self, template: Option<String>) {
        let Some(template) = template else { return };
        let mut templates = self.templates.lock();
        if templates.iter().any(|existing| existing == &template) { return; }
        templates.push(template);
        drop(templates);
        if let Err(e) = self.persist_templates() {
            tracing::warn!("保存代理生成模板失败: {}", e);
        }
    }

    fn persist_templates(&self) -> anyhow::Result<()> {
        let Some(path) = &self.templates_path else { return Ok(()) };
        let templates = self.templates.lock();
        let json = serde_json::to_string_pretty(&*templates)?;
        crate::model::config::atomic_write_file(path, json.as_bytes())?;
        Ok(())
    }

    pub fn quality_config(&self) -> ProxyQualityConfig {
        self.quality_config.lock().clone()
    }

    pub fn set_quality_config(&self, config: ProxyQualityConfig) -> anyhow::Result<ProxyQualityConfig> {
        let config = config.normalized();
        validate_quality_endpoint_url(&config.ip_echo_url, "ipEchoUrl", false)?;
        validate_quality_endpoint_url(&config.quality_url, "qualityUrl", true)?;
        let mut guard = self.quality_config.lock();
        let scoring_changed = guard.quality_url != config.quality_url
            || guard.quality_api_key != config.quality_api_key
            || guard.min_score != config.min_score;
        if let Some(path) = &self.quality_config_path {
            let json = serde_json::to_string_pretty(&config)?;
            crate::model::config::atomic_write_file(path, json.as_bytes())?;
        }
        *guard = config.clone();
        drop(guard);
        if scoring_changed {
            self.ip_score_cache.lock().clear();
            *self.quota_cooldown.lock() = QualityQuotaCooldown::default();
        }
        Ok(config)
    }

    fn lookup_cached_ip_quality(&self, ip: &str, cache_sig: &str) -> Option<QualityResult> {
        let now_epoch = chrono::Utc::now().timestamp();
        let guard = self.ip_score_cache.lock();
        let cached = guard.get(ip)?;
        if cached.cache_sig != cache_sig
            || now_epoch.saturating_sub(cached.checked_at_epoch) >= IP_SCORE_CACHE_TTL_SECS
        {
            return None;
        }
        Some(QualityResult {
            ip: Some(ip.to_string()),
            score: cached.score,
            dirty: cached.dirty,
            reason: cached.reason.clone(),
        })
    }

    fn store_cached_ip_quality(&self, ip: &str, cache_sig: String, parsed: &ParsedQuality) {
        let now_epoch = chrono::Utc::now().timestamp();
        let mut guard = self.ip_score_cache.lock();
        if guard.len() >= IP_SCORE_CACHE_MAX_ENTRIES && !guard.contains_key(ip) {
            guard.retain(|_, v| now_epoch.saturating_sub(v.checked_at_epoch) < IP_SCORE_CACHE_TTL_SECS);
            if guard.len() >= IP_SCORE_CACHE_MAX_ENTRIES
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.checked_at_epoch)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            ip.to_string(),
            CachedIpQuality {
                checked_at_epoch: now_epoch,
                cache_sig,
                score: parsed.score,
                dirty: parsed.dirty,
                reason: parsed.reason.clone(),
            },
        );
    }

    async fn fetch_exit_ip_via_proxy(
        via_proxy: &reqwest::Client,
        ip_echo_url: &str,
    ) -> anyhow::Result<String> {
        let primary_resp = via_proxy.get(ip_echo_url).send().await;
        let ip_body = match primary_resp {
            Ok(resp) if resp.status().is_success() => resp.text().await?,
            Ok(resp) if ip_echo_url == DEFAULT_IP_ECHO_URL => {
                let primary_status = resp.status();
                let fallback_resp = via_proxy
                    .get(FALLBACK_IP_ECHO_URL)
                    .send()
                    .await
                    .map_err(|_| anyhow::anyhow!("出口 IP 服务返回 {}", primary_status))?;
                if !fallback_resp.status().is_success() {
                    anyhow::bail!("出口 IP 服务返回 {}", primary_status);
                }
                fallback_resp.text().await?
            }
            Ok(resp) => anyhow::bail!("出口 IP 服务返回 {}", resp.status()),
            Err(primary_err) if ip_echo_url == DEFAULT_IP_ECHO_URL => {
                let fallback_resp = via_proxy
                    .get(FALLBACK_IP_ECHO_URL)
                    .send()
                    .await
                    .map_err(|_| anyhow::Error::from(primary_err))?;
                if !fallback_resp.status().is_success() {
                    anyhow::bail!("备用出口 IP 服务返回 {}", fallback_resp.status());
                }
                fallback_resp.text().await?
            }
            Err(err) => return Err(err.into()),
        };

        let raw_ip = extract_exit_ip_text(&ip_body)
            .ok_or_else(|| anyhow::anyhow!("出口 IP 服务响应中没有 ip 字段"))?;
        // 严格校验为合法 IPv4/IPv6，防止不可信代理返回恶意字符串注入 qualityUrl 触发 SSRF
        let parsed_ip: std::net::IpAddr = raw_ip
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("出口 IP 服务返回了非法 IP 地址"))?;
        Ok(parsed_ip.to_string())
    }

    async fn query_single_quality_endpoint(
        client: &reqwest::Client,
        url: &str,
        ip: &str,
        min_score: u8,
    ) -> Result<ParsedQuality, PurityApiError> {
        let response = client
            .get(url)
            .send()
            .await
            .map_err(|e| PurityApiError::Transport(sanitize_quality_error(&e.to_string())))?;
        let status = response.status();
        let status_code = status.as_u16();
        let text = response
            .text()
            .await
            .map_err(|e| PurityApiError::Transport(sanitize_quality_error(&e.to_string())))?;

        if !status.is_success() {
            // 部分风控服务在 402/403/429 时仍返回 JSON message，尝试提取明确原因
            if let Ok(body) = serde_json::from_str::<Value>(&text)
                && let Err(rejected @ PurityApiError::UpstreamRejected { .. }) =
                    parse_quality_payload(&body, ip, min_score)
            {
                return Err(rejected);
            }
            return Err(PurityApiError::HttpStatus {
                code: status_code,
                quota_exhausted: matches!(status_code, 402 | 403 | 429),
            });
        }

        let body: Value = serde_json::from_str(&text).map_err(|_| {
            PurityApiError::InvalidPayload("纯净度服务返回非 JSON 响应".to_string())
        })?;
        parse_quality_payload(&body, ip, min_score)
    }

    async fn query_dual_consensus_fallbacks(
        &self,
        direct: &reqwest::Client,
        ip: &str,
        min_score: u8,
    ) -> Result<ParsedQuality, PurityApiError> {
        #[cfg(test)]
        let (tpl_a, tpl_b) = self
            .test_fallback_override
            .lock()
            .clone()
            .unwrap_or_else(|| {
                (
                    FALLBACK_IP_API_URL.to_string(),
                    FALLBACK_IPWHOIS_URL.to_string(),
                )
            });
        #[cfg(not(test))]
        let (tpl_a, tpl_b) = (FALLBACK_IP_API_URL, FALLBACK_IPWHOIS_URL);

        let ip_api_url = tpl_a.replace("{ip}", ip);
        let ipwho_url = tpl_b.replace("{ip}", ip);
        let (r_ipapi, r_ipwho) = tokio::join!(
            Self::query_single_quality_endpoint(direct, &ip_api_url, ip, min_score),
            Self::query_single_quality_endpoint(direct, &ipwho_url, ip, min_score),
        );
        match (r_ipapi, r_ipwho) {
            (Ok(a), Ok(b)) => Ok(merge_parsed_qualities(a, b, min_score)),
            (Ok(a), Err(_)) => Ok(a),
            (Err(_), Ok(b)) => Ok(b),
            (Err(err_a), Err(_)) => Err(err_a),
        }
    }

    async fn inspect_quality(
        &self,
        proxy: &ProxyConfig,
        config: &ProxyQualityConfig,
        direct: &reqwest::Client,
    ) -> InspectOutcome {
        let via_proxy = match build_client(Some(proxy), PROXY_PROBE_TIMEOUT_SECS, self.tls_backend) {
            Ok(client) => client,
            Err(err) => return InspectOutcome::Stage1Error(sanitize_quality_error(&err.to_string())),
        };
        let ip = match Self::fetch_exit_ip_via_proxy(&via_proxy, &config.ip_echo_url).await {
            Ok(ip) => ip,
            Err(err) => return InspectOutcome::Stage1Error(sanitize_quality_error(&err.to_string())),
        };

        let cache_sig = quality_cache_signature(config);
        if let Some(cached) = self.lookup_cached_ip_quality(&ip, &cache_sig) {
            return InspectOutcome::Ok(cached);
        }

        let effective_primary_url = build_effective_quality_url(
            &config.quality_url,
            &ip,
            config.quality_api_key.as_deref(),
        );
        #[cfg(test)]
        let has_test_fallback = self.test_fallback_override.lock().is_some();
        #[cfg(not(test))]
        let has_test_fallback = false;
        let fallback_eligible =
            is_builtin_fallback_eligible(&config.quality_url) || has_test_fallback;
        let has_api_key = config
            .quality_api_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty())
            || url_contains_api_key_param(&config.quality_url);

        let now = Instant::now();
        let (skip_direct_primary, skip_all_primary) = if fallback_eligible {
            let cd = self.quota_cooldown.lock();
            (
                cd.direct_until.is_some_and(|until| now < until),
                cd.global_until.is_some_and(|until| now < until),
            )
        } else {
            (false, false)
        };

        let mut primary_err: Option<PurityApiError> = None;

        // 第 1 层：本机直连请求主纯净度接口（零代理流量损耗）
        if !skip_all_primary && !skip_direct_primary {
            match Self::query_single_quality_endpoint(
                direct,
                &effective_primary_url,
                &ip,
                config.min_score,
            )
            .await
            {
                Ok(parsed) => {
                    self.store_cached_ip_quality(&ip, cache_sig, &parsed);
                    return InspectOutcome::Ok(QualityResult {
                        ip: Some(ip),
                        score: parsed.score,
                        dirty: parsed.dirty,
                        reason: parsed.reason,
                    });
                }
                Err(err) => {
                    if fallback_eligible && err.is_quota_exhausted() {
                        let mut cd = self.quota_cooldown.lock();
                        let deadline = Instant::now() + PRIMARY_QUOTA_COOLDOWN;
                        if has_api_key {
                            let newly_cooled = cd.global_until.is_none_or(|u| Instant::now() >= u);
                            cd.global_until = Some(deadline);
                            drop(cd);
                            if newly_cooled {
                                tracing::warn!(
                                    "主纯净度接口 API Key 配额已耗尽或限流（{}），自动切换双源免 Key 备用接口（冷却 {}s）",
                                    err.display_reason(),
                                    PRIMARY_QUOTA_COOLDOWN.as_secs()
                                );
                            }
                        } else {
                            let newly_cooled = cd.direct_until.is_none_or(|u| Instant::now() >= u);
                            cd.direct_until = Some(deadline);
                            drop(cd);
                            if newly_cooled {
                                tracing::warn!(
                                    "主纯净度接口本机直连免 Key 配额已耗尽（{}），自动启用按代理出口 IP 分片查询与双源备用降级（直连冷却 {}s）",
                                    err.display_reason(),
                                    PRIMARY_QUOTA_COOLDOWN.as_secs()
                                );
                            }
                        }
                    }
                    primary_err = Some(err);
                }
            }
        }

        // 第 2 层：当使用免 Key proxycheck.io 且本机直连 100 次/日耗尽时，改走被测代理自身出口 IP 请求 proxycheck.io
        // （proxycheck.io 免 Key 额度按源 IP 独立计费 100 次/日，单次响应 < 1KB，可继续保留原生 0–100 risk 评分与完整标签）
        let try_via_proxy_primary = fallback_eligible
            && !has_api_key
            && !skip_all_primary
            && effective_primary_url.starts_with("https://")
            && (skip_direct_primary
                || primary_err
                    .as_ref()
                    .is_some_and(PurityApiError::is_quota_exhausted));
        if try_via_proxy_primary {
            match Self::query_single_quality_endpoint(
                &via_proxy,
                &effective_primary_url,
                &ip,
                config.min_score,
            )
            .await
            {
                Ok(parsed) => {
                    // 经由被测不可信代理自身的返回仅用于当前代理单次判定，不写入全局共享 IP 评分缓存以防伪造投毒
                    return InspectOutcome::Ok(QualityResult {
                        ip: Some(ip),
                        score: parsed.score,
                        dirty: parsed.dirty,
                        reason: parsed.reason,
                    });
                }
                Err(via_err) => {
                    if primary_err.is_none() {
                        primary_err = Some(via_err);
                    }
                }
            }
        }

        // 第 3 层：双源互补免 Key 备用风控源（ip-api.com 代理/VPN 黑名单 + ipwho.is RIR 机房托管 ASN 识别）
        if fallback_eligible {
            match self
                .query_dual_consensus_fallbacks(direct, &ip, config.min_score)
                .await
            {
                Ok(parsed) => {
                    self.store_cached_ip_quality(&ip, cache_sig, &parsed);
                    return InspectOutcome::Ok(QualityResult {
                        ip: Some(ip),
                        score: parsed.score,
                        dirty: parsed.dirty,
                        reason: parsed.reason,
                    });
                }
                Err(fb_err) => {
                    let err_msg = primary_err
                        .map(|p| format!("{}; fallback_failed: {}", p.display_reason(), fb_err.display_reason()))
                        .unwrap_or_else(|| fb_err.display_reason());
                    return InspectOutcome::Stage2Error { ip, error: err_msg };
                }
            }
        }

        let reason = primary_err
            .map(|e| e.display_reason())
            .unwrap_or_else(|| "纯净度检查未知错误".to_string());
        InspectOutcome::Stage2Error { ip, error: reason }
    }

    #[allow(dead_code)]
    pub async fn quality_check_urls(&self, only_urls: Option<&std::collections::HashSet<String>>) -> QualityRunSummary {
        let mut observed_ips = std::collections::HashSet::new();
        self.quality_check_urls_with_known_ips(only_urls, &mut observed_ips).await
    }

    /// 按需检查指定代理列表的纯净度，并共享跨阶段已观测到的干净出口 IP 集合以持续去重。
    pub async fn quality_check_urls_with_known_ips(
        &self,
        only_urls: Option<&std::collections::HashSet<String>>,
        observed_ips: &mut std::collections::HashSet<String>,
    ) -> QualityRunSummary {
        self.quality_check_urls_with_priority_ips(only_urls, None, observed_ips)
            .await
    }

    /// 按需检查指定代理列表的纯净度；`priority_urls`（当前启用凭据正在使用的代理）在同出口 IP 去重时优先保留。
    pub async fn quality_check_urls_with_priority_ips(
        &self,
        only_urls: Option<&std::collections::HashSet<String>>,
        priority_urls: Option<&std::collections::HashSet<String>>,
        observed_ips: &mut std::collections::HashSet<String>,
    ) -> QualityRunSummary {
        let config = self.quality_config();
        // 自动登记条目的认证只在运行时代理里，必须用它探测出口 IP。
        let targets: Vec<(u64, String, ProxyConfig)> = self.entries.lock().iter()
            .filter(|entry| entry.enabled && only_urls.map(|urls| urls.contains(&entry.url)).unwrap_or(true))
            .filter_map(|entry| {
                let proxy = if entry.auto_detected { entry.runtime_proxy.clone()? } else { ProxyConfig::new(&entry.url) };
                Some((entry.id, entry.url.clone(), proxy))
            })
            .collect();
        if targets.is_empty() { return QualityRunSummary::default(); }

        let direct = match build_client(None, PROXY_PROBE_TIMEOUT_SECS, self.tls_backend) {
            Ok(client) => client,
            Err(error) => {
                let mut entries = self.entries.lock();
                let mut summary = QualityRunSummary { checked: targets.len(), ..Default::default() };
                for (id, _, _) in targets {
                    if let Some(entry) = entries.iter_mut().find(|e| e.id == id) {
                        entry.last_quality_checked_at = Some(chrono::Utc::now().to_rfc3339());
                        entry.quality_status = ProxyQualityStatus::Error;
                        entry.quality_reason = Some(sanitize_quality_error(&error.to_string()));
                        summary.errors += 1;
                        summary.stage2_errors += 1;
                    }
                }
                return summary;
            }
        };

        let concurrency = config.concurrency.clamp(1, 64);
        let mut results: Vec<(u64, String, InspectOutcome)> = stream::iter(targets)
            .map(|(id, url, proxy)| {
                let config = config.clone();
                let direct = direct.clone();
                async move { (id, url, self.inspect_quality(&proxy, &config, &direct).await) }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;
        // 并发完成顺序不确定：排序保证在线启用凭据的代理优先写入 observed_ips，绝不被新导入同出口链接抢先淘汰
        results.sort_by_key(|(id, url, _)| {
            let is_priority = priority_urls.is_some_and(|set| set.contains(url));
            (!is_priority, *id)
        });
        let mut summary = QualityRunSummary { checked: results.len(), ..Default::default() };
        {
            let mut entries = self.entries.lock();
            for (id, _, outcome) in results {
                let Some(entry) = entries.iter_mut().find(|entry| entry.id == id) else { continue };
                entry.last_quality_checked_at = Some(chrono::Utc::now().to_rfc3339());
                match outcome {
                    InspectOutcome::Ok(result) => {
                        entry.observed_ip = result.ip.clone();
                        entry.quality_score = result.score;
                        entry.quality_reason = result.reason.clone();
                        if result.dirty {
                            entry.quality_status = ProxyQualityStatus::Dirty;
                            if entry.enabled { entry.enabled = false; entry.auto_disabled = true; summary.disabled += 1; }
                            summary.dirty += 1;
                        } else if let Some(ip) = result.ip {
                            if !observed_ips.insert(ip) {
                                entry.quality_status = ProxyQualityStatus::Dirty;
                                entry.quality_reason = Some("duplicate_exit_ip".to_string());
                                if entry.enabled { entry.enabled = false; entry.auto_disabled = true; summary.disabled += 1; }
                                summary.dirty += 1;
                            } else {
                                entry.quality_status = ProxyQualityStatus::Clean;
                                summary.clean += 1;
                            }
                        } else {
                            entry.quality_status = ProxyQualityStatus::Error;
                            entry.quality_reason = Some("missing_exit_ip".to_string());
                            summary.errors += 1;
                        }
                    }
                    InspectOutcome::Stage1Error(error) => {
                        entry.quality_status = ProxyQualityStatus::Error;
                        entry.quality_reason = Some(error);
                        summary.errors += 1;
                    }
                    InspectOutcome::Stage2Error { ip, error } => {
                        entry.observed_ip = Some(ip);
                        entry.quality_status = ProxyQualityStatus::Error;
                        entry.quality_reason = Some(error);
                        summary.errors += 1;
                        summary.stage2_errors += 1;
                    }
                }
            }
        }
        if let Err(error) = self.persist() { tracing::warn!("纯净度检查后保存代理池失败: {}", error); }
        summary
    }

    /// 从已记录的 sid 模板生成候选链接并单次批量落盘；返回本次新增的 URL 列表。
    pub fn generate_candidates_urls(&self, count: usize) -> Vec<String> {
        if count == 0 { return Vec::new(); }
        let templates = self.templates.lock().clone();
        if templates.is_empty() { return Vec::new(); }
        let mut generated = Vec::with_capacity(count);
        {
            let mut entries = self.entries.lock();
            let mut existing: std::collections::HashSet<String> =
                entries.iter().map(|entry| entry.url.clone()).collect();
            for index in 0..count.saturating_mul(4).max(count) {
                let url = generate_from_template(&templates[index % templates.len()]);
                if existing.contains(&url) || validate_proxy_url(&url).is_err() {
                    continue;
                }
                let source_template = derive_template(&url);
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                entries.push(ProxyEntry {
                    id,
                    url: url.clone(),
                    label: Some("auto-generated".to_string()),
                    enabled: true,
                    health: ProxyHealth::Unknown,
                    latency_ms: None,
                    last_checked_at: None,
                    consecutive_failures: 0,
                    auto_disabled: false,
                    observed_ip: None,
                    quality_score: None,
                    quality_status: ProxyQualityStatus::Unknown,
                    quality_reason: None,
                    last_quality_checked_at: None,
                    source_template,
                    auto_detected: false,
                    runtime_proxy: None,
                });
                existing.insert(url.clone());
                generated.push(url);
                if generated.len() >= count {
                    break;
                }
            }
        }
        if !generated.is_empty() {
            if let Err(error) = self.persist() {
                tracing::warn!("批量生成候选代理后保存代理池失败: {}", error);
            }
        }
        generated
    }

    /// 从已记录的 sid 模板生成候选链接；候选先入池，随后由质量检查决定是否启用。
    #[allow(dead_code)]
    pub fn generate_candidates(&self, count: usize) -> usize {
        self.generate_candidates_urls(count).len()
    }

    /// 取尚未参与本轮检查的备用链接，数量按缺口限制，避免无意义地探测整个池。
    pub fn candidate_urls(&self, excluded: &std::collections::HashSet<String>, limit: usize) -> Vec<String> {
        self.entries.lock().iter()
            .filter(|entry| entry.enabled && !excluded.contains(&entry.url))
            .filter(|entry| !entry.auto_detected || Self::detected_entry_shareable(entry))
            .map(|entry| entry.url.clone())
            .take(limit)
            .collect()
    }

    pub fn clean_entries(&self) -> Vec<ProxyEntry> {
        self.entries.lock().iter()
            .filter(|entry| entry.enabled && entry.health != ProxyHealth::Unhealthy && entry.quality_status == ProxyQualityStatus::Clean)
            .filter(|entry| !entry.auto_detected || Self::detected_entry_shareable(entry))
            .cloned().collect()
    }

    pub async fn lock_quality_run(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.quality_run_lock.lock().await
    }

    /// 删除被新 IP 替换下来的旧链接：不在 `keep` 中、已做过纯净度检查、且能从 sid
    /// 模板重新生成的条目。从未检查过的新导入链接和无 sid 的静态代理一律保留。
    /// 删除前先把模板落盘，保证删光某个模板的全部条目后仍能继续生成。
    pub fn prune_replaced(&self, keep: &std::collections::HashSet<String>) -> usize {
        let mut entries = self.entries.lock();
        let mut removable = std::collections::HashSet::new();
        {
            let mut templates = self.templates.lock();
            for entry in entries.iter() {
                // 自动登记条目由在用凭据 / 全局代理决定去留，不属于可再生的 sid 链接。
                if entry.auto_detected || keep.contains(&entry.url) || entry.last_quality_checked_at.is_none() { continue; }
                let Some(template) = entry.source_template.clone().or_else(|| derive_template(&entry.url)) else { continue };
                if !templates.iter().any(|existing| existing == &template) { templates.push(template); }
                removable.insert(entry.id);
            }
        }
        if removable.is_empty() { return 0; }
        if let Err(error) = self.persist_templates() {
            tracing::warn!("保存代理生成模板失败，跳过删除旧代理: {}", error);
            return 0;
        }
        entries.retain(|entry| !removable.contains(&entry.id));
        drop(entries);
        if let Err(error) = self.persist() { tracing::warn!("删除旧代理后保存代理池失败: {}", error); }
        removable.len()
    }
}

#[derive(Debug, Clone)]
struct ParsedQuality {
    score: Option<u8>,
    dirty: bool,
    reason: Option<String>,
}

#[derive(Debug, Clone)]
enum PurityApiError {
    UpstreamRejected {
        status: String,
        message: String,
        quota_exhausted: bool,
    },
    HttpStatus {
        code: u16,
        quota_exhausted: bool,
    },
    InvalidPayload(String),
    Transport(String),
}

impl PurityApiError {
    fn is_quota_exhausted(&self) -> bool {
        match self {
            Self::UpstreamRejected { quota_exhausted, .. } => *quota_exhausted,
            Self::HttpStatus { quota_exhausted, .. } => *quota_exhausted,
            _ => false,
        }
    }

    fn display_reason(&self) -> String {
        match self {
            Self::UpstreamRejected { status, message, .. } => {
                format!("upstream_{status}: {message}")
            }
            Self::HttpStatus { code, .. } => format!("纯净度服务返回 HTTP {code}"),
            Self::InvalidPayload(msg) => msg.clone(),
            Self::Transport(msg) => msg.clone(),
        }
    }
}

fn quality_cache_signature(config: &ProxyQualityConfig) -> String {
    let key_tag = config
        .quality_api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(mask_api_key)
        .unwrap_or_default();
    format!("{}|{}|{}", config.quality_url, key_tag, config.min_score)
}

fn hydrate_ip_score_cache(
    entries: &[ProxyEntry],
    config: &ProxyQualityConfig,
) -> HashMap<String, CachedIpQuality> {
    let mut cache = HashMap::new();
    let now_epoch = chrono::Utc::now().timestamp();
    let cache_sig = quality_cache_signature(config);
    for entry in entries {
        if !matches!(
            entry.quality_status,
            ProxyQualityStatus::Clean | ProxyQualityStatus::Dirty
        ) {
            continue;
        }
        // `duplicate_exit_ip` 是单轮运行期去重结论，并非该 IP 固有脏标签，严禁写入跨轮评分缓存
        if entry.quality_reason.as_deref() == Some("duplicate_exit_ip") {
            continue;
        }
        // 仅复用携带明确评分的近期记录，使旧版缺省 `&risk=1` 留下的无评分条目在升级后自动重评一次
        if entry.quality_score.is_none() {
            continue;
        }
        let Some(raw_ip) = entry.observed_ip.as_deref() else {
            continue;
        };
        let Ok(parsed_ip) = raw_ip.trim().parse::<std::net::IpAddr>() else {
            continue;
        };
        let Some(checked_ts) = entry
            .last_quality_checked_at
            .as_deref()
            .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok())
            .map(|dt| dt.timestamp())
        else {
            continue;
        };
        if now_epoch.saturating_sub(checked_ts) >= IP_SCORE_CACHE_TTL_SECS {
            continue;
        }
        cache.insert(
            parsed_ip.to_string(),
            CachedIpQuality {
                checked_at_epoch: checked_ts,
                cache_sig: cache_sig.clone(),
                score: entry.quality_score,
                dirty: entry.quality_status == ProxyQualityStatus::Dirty,
                reason: entry.quality_reason.clone(),
            },
        );
    }
    cache
}

fn extract_exit_ip_text(ip_body: &str) -> Option<String> {
    if let Ok(v) = serde_json::from_str::<Value>(ip_body) {
        if let Some(ip) = v
            .get("ip")
            .or_else(|| v.get("origin"))
            .or_else(|| v.get("query"))
            .and_then(Value::as_str)
        {
            let first = ip.split(',').next().unwrap_or(ip).trim();
            if !first.is_empty() && first.len() <= 128 {
                return Some(first.to_string());
            }
        }
    }
    let value = ip_body.trim();
    (!value.is_empty() && value.len() <= 128 && !value.starts_with('{') && !value.starts_with('<'))
        .then(|| value.split(',').next().unwrap_or(value).trim().to_string())
}

fn is_proxycheck_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "proxycheck.io" || h.ends_with(".proxycheck.io")
}

fn is_builtin_fallback_eligible(quality_url: &str) -> bool {
    let sample = quality_url.replace("{ip}", "1.1.1.1");
    reqwest::Url::parse(&sample)
        .ok()
        .and_then(|u| u.host_str().map(is_proxycheck_host))
        .unwrap_or(false)
}

fn url_contains_api_key_param(quality_url: &str) -> bool {
    let sample = quality_url.replace("{ip}", "1.1.1.1");
    reqwest::Url::parse(&sample)
        .ok()
        .is_some_and(|u| {
            u.query_pairs().any(|(k, v)| {
                matches!(k.to_ascii_lowercase().as_str(), "key" | "api_key" | "apikey")
                    && !v.trim().is_empty()
            })
        })
}

fn build_effective_quality_url(template: &str, ip: &str, api_key: Option<&str>) -> String {
    let ip_in_query = template
        .find('?')
        .is_some_and(|q_idx| template.find("{ip}").is_some_and(|ip_idx| ip_idx > q_idx));
    let replaced = if ip_in_query {
        let encoded_ip = urlencoding::encode(ip);
        template.replace("{ip}", encoded_ip.as_ref())
    } else {
        template.replace("{ip}", ip)
    };
    let Ok(mut parsed) = reqwest::Url::parse(&replaced) else {
        return replaced;
    };
    let is_proxycheck = parsed.host_str().is_some_and(is_proxycheck_host);
    let existing_keys: Vec<String> = parsed
        .query_pairs()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    let has_risk = existing_keys.iter().any(|k| k == "risk");
    let has_key = existing_keys
        .iter()
        .any(|k| matches!(k.as_str(), "key" | "api_key" | "apikey"));

    if is_proxycheck && parsed.path().starts_with("/v2/") && !has_risk {
        parsed.query_pairs_mut().append_pair("risk", "1");
    }
    if !has_key
        && let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty())
    {
        parsed.query_pairs_mut().append_pair("key", key);
    }
    parsed.to_string()
}

fn sanitize_quality_error(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for token in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        let cleaned = redact_url_token(token);
        out.push_str(&cleaned);
    }
    truncate_chars(&out, 160)
}

fn redact_url_token(token: &str) -> String {
    let trimmed = token.trim_matches(|c| matches!(c, '(' | ')' | '"' | '\'' | ',' | ';'));
    let prefix_len = token.find(trimmed).unwrap_or(0);
    let prefix = &token[..prefix_len];
    let suffix = &token[prefix_len + trimmed.len()..];

    let masked_auth = if trimmed.contains("://") && trimmed.contains('@') {
        mask_proxy_url(trimmed)
    } else {
        trimmed.to_string()
    };

    let sanitized = if let Some((base, query)) = masked_auth.split_once('?') {
        let pairs: Vec<String> = query
            .split('&')
            .map(|pair| {
                if let Some((k, _)) = pair.split_once('=')
                    && matches!(
                        k.to_ascii_lowercase().as_str(),
                        "key" | "api_key" | "apikey" | "token" | "access_token"
                    )
                {
                    format!("{k}=***")
                } else {
                    pair.to_string()
                }
            })
            .collect();
        format!("{base}?{}", pairs.join("&"))
    } else {
        masked_auth
    };
    format!("{prefix}{sanitized}{suffix}")
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn is_quota_message(status_lower: &str, msg_lower: &str) -> bool {
    status_lower == "denied"
        || msg_lower.contains("queries exhausted")
        || msg_lower.contains("limit exceeded")
        || msg_lower.contains("monthly limit")
        || msg_lower.contains("daily limit")
        || msg_lower.contains("rate limit")
        || msg_lower.contains("too many requests")
        || msg_lower.contains("quota")
}

fn has_recognized_quality_fields(details: &Value) -> bool {
    const KNOWN_KEYS: &[&str] = &[
        "proxy",
        "is_proxy",
        "abuser",
        "is_abuser",
        "vpn",
        "is_vpn",
        "tor",
        "is_tor",
        "hosting",
        "is_hosting",
        "datacenter",
        "is_datacenter",
        "score",
        "risk",
        "fraud_score",
        "type",
        "company",
        "connection",
        "security",
        "asn",
        "as",
    ];
    KNOWN_KEYS.iter().any(|k| details.get(*k).is_some())
}

fn merge_parsed_qualities(a: ParsedQuality, b: ParsedQuality, min_score: u8) -> ParsedQuality {
    let mut merged_reasons: Vec<String> = Vec::new();
    for src in [&a.reason, &b.reason] {
        if let Some(r) = src {
            for item in r.split(',') {
                let item = item.trim();
                if !item.is_empty()
                    && item != "score_low"
                    && !merged_reasons.iter().any(|existing| existing == item)
                {
                    merged_reasons.push(item.to_string());
                }
            }
        }
    }
    let score = match (a.score, b.score) {
        (Some(sa), Some(sb)) => Some(sa.min(sb)),
        (Some(sa), None) => Some(sa),
        (None, Some(sb)) => Some(sb),
        (None, None) => Some(if merged_reasons.is_empty() { 100 } else { 20 }),
    };
    let final_score = if !merged_reasons.is_empty() {
        score.map(|s| s.min(20))
    } else {
        score
    };
    if let Some(s) = final_score
        && s < min_score
    {
        merged_reasons.push("score_low".to_string());
    }
    ParsedQuality {
        score: final_score,
        dirty: !merged_reasons.is_empty(),
        reason: (!merged_reasons.is_empty()).then(|| merged_reasons.join(",")),
    }
}

fn parse_quality_payload(
    body: &Value,
    ip: &str,
    min_score: u8,
) -> Result<ParsedQuality, PurityApiError> {
    if !body.is_object() {
        return Err(PurityApiError::InvalidPayload(
            "纯净度服务响应不是 JSON 对象".to_string(),
        ));
    }

    let top_status = body
        .get("status")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    let top_success = body.get("success").and_then(Value::as_bool);
    let ip_subrecord = body.get(ip).filter(|v| v.is_object());
    let data_subrecord = body.get("data").filter(|v| v.is_object());

    // 拦截 HTTP 200 下的业务拒绝/配额耗尽/查询失败（如 proxycheck.io `status: "denied"`、ip-api `status: "fail"`、ipwho.is `success: false`）
    if top_success == Some(false)
        || matches!(
            top_status.as_deref(),
            Some("denied" | "error" | "fail")
        )
        || (top_status.as_deref() == Some("warning")
            && ip_subrecord.is_none()
            && data_subrecord.is_none())
    {
        let status_label = top_status.unwrap_or_else(|| "error".to_string());
        let raw_msg = body
            .get("message")
            .or_else(|| body.get("error"))
            .and_then(Value::as_str)
            .unwrap_or(&status_label);
        let clean_msg = sanitize_quality_error(raw_msg);
        let quota_exhausted = is_quota_message(&status_label, &clean_msg.to_ascii_lowercase());
        return Err(PurityApiError::UpstreamRejected {
            status: status_label,
            message: clean_msg,
            quota_exhausted,
        });
    }

    let details = ip_subrecord.or(data_subrecord).unwrap_or(body);
    if !details.is_object() || !has_recognized_quality_fields(details) {
        return Err(PurityApiError::InvalidPayload(
            "纯净度服务响应缺少有效风控字段".to_string(),
        ));
    }

    let security_obj = details.get("security").filter(|v| v.is_object());
    let explicit_score = details
        .get("score")
        .or_else(|| security_obj.and_then(|s| s.get("score")))
        .and_then(parse_score);
    let risk_score = details
        .get("risk")
        .or_else(|| details.get("fraud_score"))
        .or_else(|| security_obj.and_then(|s| s.get("risk").or_else(|| s.get("fraud_score"))))
        .and_then(parse_score)
        .map(|risk| 100u8.saturating_sub(risk));

    let mut proxy_flag = quality_flag(details, &["proxy", "is_proxy", "abuser", "is_abuser"])
        || security_obj.is_some_and(|s| quality_flag(s, &["proxy", "is_proxy", "abuser"]));
    let mut vpn = quality_flag(details, &["vpn", "is_vpn"])
        || security_obj.is_some_and(|s| quality_flag(s, &["vpn", "is_vpn"]));
    let mut tor = quality_flag(details, &["tor", "is_tor"])
        || security_obj.is_some_and(|s| quality_flag(s, &["tor", "is_tor"]));
    let mut hosting = quality_flag(
        details,
        &["hosting", "is_hosting", "datacenter", "is_datacenter"],
    ) || security_obj.is_some_and(|s| {
        quality_flag(s, &["hosting", "is_hosting", "datacenter", "is_datacenter"])
    });

    // 兼容 proxycheck.io `type`、ipapi.is `company.type` 与 ipwho.is `connection.type`
    for type_val in [
        details.get("type").and_then(Value::as_str),
        details
            .get("company")
            .and_then(|c| c.get("type"))
            .and_then(Value::as_str),
        details
            .get("connection")
            .and_then(|c| c.get("type"))
            .and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    {
        match type_val.trim().to_ascii_lowercase().as_str() {
            "vpn" => vpn = true,
            "tor" => tor = true,
            "hosting" | "datacenter" | "data center" => hosting = true,
            "proxy" | "compromised server" | "compromised" => proxy_flag = true,
            _ => {}
        }
    }

    let mut reasons = Vec::new();
    if proxy_flag { reasons.push("proxy"); }
    if vpn { reasons.push("vpn"); }
    if tor { reasons.push("tor"); }
    if hosting { reasons.push("hosting"); }

    let score = explicit_score
        .or(risk_score)
        .or(Some(if reasons.is_empty() { 100 } else { 20 }));

    if let Some(s) = score.filter(|value| *value < min_score) {
        reasons.push("score_low");
        return Ok(ParsedQuality {
            score: Some(s),
            dirty: true,
            reason: Some(reasons.join(",")),
        });
    }
    Ok(ParsedQuality {
        score,
        dirty: !reasons.is_empty(),
        reason: (!reasons.is_empty()).then(|| reasons.join(",")),
    })
}

fn parse_score(value: &Value) -> Option<u8> {
    value
        .as_u64()
        .or_else(|| value.as_f64().filter(|v| v.is_finite() && *v >= 0.0).map(|v| v.round() as u64))
        .or_else(|| value.as_str().and_then(|text| text.trim().parse::<f64>().ok()).filter(|v| v.is_finite() && *v >= 0.0).map(|v| v.round() as u64))
        .map(|value| value.min(100) as u8)
}

fn quality_flag(value: &Value, keys: &[&str]) -> bool {
    keys.iter().find_map(|key| value.get(*key)).is_some_and(|value| match value {
        Value::Bool(flag) => *flag,
        Value::String(text) => matches!(text.trim().to_ascii_lowercase().as_str(), "yes" | "true" | "1" | "y"),
        Value::Number(number) => number.as_u64().is_some_and(|number| number > 0),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn detected_proxy_probe_uses_separate_auth_without_persisting_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            use base64::Engine;
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let length = socket.read(&mut request).await.unwrap();
            let request = String::from_utf8(request[..length].to_vec()).unwrap();
            let expected = format!("proxy-authorization: Basic {}", base64::engine::general_purpose::STANDARD.encode("fixture-user:fixture-password"));
            let authorized = request.lines().any(|line| line.eq_ignore_ascii_case(&expected));
            let response: &[u8] = if authorized { b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n" } else { b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n" };
            socket.write_all(response).await.unwrap();
            request
        });
        let proxy = ProxyConfig::new(format!("http://{address}")).with_auth("fixture-user", "fixture-password");
        let manager = ProxyPoolManager::new(None, TlsBackend::Rustls);
        assert_eq!(manager.register_detected(&[proxy.clone()]), 1);
        assert_eq!(manager.availability_for_proxy(&proxy), ProxyAvailability::Untracked);
        let serialized = serde_json::to_string(&manager.list()).unwrap();
        assert!(!serialized.contains("fixture-user"));
        assert!(!serialized.contains("fixture-password"));
        let detected_id = manager.list()[0].id;
        assert!(matches!(manager.get_url(detected_id), GetUrlResult::NotShareable));
        let embedded = ProxyConfig::new(format!("http://fixture-user:fixture-password@{address}"));
        assert_eq!(manager.register_detected(&[embedded]), 1);
        let serialized = serde_json::to_string(&manager.list()).unwrap();
        assert!(!serialized.contains("fixture-user"));
        assert!(!serialized.contains("fixture-password"));
        assert!(matches!(manager.probe_with_url(&proxy, "http://example.test/health").await, ProbeResult::Ok { .. }));
        let request = server.await.unwrap().to_ascii_lowercase();
        assert!(request.contains("proxy-authorization: basic"));
        assert!(manager.assignable_urls().is_empty());
    }

    fn make_entry(url: &str) -> ProxyEntry {
        ProxyEntry {
            id: 1,
            url: url.to_string(),
            label: None,
            enabled: true,
            health: ProxyHealth::Unknown,
            latency_ms: None,
            last_checked_at: None,
            consecutive_failures: 0,
            auto_disabled: false,
            observed_ip: None,
            quality_score: None,
            quality_status: ProxyQualityStatus::Unknown,
            quality_reason: None,
            last_quality_checked_at: None,
            source_template: derive_template(url),
            auto_detected: false,
            runtime_proxy: None,
        }
    }

    #[test]
    fn old_json_without_new_fields_deserializes() {
        // 旧格式 JSON 只有 id/url/label/enabled，新字段应由 serde default 补全
        let json = r#"[{"id":1,"url":"socks5://127.0.0.1:1080","enabled":true}]"#;
        let entries: Vec<ProxyEntry> = serde_json::from_str(json).unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.health, ProxyHealth::Unknown);
        assert_eq!(e.latency_ms, None);
        assert_eq!(e.consecutive_failures, 0);
        assert!(!e.auto_disabled);
        assert_eq!(e.quality_status, ProxyQualityStatus::Unknown);
        assert_eq!(e.source_template, None);
    }

    #[test]
    fn sid_url_derives_generation_template() {
        let url = "socks5://user:pass@host:3010/path-sid-AbC12345-t-5";
        assert_eq!(derive_template(url), Some("socks5://user:pass@host:3010/path-sid-{sid}-t-5".to_string()));
    }

    #[test]
    fn batch_add_accepts_authenticated_socks5_urls() {
        let manager = ProxyPoolManager::new(None, TlsBackend::Rustls);
        let urls = vec![
            "socks5://bvfr1184448-region-US-st-California-sid-yMUGLq5C-t-5:sgydhxnf@us2.cliproxy.io:3010".to_string(),
            "socks5://bvfr1184448-region-US-st-California-sid-N7jfnSEp-t-5:sgydhxnf@us2.cliproxy.io:3010".to_string(),
        ];
        let (added, errors) = manager.batch_add(urls);
        assert_eq!(added.len(), 2);
        assert!(errors.is_empty(), "unexpected errors: {:?}", errors);
        assert_eq!(added[0].url, "socks5://bvfr1184448-region-US-st-California-sid-yMUGLq5C-t-5:sgydhxnf@us2.cliproxy.io:3010");
        assert_eq!(added[0].source_template.as_deref(), Some("socks5://bvfr1184448-region-US-st-California-sid-{sid}-t-5:sgydhxnf@us2.cliproxy.io:3010"));
    }

    #[test]
    fn prune_replaced_removes_only_checked_regenerable_links_outside_keep() {
        let manager = ProxyPoolManager::new(None, TlsBackend::Rustls);
        let sid = |value: &str| format!("socks5://user-sid-{}-t-5:pass@host.example:3010", value);
        let in_use = manager.add(sid("InUse001"), None).unwrap();
        let replaced = manager.add(sid("Dirty001"), None).unwrap();
        let unchecked = manager.add(sid("Fresh001"), None).unwrap();
        let fixed = manager.add("socks5://user:pass@static.example:1080".to_string(), None).unwrap();
        {
            let mut entries = manager.entries.lock();
            for entry in entries.iter_mut().filter(|entry| entry.id != unchecked.id) {
                entry.last_quality_checked_at = Some(chrono::Utc::now().to_rfc3339());
            }
            let dirty = entries.iter_mut().find(|entry| entry.id == replaced.id).unwrap();
            dirty.quality_status = ProxyQualityStatus::Dirty;
            dirty.enabled = false;
        }

        let keep = std::collections::HashSet::from([in_use.url.clone()]);
        assert_eq!(manager.prune_replaced(&keep), 1);
        let urls: Vec<String> = manager.list().into_iter().map(|entry| entry.url).collect();
        assert_eq!(urls, vec![in_use.url, unchecked.url, fixed.url]);
        // 删掉旧链接后模板仍在，可继续生成替代链接。
        assert_eq!(manager.generate_candidates(1), 1);
    }

    #[test]
    fn quality_config_normalizes_limits_and_defaults() {
        let config = ProxyQualityConfig {
            interval_secs: 1,
            concurrency: 1000,
            min_score: 255,
            ip_echo_url: String::new(),
            quality_url: String::new(),
            ..Default::default()
        }.normalized();
        assert_eq!(config.interval_secs, 60);
        assert_eq!(config.concurrency, 64);
        assert_eq!(config.min_score, 100);
        assert_eq!(config.ip_echo_url, DEFAULT_IP_ECHO_URL);
        assert_eq!(config.quality_url, DEFAULT_QUALITY_URL);
    }

    #[test]
    fn probe_failure_increments_and_auto_disables_at_threshold() {
        let mut entry = make_entry("socks5://127.0.0.1:1080");
        let err = ProbeResult::Err {
            error: "connection refused".to_string(),
        };
        // 前两次失败：计数累加，仍启用
        for n in 1..MAX_PROXY_PROBE_FAILURES {
            let outcome = ProxyPoolManager::apply_probe_result(&mut entry, &err);
            assert!(outcome.unhealthy);
            assert!(!outcome.newly_disabled);
            assert_eq!(entry.consecutive_failures, n);
            assert!(entry.enabled);
            assert!(!entry.auto_disabled);
        }
        // 第 N 次失败：自动禁用
        let outcome = ProxyPoolManager::apply_probe_result(&mut entry, &err);
        assert!(outcome.newly_disabled);
        assert_eq!(entry.consecutive_failures, MAX_PROXY_PROBE_FAILURES);
        assert!(!entry.enabled);
        assert!(entry.auto_disabled);
    }

    #[test]
    fn probe_success_clears_failures_and_marks_healthy() {
        let mut entry = make_entry("socks5://127.0.0.1:1080");
        entry.consecutive_failures = 2;
        entry.health = ProxyHealth::Unhealthy;
        let ok = ProbeResult::Ok { latency_ms: 123 };
        let outcome = ProxyPoolManager::apply_probe_result(&mut entry, &ok);
        assert!(!outcome.unhealthy);
        assert!(!outcome.newly_disabled);
        assert!(!outcome.recovered);
        assert_eq!(entry.consecutive_failures, 0);
        assert_eq!(entry.health, ProxyHealth::Healthy);
        assert_eq!(entry.latency_ms, Some(123));
    }

    #[test]
    fn auto_disabled_entry_recovers_on_successful_probe() {
        let mut entry = make_entry("socks5://127.0.0.1:1080");
        entry.enabled = false;
        entry.auto_disabled = true;
        entry.health = ProxyHealth::Unhealthy;
        entry.consecutive_failures = MAX_PROXY_PROBE_FAILURES;

        let outcome = ProxyPoolManager::apply_probe_result(&mut entry, &ProbeResult::Ok {
            latency_ms: 50,
        });
        assert!(outcome.recovered);
        assert!(entry.enabled);
        assert!(!entry.auto_disabled);
        assert_eq!(entry.consecutive_failures, 0);
    }

    #[test]
    fn quality_dirty_entry_is_not_recovered_by_health_probe() {
        let mut entry = make_entry("socks5://127.0.0.1:1080");
        entry.enabled = false;
        entry.auto_disabled = true;
        entry.quality_status = ProxyQualityStatus::Dirty;

        let outcome = ProxyPoolManager::apply_probe_result(&mut entry, &ProbeResult::Ok {
            latency_ms: 50,
        });
        assert!(!outcome.recovered);
        assert!(!entry.enabled);
        assert!(entry.auto_disabled);
    }

    #[test]
    fn manually_disabled_entry_stays_disabled_on_successful_probe() {
        let mut entry = make_entry("socks5://127.0.0.1:1080");
        entry.enabled = false;
        entry.auto_disabled = false;

        let outcome = ProxyPoolManager::apply_probe_result(&mut entry, &ProbeResult::Ok {
            latency_ms: 50,
        });
        assert!(!outcome.recovered);
        assert!(!entry.enabled);
    }

    #[test]
    fn register_detected_adds_only_untracked_valid_urls() {
        let mgr = ProxyPoolManager::new(None, TlsBackend::Rustls);
        let existing = mgr.add("socks5://127.0.0.1:1080".to_string(), None).unwrap();

        let added = mgr.register_detected(&[
            ProxyConfig::new("socks5://127.0.0.1:1080"),
            ProxyConfig::new("http://10.0.0.1:8080"),
            ProxyConfig::new("not-a-proxy"),
            ProxyConfig::new(""),
        ]);
        assert_eq!(added, 1);

        let list = mgr.list();
        assert_eq!(list.len(), 2);
        let detected = list.iter().find(|e| e.url == "http://10.0.0.1:8080").unwrap();
        assert!(detected.auto_detected);
        assert!(detected.enabled);
        // 已登记条目不被自动检测改写
        let kept = list.iter().find(|e| e.id == existing.id).unwrap();
        assert!(!kept.auto_detected);
    }

    #[test]
    fn availability_distinguishes_untracked_from_unavailable() {
        let mgr = ProxyPoolManager::new(None, TlsBackend::Rustls);
        let entry = mgr.add("socks5://127.0.0.1:1080".to_string(), None).unwrap();

        assert_eq!(
            mgr.availability("socks5://127.0.0.1:1080"),
            ProxyAvailability::Available
        );
        assert_eq!(
            mgr.availability("socks5://127.0.0.1:9999"),
            ProxyAvailability::Untracked
        );

        mgr.set_enabled(entry.id, false).unwrap();
        assert_eq!(
            mgr.availability("socks5://127.0.0.1:1080"),
            ProxyAvailability::Unavailable
        );
    }

    #[test]
    fn single_probe_failure_marks_degraded_until_auto_disable_threshold() {
        let mgr = ProxyPoolManager::new(None, TlsBackend::Rustls);
        let entry = mgr.add("socks5://127.0.0.1:1080".to_string(), None).unwrap();
        let err = ProbeResult::Err {
            error: "transient timeout".to_string(),
        };

        // 连续失败 1..MAX-1 次：标记为 Degraded，未达自动禁用阈值不判 Unavailable
        for _ in 1..MAX_PROXY_PROBE_FAILURES {
            {
                let mut entries = mgr.entries.lock();
                let target = entries.iter_mut().find(|e| e.id == entry.id).unwrap();
                ProxyPoolManager::apply_probe_result(target, &err);
            }
            assert_eq!(
                mgr.availability("socks5://127.0.0.1:1080"),
                ProxyAvailability::Degraded
            );
            assert!(mgr.assignable_urls().is_empty());
        }

        // 达到 MAX_PROXY_PROBE_FAILURES：自动禁用并判 Unavailable
        {
            let mut entries = mgr.entries.lock();
            let target = entries.iter_mut().find(|e| e.id == entry.id).unwrap();
            ProxyPoolManager::apply_probe_result(target, &err);
        }
        assert_eq!(
            mgr.availability("socks5://127.0.0.1:1080"),
            ProxyAvailability::Unavailable
        );
    }

    #[test]
    fn set_enabled_true_clears_auto_disable_state() {
        let mgr = ProxyPoolManager::new(None, TlsBackend::Rustls);
        let entry = mgr.add("socks5://127.0.0.1:1080".to_string(), None).unwrap();
        // 模拟自动禁用状态
        {
            let mut entries = mgr.entries.lock();
            let e = entries.iter_mut().find(|e| e.id == entry.id).unwrap();
            e.enabled = false;
            e.auto_disabled = true;
            e.consecutive_failures = MAX_PROXY_PROBE_FAILURES;
        }
        mgr.set_enabled(entry.id, true).unwrap();
        let list = mgr.list();
        let e = list.iter().find(|e| e.id == entry.id).unwrap();
        assert!(e.enabled);
        assert!(!e.auto_disabled);
        assert_eq!(e.consecutive_failures, 0);
    }

    #[test]
    fn batch_add_persists_derived_templates_to_disk() {
        let dir = std::env::temp_dir().join(format!(
            "kiro-proxy-templates-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let pool_path = dir.join("proxy_pool.json");
        let templates_path = dir.join("proxy_templates.json");

        let mgr = ProxyPoolManager::new(Some(pool_path.clone()), TlsBackend::Rustls);
        let (added, errors) = mgr.batch_add(vec![
            "socks5://user-sid-AbCd1234-t-5:pass@host.example:3010".to_string(),
        ]);
        assert_eq!(added.len(), 1);
        assert!(errors.is_empty());
        assert!(templates_path.exists());

        let persisted: Vec<String> =
            serde_json::from_str(&std::fs::read_to_string(&templates_path).unwrap()).unwrap();
        assert_eq!(
            persisted,
            vec!["socks5://user-sid-{sid}-t-5:pass@host.example:3010".to_string()]
        );

        let _ = std::fs::remove_file(&pool_path);
        let _ = std::fs::remove_file(&templates_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn duplicate_proxy_errors_mask_credentials() {
        let mgr = ProxyPoolManager::new(None, TlsBackend::Rustls);
        let secret_url = "socks5://secret-user:super-secret-pass@127.0.0.1:1080".to_string();
        mgr.add(secret_url.clone(), None).unwrap();

        let err = mgr.add(secret_url.clone(), None).unwrap_err().to_string();
        assert!(!err.contains("super-secret-pass"), "add error leaked password: {err}");

        let (_, errors) = mgr.batch_add(vec![secret_url]);
        assert_eq!(errors.len(), 1);
        assert!(
            !errors[0].contains("super-secret-pass"),
            "batch_add error leaked password: {}",
            errors[0]
        );
    }

    #[test]
    fn quality_config_rejects_non_http_schemes() {
        let mgr = ProxyPoolManager::new(None, TlsBackend::Rustls);
        let mut bad = ProxyQualityConfig::default();
        bad.ip_echo_url = "file:///etc/passwd".to_string();
        assert!(mgr.set_quality_config(bad).is_err());

        let mut bad_q = ProxyQualityConfig::default();
        bad_q.quality_url = "ftp://example.com/{ip}".to_string();
        assert!(mgr.set_quality_config(bad_q).is_err());

        let mut bad_no_ip = ProxyQualityConfig::default();
        bad_no_ip.quality_url = "https://proxycheck.io/v2/1.1.1.1?vpn=1".to_string();
        assert!(mgr.set_quality_config(bad_no_ip).is_err());

        let mut ok = ProxyQualityConfig::default();
        ok.ip_echo_url = "http://127.0.0.1:8080/ip".to_string();
        ok.quality_url = "https://proxycheck.io/v2/{ip}?vpn=1".to_string();
        assert!(mgr.set_quality_config(ok).is_ok());
    }

    #[test]
    fn parse_quality_payload_rejects_http_200_denied_fail_and_unrecognized_schemas() {
        let denied = serde_json::json!({
            "status": "denied",
            "message": "100 queries exhausted, if you sign up for a free API key you'll be able to make 1,000 free queries per day."
        });
        let err = parse_quality_payload(&denied, "24.5.28.56", 80).unwrap_err();
        assert!(err.is_quota_exhausted());
        assert!(err.display_reason().starts_with("upstream_denied:"));
        assert!(err.display_reason().contains("100 queries exhausted"));

        let ipapi_fail = serde_json::json!({
            "status": "fail",
            "message": "private range"
        });
        let err_fail = parse_quality_payload(&ipapi_fail, "10.0.0.1", 80).unwrap_err();
        assert!(err_fail.display_reason().starts_with("upstream_fail:"));

        let ipwho_limit = serde_json::json!({
            "ip": "24.5.28.56",
            "success": false,
            "message": "You've hit the monthly limit"
        });
        let err_ipwho = parse_quality_payload(&ipwho_limit, "24.5.28.56", 80).unwrap_err();
        assert!(err_ipwho.is_quota_exhausted());

        let unknown_schema = serde_json::json!({
            "hello": "world",
            "code": 200
        });
        assert!(matches!(
            parse_quality_payload(&unknown_schema, "24.5.28.56", 80),
            Err(PurityApiError::InvalidPayload(_))
        ));

        // proxycheck.io 临近配额上限返回 status="warning" 但仍包含有效 IP 子对象时应正常解析
        let warning_with_data = serde_json::json!({
            "status": "warning",
            "message": "Warning: 95 of 100 queries used",
            "24.5.28.56": {
                "proxy": "no",
                "type": "Residential",
                "risk": 0
            }
        });
        let parsed = parse_quality_payload(&warning_with_data, "24.5.28.56", 80).unwrap();
        assert!(!parsed.dirty);
        assert_eq!(parsed.score, Some(100));
        assert_eq!(parsed.reason, None);
    }

    #[test]
    fn parse_quality_payload_detects_proxycheck_type_hosting_and_dual_fallback_schemas() {
        // 实测机房 IP：proxy="no" 但 type="Hosting"、risk=33，在 min_score=80 下必须同时命中 hosting 与 score_low
        let pc_hosting = serde_json::json!({
            "status": "ok",
            "38.246.112.147": {
                "asn": "AS26042",
                "provider": "FiberState, LLC",
                "risk": 33,
                "proxy": "no",
                "type": "Hosting"
            }
        });
        let parsed_pc = parse_quality_payload(&pc_hosting, "38.246.112.147", 80).unwrap();
        assert!(parsed_pc.dirty);
        assert_eq!(parsed_pc.score, Some(67));
        assert_eq!(parsed_pc.reason.as_deref(), Some("hosting,score_low"));

        // ipwho.is RIR connection.type="hosting" 识别
        let ipwho_hosting = serde_json::json!({
            "ip": "38.246.112.147",
            "success": true,
            "connection": {
                "asn": 26042,
                "isp": "FiberState, LLC",
                "type": "hosting"
            }
        });
        let parsed_ipwho = parse_quality_payload(&ipwho_hosting, "38.246.112.147", 80).unwrap();
        assert!(parsed_ipwho.dirty);
        assert_eq!(parsed_ipwho.score, Some(20));
        assert!(parsed_ipwho.reason.as_deref().unwrap().contains("hosting"));

        // ip-api.com 干净住宅 ISP
        let ipapi_res = serde_json::json!({
            "status": "success",
            "as": "AS7922 Comcast Cable Communications, LLC",
            "proxy": false,
            "hosting": false,
            "query": "24.5.28.56"
        });
        let parsed_res = parse_quality_payload(&ipapi_res, "24.5.28.56", 80).unwrap();
        assert!(!parsed_res.dirty);
        assert_eq!(parsed_res.score, Some(100));
    }

    #[test]
    fn quality_config_extracts_embedded_key_upgrades_legacy_url_and_sanitizes_errors() {
        let legacy = ProxyQualityConfig {
            quality_url: "https://proxycheck.io/v2/{ip}?vpn=1&asn=1".to_string(),
            ..Default::default()
        }
        .normalized();
        assert_eq!(legacy.quality_url, DEFAULT_QUALITY_URL);
        assert_eq!(legacy.quality_api_key, None);

        let with_embedded = ProxyQualityConfig {
            quality_url: "https://proxycheck.io/v2/{ip}?vpn=1&key=pc_super_secret_key_99&asn=1"
                .to_string(),
            ..Default::default()
        }
        .normalized();
        assert_eq!(with_embedded.quality_url, DEFAULT_QUALITY_URL);
        assert_eq!(
            with_embedded.quality_api_key.as_deref(),
            Some("pc_super_secret_key_99")
        );
        assert_eq!(with_embedded.masked_api_key().as_deref(), Some("pc***99"));

        let eff = build_effective_quality_url(
            &with_embedded.quality_url,
            "24.5.28.56",
            with_embedded.quality_api_key.as_deref(),
        );
        assert!(eff.contains("risk=1"), "expected auto risk=1 in {eff}");
        assert!(
            eff.contains("key=pc_super_secret_key_99"),
            "expected key param in {eff}"
        );

        let sanitized = sanitize_quality_error(
            "error sending request for url (https://proxycheck.io/v2/24.5.28.56?vpn=1&key=pc_super_secret_key_99) via socks5://user:topsecret@us2.cliproxy.io:3010",
        );
        assert!(!sanitized.contains("pc_super_secret_key_99"));
        assert!(!sanitized.contains("topsecret"));
        assert!(sanitized.contains("key=***"));
    }

    #[test]
    fn hydrate_ip_score_cache_skips_duplicate_exit_ip_and_unscored_legacy_entries() {
        let now = chrono::Utc::now().to_rfc3339();
        let mut clean_scored = make_entry("socks5://127.0.0.1:1081");
        clean_scored.observed_ip = Some("24.5.28.56".to_string());
        clean_scored.quality_status = ProxyQualityStatus::Clean;
        clean_scored.quality_score = Some(100);
        clean_scored.last_quality_checked_at = Some(now.clone());

        let mut dup_dirty = make_entry("socks5://127.0.0.1:1082");
        dup_dirty.observed_ip = Some("174.67.251.224".to_string());
        dup_dirty.quality_status = ProxyQualityStatus::Dirty;
        dup_dirty.quality_score = Some(100);
        dup_dirty.quality_reason = Some("duplicate_exit_ip".to_string());
        dup_dirty.last_quality_checked_at = Some(now.clone());

        let mut unscored_legacy = make_entry("socks5://127.0.0.1:1083");
        unscored_legacy.observed_ip = Some("47.156.90.136".to_string());
        unscored_legacy.quality_status = ProxyQualityStatus::Clean;
        unscored_legacy.quality_score = None;
        unscored_legacy.last_quality_checked_at = Some(now);

        let cfg = ProxyQualityConfig::default();
        let cache = hydrate_ip_score_cache(&[clean_scored, dup_dirty, unscored_legacy], &cfg);
        assert!(cache.contains_key("24.5.28.56"));
        assert!(!cache.contains_key("174.67.251.224"));
        assert!(!cache.contains_key("47.156.90.136"));
    }

    #[tokio::test]
    async fn quota_exhaustion_waterfall_falls_back_enters_cooldown_and_caches_scores() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 模拟两台 HTTP 代理（分别回显住宅 IP 与机房 IP），对非回显主机返回 403 以验证直连双源降级链路
        let spawn_proxy = |exit_ip: &'static str| async move {
            let app = axum::Router::new().fallback(move |uri: axum::http::Uri| async move {
                if uri.path().ends_with("/echo") {
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!({ "ip": exit_ip })),
                    )
                        .into_response()
                } else {
                    axum::http::StatusCode::FORBIDDEN.into_response()
                }
            });
            use axum::response::IntoResponse;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            addr
        };

        let proxy_res_addr = spawn_proxy("24.5.28.56").await;
        let proxy_dc_addr = spawn_proxy("38.246.112.147").await;

        let primary_hits = Arc::new(AtomicUsize::new(0));
        let ipapi_hits = Arc::new(AtomicUsize::new(0));
        let ipwho_hits = Arc::new(AtomicUsize::new(0));

        let p_hits = primary_hits.clone();
        let ia_hits = ipapi_hits.clone();
        let iw_hits = ipwho_hits.clone();
        let stage2_app = axum::Router::new()
            .route(
                "/primary/{ip}",
                axum::routing::get(move || {
                    let p_hits = p_hits.clone();
                    async move {
                        p_hits.fetch_add(1, Ordering::SeqCst);
                        axum::Json(serde_json::json!({
                            "status": "denied",
                            "message": "100 queries exhausted, if you sign up for a free API key you'll be able to make 1,000 free queries per day."
                        }))
                    }
                }),
            )
            .route(
                "/ipapi/{ip}",
                axum::routing::get(move |axum::extract::Path(ip): axum::extract::Path<String>| {
                    let ia_hits = ia_hits.clone();
                    async move {
                        ia_hits.fetch_add(1, Ordering::SeqCst);
                        // 模拟 ip-api 漏报 AS26042 FiberState hosting，由 ipwho.is 互补捕获
                        axum::Json(serde_json::json!({
                            "status": "success",
                            "proxy": false,
                            "hosting": false,
                            "query": ip
                        }))
                    }
                }),
            )
            .route(
                "/ipwho/{ip}",
                axum::routing::get(move |axum::extract::Path(ip): axum::extract::Path<String>| {
                    let iw_hits = iw_hits.clone();
                    async move {
                        iw_hits.fetch_add(1, Ordering::SeqCst);
                        let conn_type = if ip == "38.246.112.147" { "hosting" } else { "isp" };
                        axum::Json(serde_json::json!({
                            "ip": ip,
                            "success": true,
                            "connection": { "type": conn_type }
                        }))
                    }
                }),
            );
        let stage2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stage2_addr = stage2_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(stage2_listener, stage2_app).await;
        });

        let mgr = ProxyPoolManager::new(None, TlsBackend::Rustls);
        *mgr.test_fallback_override.lock() = Some((
            format!("http://{stage2_addr}/ipapi/{{ip}}"),
            format!("http://{stage2_addr}/ipwho/{{ip}}"),
        ));
        mgr.set_quality_config(ProxyQualityConfig {
            enabled: true,
            min_score: 80,
            ip_echo_url: "http://ip-echo.test/echo".to_string(),
            quality_url: format!("http://{stage2_addr}/primary/{{ip}}"),
            ..Default::default()
        })
        .unwrap();

        let p1 = mgr.add(format!("http://{proxy_res_addr}"), None).unwrap();
        // 第 1 次检查：主源报 100 queries exhausted -> 进入冷却并由双源备用接口判定为 Clean (100)
        let s1 = mgr
            .quality_check_urls(Some(&std::collections::HashSet::from([p1.url.clone()])))
            .await;
        assert_eq!(s1.clean, 1);
        assert_eq!(s1.errors, 0);
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(ipapi_hits.load(Ordering::SeqCst), 1);
        assert_eq!(ipwho_hits.load(Ordering::SeqCst), 1);

        // 第 2 次重查同一出口 IP：命中 6 小时内存缓存，0 次额外 Stage-2 请求
        let s2 = mgr
            .quality_check_urls(Some(&std::collections::HashSet::from([p1.url.clone()])))
            .await;
        assert_eq!(s2.clean, 1);
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(ipapi_hits.load(Ordering::SeqCst), 1);
        assert_eq!(ipwho_hits.load(Ordering::SeqCst), 1);

        // 第 3 次检查机房 IP：直连冷却期内跳过主源直连，双源互补由 ipwho.is 检出 hosting 自动禁用
        let p2 = mgr.add(format!("http://{proxy_dc_addr}"), None).unwrap();
        let s3 = mgr
            .quality_check_urls(Some(&std::collections::HashSet::from([p2.url.clone()])))
            .await;
        assert_eq!(s3.dirty, 1);
        assert_eq!(s3.disabled, 1);
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        let entry_dc = mgr.list().into_iter().find(|e| e.id == p2.id).unwrap();
        assert_eq!(entry_dc.quality_status, ProxyQualityStatus::Dirty);
        assert!(!entry_dc.enabled);
        assert!(entry_dc.quality_reason.as_deref().unwrap().contains("hosting"));
    }

    #[test]
    fn generate_candidates_urls_batches_unique_entries_and_persists_once() {
        let dir = std::env::temp_dir().join(format!(
            "kiro-proxy-gen-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let pool_path = dir.join("proxy_pool.json");
        let templates_path = dir.join("proxy_templates.json");

        let mgr = ProxyPoolManager::new(Some(pool_path.clone()), TlsBackend::Rustls);
        mgr.add(
            "socks5://user-sid-AbCd1234-t-5:pass@host.example:3010".to_string(),
            None,
        )
        .unwrap();

        let generated = mgr.generate_candidates_urls(3);
        assert_eq!(generated.len(), 3);
        let unique: std::collections::HashSet<&String> = generated.iter().collect();
        assert_eq!(unique.len(), 3);
        assert_eq!(mgr.list().len(), 4);

        let _ = std::fs::remove_file(&pool_path);
        let _ = std::fs::remove_file(&templates_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn delete_removes_unreferenced_template_and_derive_supports_session_markers_and_ipv6_query() {
        assert_eq!(
            derive_template("socks5://user-session-AbCd1234:pass@host.example:1080"),
            Some("socks5://user-session-{sid}:pass@host.example:1080".to_string())
        );
        assert_eq!(
            derive_template("http://user-sessid-9876ZYXW-region-us:pass@host.example:8080"),
            Some("http://user-sessid-{sid}-region-us:pass@host.example:8080".to_string())
        );
        assert_eq!(
            derive_template("socks5://user-sid-{sid}:pass@host.example:1080"),
            Some("socks5://user-sid-{sid}:pass@host.example:1080".to_string())
        );

        let ipv6_query_url = build_effective_quality_url(
            "https://risk.example.com/check?target={ip}",
            "2001:db8::1",
            Some("k1"),
        );
        assert!(
            ipv6_query_url.contains("target=2001%3Adb8%3A%3A1"),
            "IPv6 in query must be percent-encoded: {ipv6_query_url}"
        );

        let mgr = ProxyPoolManager::new(None, TlsBackend::Rustls);
        let e1 = mgr
            .add(
                "socks5://user-session-AbCd1234:pass@host.example:1080".to_string(),
                None,
            )
            .unwrap();
        assert_eq!(mgr.generate_candidates_urls(0).len(), 0);
        assert_eq!(mgr.templates.lock().len(), 1);

        // 删除该模板的最后一个条目后，模板必须一并清理，不得重新写回 templates
        mgr.delete(e1.id).unwrap();
        assert!(
            mgr.templates.lock().is_empty(),
            "deleting last template-derived proxy must remove its template"
        );
        assert!(mgr.generate_candidates_urls(2).is_empty());
    }
}
