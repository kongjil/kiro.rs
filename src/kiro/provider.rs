//! Kiro API Provider
//!
//! 核心组件，负责与 Kiro API 通信
//! 支持流式和非流式请求
//! 支持多凭据故障转移和重试
//! 支持按凭据级 endpoint 切换不同 Kiro API 端点

use reqwest::Client;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::sleep;

use crate::admin::trace_db::{TraceAttempt, TraceRoute, TraceSink, outcome, truncate_snippet};
use crate::http_client::{ProxyConfig, build_client_with_timeouts};
use crate::kiro::endpoint::{KiroEndpoint, RequestContext};
use crate::kiro::error::{
    NoAvailableCredentialsError, UpstreamContextOverflowError, UpstreamModelUnavailableError,
    UpstreamRateLimitError, UpstreamTimeoutError, is_model_overloaded_body,
};
use crate::kiro::machine_id;
use crate::kiro::model::credentials::KiroCredentials;
use crate::kiro::parser::decoder::StreamWireFormat;
use crate::kiro::responses_api;
use crate::kiro::token_manager::{InFlightGuard, MultiTokenManager};
use crate::model::config::TlsBackend;
use parking_lot::Mutex;

#[cfg(test)]
mod proxy_tests;

/// 每个凭据的最大重试次数
const MAX_RETRIES_PER_CREDENTIAL: usize = 3;

/// 总重试次数硬上限（避免无限重试）
///
/// 注：上游 429 多为账号级速率配额（SERVICE_REQUEST_RATE_EXCEEDED），高峰期
/// 多账号同时触顶时，过多重试会在账号间连环撞墙、放大限流。故上限取较小值，
/// 配合 429 专用长退避（见 retry_delay_throttle），被限时尽早返回而非耗尽配额。
const MAX_TOTAL_RETRIES: usize = 4;

/// 模型过载（`MODEL_TEMPORARILY_UNAVAILABLE`）在单次请求内的额外重试次数上限。
///
/// 过载多是瞬时的，换个账号或稍等通常即可成功；但过载期间连续重试会放大上游压力、
/// 拉长客户端等待，因此只多试两次，仍失败就返回 529 交给客户端按 `Retry-After` 重试。
const MAX_OVERLOAD_RETRIES: usize = 2;

/// 单号运行期掉模型（`400 INVALID_MODEL_ID`）在单次请求内的最大换号重试次数上限。
///
/// 防止请求了一个全池都不支持的未知模型时把所有凭据扫一遍。
const MAX_MODEL_REFUSAL_RETRIES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModelApi429Action {
    Failover,
    RetryCurrent,
    Return,
}

/// HTTP Client 缓存容量上限（不含常驻的全局代理 client）。
/// 提升至 256 并采用真 LRU 淘汰，避免百号独立代理均衡轮询时每轮缓存击穿重建 TLS 连接池。
const CLIENT_CACHE_CAP: usize = 256;

/// 带容量上限的真 LRU HTTP Client 缓存。
///
/// - key 为 effective proxy 配置（None = 直连/全局回退）
/// - 受保护 key 始终跟随当前全局代理，旧全局代理切换后释放缓存引用
/// - 超出容量时按最近最少使用时间戳淘汰最久未访问的「非受保护」条目
struct ClientCache {
    map: HashMap<Option<ProxyConfig>, (Client, u64)>,
    clock: u64,
    /// 受保护、不参与淘汰的 key（全局代理）
    protected: Option<ProxyConfig>,
    cap: usize,
}

impl ClientCache {
    fn new(protected: Option<ProxyConfig>, initial: Client, cap: usize) -> Self {
        let mut map = HashMap::new();
        map.insert(protected.clone(), (initial, 1));
        Self {
            map,
            clock: 1,
            protected,
            cap,
        }
    }

    fn get(&mut self, key: &Option<ProxyConfig>) -> Option<Client> {
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        self.map.get_mut(key).map(|(client, ts)| {
            *ts = tick;
            client.clone()
        })
    }

    /// 切换全局代理时释放旧连接池；在途请求持有的 Client 克隆仍可完成响应。
    fn set_global_proxy(&mut self, proxy: Option<ProxyConfig>) {
        if self.protected != proxy {
            self.map.remove(&self.protected);
            self.protected = proxy;
        }
    }

    /// 插入新条目，必要时按真 LRU 淘汰最久未使用的非受保护条目
    fn insert(&mut self, key: Option<ProxyConfig>, client: Client) {
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        if key == self.protected || self.map.contains_key(&key) {
            self.map.insert(key, (client, tick));
            return;
        }
        let non_protected_count = self
            .map
            .keys()
            .filter(|k| **k != self.protected)
            .count();
        if non_protected_count >= self.cap
            && let Some(victim) = self
                .map
                .iter()
                .filter(|(k, _)| **k != self.protected)
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            self.map.remove(&victim);
        }
        self.map.insert(key, (client, tick));
    }
}

/// 零积分 AWS 账号封号预探针所使用的刻意不存在模型 ID。
///
/// 绕过任何自定义模型映射直接写入 Kiro 请求体，确保永远不会触发真实推理扣费：
/// 健康账号会在模型校验层返回 `400 INVALID_MODEL_ID`（0 积分），而被 AWS 封禁账号
/// 在进入模型校验前就会返回 `403 TEMPORARILY_SUSPENDED`。
pub const SUSPENSION_PROBE_MODEL_ID: &str = "kiro-proxy-suspension-probe";

/// 单凭据零积分封号预探针判定结果
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuspensionProbeStatus {
    /// 账号健康（0 积分消耗确认未封号）
    Healthy,
    /// 账号已被 AWS 封禁/停用
    Suspended,
    /// 凭据认证失败（401 或 refreshToken 失效，不误判为封号）
    AuthFailed,
    /// 网络/代理/429/5xx 等不确定结果（不误判为封号，不禁用）
    Inconclusive,
}

/// 单凭据零积分封号预探针明细
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuspensionProbeOutcome {
    pub credential_id: u64,
    pub status: SuspensionProbeStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub latency_ms: u64,
}

fn classify_suspension_probe_response(
    status: u16,
    body: &str,
    is_suspended: bool,
) -> SuspensionProbeStatus {
    if is_suspended {
        return SuspensionProbeStatus::Suspended;
    }
    if status == 400 {
        // 账号通过了 AWS 封禁检查，随后因刻意构造的无效探针模型 ID 被拒（0 积分消耗）
        let lower = body.to_ascii_lowercase();
        let recognized_invalid_model = lower.contains("invalid_model")
            || lower.contains("invalid model")
            || lower.contains("improperly formed")
            || lower.contains("model is not supported")
            || lower.contains("model_not_found")
            || lower.contains("unknown model")
            || lower.contains("validationexception");
        if !recognized_invalid_model {
            tracing::debug!(
                http_status = status,
                body = %truncate_snippet(body).unwrap_or_default(),
                "封号预探针返回非预期 400 文案（仍已通过账号封禁校验，按健康处理）"
            );
        }
        return SuspensionProbeStatus::Healthy;
    }
    if (200..300).contains(&status) {
        tracing::warn!("封号预探针模型 ID 意外返回 2xx，按健康处理");
        return SuspensionProbeStatus::Healthy;
    }
    if status == 401 {
        return SuspensionProbeStatus::AuthFailed;
    }
    SuspensionProbeStatus::Inconclusive
}

/// API 调用结果，附带本次实际命中的上游凭据 ID（用于用量统计）
pub struct KiroCallResult {
    pub response: reqwest::Response,
    pub credential_id: u64,
    /// 本次请求占用的账号并发位。调用方必须一直持有到响应体读完（流式请求即整条流
    /// 结束），读完后尽早释放，否则该账号的并发计数会偏高或偏低。
    pub permit: Option<crate::kiro::concurrency::SharedPermit>,
    pub(crate) cost_meter: Option<crate::admin::costs::CallMeter>,
    /// 在途请求守卫，随响应流一起存活，流结束后自动递减并发计数
    pub _in_flight: Option<Arc<InFlightGuard>>,
    /// 上游响应的线协议格式（`BinaryEventStream` 或 `CreateResponse` 的 `ResponsesSse`）
    pub wire_format: StreamWireFormat,
}

/// A successful MCP HTTP response whose trace attempt is finalized after body validation.
struct McpCallResult {
    response: reqwest::Response,
    in_flight: Option<Arc<InFlightGuard>>,
    credential_id: u64,
    endpoint: &'static str,
    attempt: usize,
    started_at: Instant,
}

/// Kiro API Provider
///
/// 核心组件，负责与 Kiro API 通信
/// 支持多凭据故障转移和重试机制
/// 按凭据 `endpoint` 字段选择 [`KiroEndpoint`] 实现
pub struct KiroProvider {
    token_manager: Arc<MultiTokenManager>,
    cost_store: Option<crate::admin::costs::CostStore>,
    /// Client 缓存：key = effective proxy config, value = reqwest::Client
    /// 不同代理配置的凭据使用不同的 Client，共享相同代理的凭据复用 Client。
    /// 带容量上限淘汰（全局代理 client 常驻），避免代理数量增长导致内存无界增长。
    client_cache: Mutex<ClientCache>,
    /// TLS 后端配置
    tls_backend: TlsBackend,
    /// 端点实现注册表（key: endpoint 名称）
    endpoints: HashMap<String, Arc<dyn KiroEndpoint>>,
    /// 默认端点名称（凭据未指定 endpoint 时使用）
    default_endpoint: String,
    /// 每凭据 `GET /featureConfiguration` 灰度实验缓存（决定是否切走 `POST /v1/responses`）。
    feature_flags: Arc<responses_api::FeatureConfigCache>,
}

impl KiroProvider {
    pub fn set_cost_store(&mut self, store: crate::admin::costs::CostStore) {
        self.cost_store = Some(store);
    }

    pub fn cost_store(&self) -> Option<&crate::admin::costs::CostStore> {
        self.cost_store.as_ref()
    }

    /// 返回共享凭据管理器，供模型发现等只读控制面逻辑复用。
    pub fn token_manager(&self) -> &Arc<MultiTokenManager> {
        &self.token_manager
    }

    /// 创建 KiroProvider；全局代理始终从共享凭据管理器读取。
    ///
    /// # Arguments
    /// * `token_manager` - 多凭据 Token 管理器
    /// * `endpoints` - 端点名 → 实现的注册表（至少包含 `default_endpoint` 对应条目）
    /// * `default_endpoint` - 凭据未显式指定 endpoint 时使用的名称
    pub fn new(
        token_manager: Arc<MultiTokenManager>,
        endpoints: HashMap<String, Arc<dyn KiroEndpoint>>,
        default_endpoint: String,
    ) -> Self {
        assert!(
            endpoints.contains_key(&default_endpoint),
            "默认端点 {} 未在 endpoints 注册表中",
            default_endpoint
        );
        let tls_backend = token_manager.config().tls_backend;
        let proxy = token_manager.proxy();
        // 预热：构建全局代理对应的 Client（作为受保护的常驻条目）
        let config = token_manager.config();
        let initial_client = build_client_with_timeouts(
            proxy.as_ref(),
            config.upstream_total_timeout_secs,
            tls_backend,
            config.upstream_connect_timeout_secs,
            config.upstream_read_timeout_secs,
        )
        .expect("创建 HTTP 客户端失败");
        let client_cache = ClientCache::new(proxy.clone(), initial_client, CLIENT_CACHE_CAP);
        let feature_flags = Arc::new(responses_api::FeatureConfigCache::new());
        let weak_flags = Arc::downgrade(&feature_flags);
        token_manager.register_credential_eviction_hook(move |id| {
            if let Some(flags) = weak_flags.upgrade() {
                flags.remove_credential(id);
                true
            } else {
                false
            }
        });

        Self {
            token_manager,
            cost_store: None,
            client_cache: Mutex::new(client_cache),
            tls_backend,
            endpoints,
            default_endpoint,
            feature_flags,
        }
    }

    /// 显式清理已删除或已淘汰凭据在 Provider 侧持有的缓存槽位（如 `featureConfiguration` 实验标记）。
    #[allow(dead_code)]
    pub fn evict_credential(&self, id: u64) {
        self.feature_flags.remove_credential(id);
    }

    #[cfg(test)]
    pub(crate) fn set_responses_base_url_override(&self, base_url: impl Into<String>) {
        self.feature_flags.set_base_url_override(base_url);
    }

    /// 根据凭据的代理配置获取（或创建并缓存）对应的 reqwest::Client
    fn client_for(&self, credentials: &KiroCredentials) -> anyhow::Result<Client> {
        // 仅在查表/写表时短持 client_cache 锁，避免在持锁期间构造 TLS 客户端阻塞其他凭据的并发请求。
        let (global_proxy, effective) = {
            let mut cache = self.client_cache.lock();
            // 在缓存锁内读取最新代理，避免并发请求用旧快照将缓存切回旧全局代理。
            let global_proxy = self.token_manager.proxy();
            cache.set_global_proxy(global_proxy.clone());
            let effective = credentials.effective_proxy(global_proxy.as_ref());
            if let Some(client) = cache.get(&effective) {
                return Ok(client);
            }
            (global_proxy, effective)
        };

        let config = self.token_manager.config();
        let client = build_client_with_timeouts(
            effective.as_ref(),
            config.upstream_total_timeout_secs,
            self.tls_backend,
            config.upstream_connect_timeout_secs,
            config.upstream_read_timeout_secs,
        )?;

        let mut cache = self.client_cache.lock();
        let latest_global = self.token_manager.proxy();
        cache.set_global_proxy(latest_global.clone());
        if latest_global == global_proxy {
            if let Some(existing) = cache.get(&effective) {
                return Ok(existing);
            }
            cache.insert(effective, client.clone());
        }
        Ok(client)
    }

    /// 根据凭据选择 endpoint 实现
    fn endpoint_for(
        &self,
        credentials: &KiroCredentials,
    ) -> anyhow::Result<Arc<dyn KiroEndpoint>> {
        let name = credentials
            .endpoint
            .as_deref()
            .unwrap_or(&self.default_endpoint);
        self.endpoints
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("未知端点: {}", name))
    }

    /// 在发起请求前，确保 Enterprise / IdC 账号的真实 profileArn 已解析并写入 `ctx`。
    ///
    /// 流式端点强制要求 profileArn；Enterprise / IdC 账号必须先把 BuilderID
    /// 占位符解析为真实 ARN，纯 BuilderID 账号则回退占位符。
    /// 按凭据单飞去重与已尝试状态均由 `MultiTokenManager::resolve_profile_arn_for` 统一维护，
    /// 避免并发冷启动风暴并在删除/重新登录凭据时自动回收状态。
    async fn ensure_profile_arn(
        &self,
        ctx: &mut crate::kiro::token_manager::CallContext,
    ) -> anyhow::Result<()> {
        use crate::kiro::model::credentials::is_placeholder_profile_arn;

        if ctx.credentials.is_api_key_credential() {
            return Ok(());
        }
        let needs = match ctx.credentials.profile_arn.as_deref() {
            None => true,
            Some(arn) => is_placeholder_profile_arn(arn),
        };
        if !needs {
            return Ok(());
        }
        match self
            .token_manager
            .resolve_profile_arn_for(ctx.id, &ctx.token)
            .await
        {
            Ok(Some(arn)) => {
                ctx.credentials.profile_arn = Some(arn);
            }
            Ok(None) => {}
            Err(e) => {
                if is_rate_limit_error(&e) {
                    return Err(e);
                }
                // 企业 / IdC 账号若继续携带 BuilderID 占位符请求主接口必返 403 并误累加连续失败，直接返回错误触发换号重试
                let requires_real_arn = ctx.credentials.is_external_idp_credential()
                    || ctx
                        .credentials
                        .client_id
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                if requires_real_arn {
                    return Err(anyhow::anyhow!(
                        "凭据 #{} 解析企业/IdC 真实 profileArn 失败: {}",
                        ctx.id,
                        e
                    ));
                }
                // 纯个人账号网络/瞬态错误：下次请求再试；本次按原 profileArn 继续
                tracing::warn!("凭据 #{} 解析真实 profileArn 失败（按原 profileArn 继续）: {}", ctx.id, e);
            }
        }
        Ok(())
    }

    /// 发送非流式 API 请求
    ///
    /// 支持多凭据故障转移（见 [`Self::call_api_with_retry`]）。
    /// `sink` 可选，用于逐跳上报链路追踪。
    pub async fn call_api(
        &self,
        request_body: &str,
        sink: Option<&dyn TraceSink>,
        group: Option<&str>,
    ) -> anyhow::Result<KiroCallResult> {
        self.call_api_with_retry(request_body, false, sink, group).await
    }

    /// 发送流式 API 请求
    pub async fn call_api_stream(
        &self,
        request_body: &str,
        sink: Option<&dyn TraceSink>,
        group: Option<&str>,
    ) -> anyhow::Result<KiroCallResult> {
        self.call_api_with_retry(request_body, true, sink, group).await
    }

    /// 发送 MCP API 请求（WebSearch 等工具调用）
    pub async fn call_mcp(
        &self,
        request_body: &str,
        group: Option<&str>,
    ) -> anyhow::Result<KiroCallResult> {
        let result = self.call_mcp_with_retry(request_body, None, group).await?;
        self.token_manager
            .report_success_for_request(result.credential_id, None);
        Ok(KiroCallResult {
            response: result.response,
            credential_id: result.credential_id,
            // MCP 请求的并发位在重试循环结束时就已归还
            permit: None,
            cost_meter: None,
            _in_flight: result.in_flight,
            wire_format: StreamWireFormat::BinaryEventStream,
        })
    }

    /// 发送 MCP API 请求，并在响应正文通过调用方校验后提交最终 trace attempt。
    pub(crate) async fn call_mcp_with_trace<T>(
        &self,
        request_body: &str,
        sink: &dyn TraceSink,
        group: Option<&str>,
        validate: fn(&str) -> anyhow::Result<T>,
        is_benign_error: fn(&anyhow::Error) -> bool,
    ) -> anyhow::Result<T> {
        let result = self
            .call_mcp_with_retry(request_body, Some(sink), group)
            .await?;
        let _in_flight = result.in_flight;
        let status = result.response.status().as_u16();
        let body = match result.response.text().await {
            Ok(body) => body,
            Err(e) => {
                Self::emit_attempt(
                    Some(sink),
                    result.attempt,
                    result.credential_id,
                    result.endpoint,
                    Some(status),
                    outcome::NETWORK_ERROR,
                    Some(&e.to_string()),
                    result.started_at,
                );
                return Err(e.into());
            }
        };

        let validation = validate(&body);
        let validation_outcome = Self::mcp_validation_outcome(&validation, is_benign_error);
        let error = validation
            .as_ref()
            .err()
            .filter(|_| validation_outcome != outcome::SUCCESS)
            .map(|e| format!("{}: {}", e, body));
        Self::emit_attempt(
            Some(sink),
            result.attempt,
            result.credential_id,
            result.endpoint,
            Some(status),
            validation_outcome,
            error.as_deref(),
            result.started_at,
        );
        if validation_outcome == outcome::SUCCESS {
            self.token_manager
                .report_success_for_request(result.credential_id, None);
        }
        validation
    }

    fn mcp_validation_outcome<T>(
        validation: &anyhow::Result<T>,
        is_benign_error: fn(&anyhow::Error) -> bool,
    ) -> &'static str {
        match validation {
            Ok(_) => outcome::SUCCESS,
            Err(error) if is_benign_error(error) => outcome::SUCCESS,
            Err(_) => outcome::UNKNOWN,
        }
    }

    /// 内部方法：带重试逻辑的 MCP API 调用
    async fn call_mcp_with_retry(
        &self,
        request_body: &str,
        sink: Option<&dyn TraceSink>,
        group: Option<&str>,
    ) -> anyhow::Result<McpCallResult> {
        let total_credentials = self.token_manager.total_count_in_group(group).max(1);
        let max_retries = (total_credentials * MAX_RETRIES_PER_CREDENTIAL).min(MAX_TOTAL_RETRIES);
        let mut last_error: Option<anyhow::Error> = None;
        let mut force_refreshed: HashSet<u64> = HashSet::new();
        let mut avoid_in_request: HashSet<u64> = HashSet::new();
        let mut cred_invocations: HashMap<u64, (String, usize)> = HashMap::new();

        for attempt in 0..max_retries {
            let attempt_start = Instant::now();
            // MCP 调用不涉及模型选择，但必须遵守客户端 Key 的凭据分组隔离与当次故障避让集合。
            let mut ctx = match self
                .token_manager
                .acquire_context_routed_avoiding(None, group, None, &avoid_in_request)
                .await
                .map(|(c, _)| c)
            {
                Ok(c) => c,
                Err(e) => {
                    if is_rate_limit_error(&e) {
                        let kind = if is_local_rate_limit(&e) {
                            outcome::LOCAL_RATE_LIMITED
                        } else {
                            outcome::TRANSIENT
                        };
                        Self::emit_attempt(
                            sink,
                            attempt,
                            0,
                            "",
                            None,
                            kind,
                            Some(&e.to_string()),
                            attempt_start,
                        );
                        return Err(e);
                    }
                    if e.is::<NoAvailableCredentialsError>() {
                        return Err(e);
                    }
                    // Preserve the prior upstream 429 as the terminal trace attempt. A
                    // concurrent selection failure has no credential to attribute.
                    if let Some(rate_limit) = take_rate_limit_error(&mut last_error) {
                        return Err(rate_limit);
                    }
                    Self::emit_attempt(
                        sink,
                        attempt,
                        0,
                        "",
                        None,
                        outcome::UNKNOWN,
                        Some(&e.to_string()),
                        attempt_start,
                    );
                    last_error = Some(e);
                    continue;
                }
            };

            // Pure MCP routes (including Web Search) require the same Enterprise / IdC
            // profileArn resolution as regular model calls.
            if let Err(e) = self.ensure_profile_arn(&mut ctx).await {
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    "",
                    None,
                    outcome::TRANSIENT,
                    Some(&e.to_string()),
                    attempt_start,
                );
                if is_rate_limit_error(&e) {
                    return Err(e);
                }
                avoid_in_request.insert(ctx.id);
                last_error = Some(e);
                continue;
            }

            let config = self.token_manager.config();
            let machine_id = machine_id::generate_from_credentials(&ctx.credentials, config);

            let endpoint = match self.endpoint_for(&ctx.credentials) {
                Ok(e) => e,
                Err(e) => {
                    Self::emit_attempt(
                        sink,
                        attempt,
                        ctx.id,
                        "",
                        None,
                        outcome::UNKNOWN,
                        Some(&e.to_string()),
                        attempt_start,
                    );
                    last_error = Some(e);
                    // endpoint 解析失败：记为失败，换下一张凭据
                    self.token_manager
                        .report_failure_for_request(ctx.id, None, group);
                    continue;
                }
            };
            let endpoint_name = endpoint.name();

            let (invocation_id, sdk_attempt) = {
                let entry = cred_invocations
                    .entry(ctx.id)
                    .or_insert_with(|| (uuid::Uuid::new_v4().to_string(), 0));
                entry.1 = entry.1.saturating_add(1).min(MAX_RETRIES_PER_CREDENTIAL);
                (entry.0.clone(), entry.1)
            };

            let rctx = RequestContext {
                credentials: &ctx.credentials,
                token: &ctx.token,
                machine_id: &machine_id,
                config,
                api_domain: self.token_manager.api_domain(),
                invocation_id: &invocation_id,
                sdk_attempt,
                sdk_max_attempts: MAX_RETRIES_PER_CREDENTIAL,
            };

            let url = endpoint.mcp_url(&rctx);
            let body = endpoint.transform_mcp_body(request_body, &rctx);

            let client = match self.client_for(&ctx.credentials) {
                Ok(client) => client,
                Err(e) => {
                    tracing::warn!(
                        "凭据 #{} 构建 MCP HTTP 客户端失败（尝试 {}/{}）: {}",
                        ctx.id,
                        attempt + 1,
                        max_retries,
                        e
                    );
                    Self::emit_attempt(
                        sink,
                        attempt,
                        ctx.id,
                        endpoint_name,
                        None,
                        outcome::NETWORK_ERROR,
                        Some(&e.to_string()),
                        attempt_start,
                    );
                    avoid_in_request.insert(ctx.id);
                    let has_own_proxy = ctx
                        .credentials
                        .proxy_url
                        .as_deref()
                        .is_some_and(|u| !u.trim().is_empty());
                    if has_own_proxy {
                        let has_available = self
                            .token_manager
                            .report_failure_for_request(ctx.id, None, group);
                        if !has_available {
                            return Err(NoAvailableCredentialsError::new(format!(
                                "MCP API 请求失败（所有凭据已用尽）: {}",
                                e
                            ))
                            .into());
                        }
                        last_error = Some(e);
                        continue;
                    }
                    last_error = Some(e);
                    continue;
                }
            };
            let base = client
                .post(&url)
                .body(body)
                .header("content-type", endpoint.content_type());
            let request = endpoint.decorate_mcp(base, &rctx);

            let cost_meter = if let Some(store) = &self.cost_store {
                Some(store.start_call(ctx.id, "web_search", endpoint_name, attempt,
                    "mcp", sink.and_then(TraceSink::request_id)).await)
            } else {
                None
            };
            let response = request.send().await;
            if let Some(meter) = cost_meter {
                meter.finish("metering_unavailable").await;
            }
            let response = match response {
                Ok(resp) => resp,
                Err(e) => {
                    tracing::warn!(
                        "MCP 请求发送失败（尝试 {}/{}）: {}",
                        attempt + 1,
                        max_retries,
                        e
                    );
                    Self::emit_attempt(
                        sink,
                        attempt,
                        ctx.id,
                        endpoint_name,
                        None,
                        outcome::NETWORK_ERROR,
                        Some(&e.to_string()),
                        attempt_start,
                    );
                    if !e.is_connect() && e.is_timeout() {
                        return Err(UpstreamTimeoutError { source: e }.into());
                    }
                    avoid_in_request.insert(ctx.id);
                    // 凭据专属代理故障时，跳过该凭据换下一个。
                    let has_own_proxy = ctx
                        .credentials
                        .proxy_url
                        .as_deref()
                        .is_some_and(|u| !u.trim().is_empty());
                    if has_own_proxy {
                        tracing::warn!("凭据 #{} 有专属代理且 MCP 请求失败，跳过该凭据", ctx.id);
                        self.token_manager
                            .report_failure_for_request(ctx.id, None, group);
                    }
                    last_error = Some(e.into());
                    if attempt + 1 < max_retries {
                        sleep(Self::retry_delay(attempt)).await;
                    }
                    continue;
                }
            };

            let status = response.status();
            let rate_limit_error = (status.as_u16() == 429)
                .then(|| UpstreamRateLimitError::from_headers(response.headers()));

            // 成功响应
            if status.is_success() {
                return Ok(McpCallResult {
                    response,
                    in_flight: ctx._in_flight.clone(),
                    credential_id: ctx.id,
                    endpoint: endpoint_name,
                    attempt,
                    started_at: attempt_start,
                });
            }

            // 失败响应
            let body = response.text().await.unwrap_or_default();

            // 402 额度用尽
            if status.as_u16() == 402 && endpoint.is_monthly_request_limit(&body) {
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    endpoint_name,
                    Some(status.as_u16()),
                    outcome::QUOTA_EXHAUSTED,
                    Some(&body),
                    attempt_start,
                );
                let has_available = self
                    .token_manager
                    .report_quota_exhausted_for_request(ctx.id, None, group);
                if !has_available {
                    return Err(NoAvailableCredentialsError::new(format!(
                        "MCP 请求失败（所有凭据已用尽）: {} {}",
                        status, body
                    ))
                    .into());
                }
                last_error = Some(anyhow::anyhow!("MCP 请求失败: {} {}", status, body));
                continue;
            }

            // 400 Bad Request
            if status.as_u16() == 400 {
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    endpoint_name,
                    Some(status.as_u16()),
                    outcome::BAD_REQUEST,
                    Some(&body),
                    attempt_start,
                );
                anyhow::bail!("MCP 请求失败: {} {}", status, body);
            }

            // 账号封禁检测（不限状态码，优先于 401/403/429 分支）
            // 内置检测：JSON reason=TEMPORARILY_SUSPENDED / 文案交叉匹配
            // 自定义检测：suspended_ban_keywords 中任一关键词命中
            if self.token_manager.get_suspended_detection_enabled()
                && (endpoint.is_account_suspended(&body)
                    || self.token_manager.matches_suspended_ban_keywords(&body))
            {
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    endpoint_name,
                    Some(status.as_u16()),
                    outcome::ACCOUNT_SUSPENDED,
                    Some(&body),
                    attempt_start,
                );
                let has_available = self
                    .token_manager
                    .report_suspended_for_request(ctx.id, None, group);
                if !has_available {
                    return Err(NoAvailableCredentialsError::new(format!("MCP 请求失败（所有凭据已用尽）: {} {}", status, body)).into());
                }
                last_error = Some(anyhow::anyhow!("MCP 请求失败（账号封禁）: {} {}", status, body));
                continue;
            }

            // 401/403 凭据问题
            if matches!(status.as_u16(), 401 | 403) {
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    endpoint_name,
                    Some(status.as_u16()),
                    outcome::AUTH_FAILED,
                    Some(&body),
                    attempt_start,
                );

                // token 被上游失效：先尝试 force-refresh，每凭据仅一次机会
                if endpoint.is_bearer_token_invalid(&body) && !force_refreshed.contains(&ctx.id) {
                    force_refreshed.insert(ctx.id);
                    tracing::info!("凭据 #{} token 疑似被上游失效，尝试强制刷新", ctx.id);
                    if Self::handle_force_refresh_result(
                        self.token_manager.force_refresh_token_for(ctx.id).await,
                    )? {
                        tracing::info!("凭据 #{} token 强制刷新成功，重试请求", ctx.id);
                        continue;
                    }
                    tracing::warn!("凭据 #{} token 强制刷新失败，计入失败", ctx.id);
                }

                avoid_in_request.insert(ctx.id);
                let has_available = self
                    .token_manager
                    .report_failure_for_request(ctx.id, None, group);
                if !has_available {
                    return Err(NoAvailableCredentialsError::new(format!(
                        "MCP 请求失败（所有凭据已用尽）: {} {}",
                        status, body
                    ))
                    .into());
                }
                last_error = Some(anyhow::anyhow!("MCP 请求失败: {} {}", status, body));
                continue;
            }

            // 429 账号级限流：冷却当前凭据并故障转移到其它可用账号。
            // 与模型 API 路径一致，仅处理账号级限流；容量类 429 走下方瞬态重试。
            if status.as_u16() == 429
                && self.token_manager.get_account_throttle_failover()
                && endpoint.is_account_rate_limited(&body)
            {
                let min_hits = self.token_manager.get_account_throttle_min_hits();
                let hit_window = std::time::Duration::from_secs(
                    self.token_manager
                        .get_account_throttle_hit_window_secs()
                        .max(1),
                );
                let (hits, should_cool) = self
                    .token_manager
                    .record_account_throttle_hit(ctx.id, hit_window, min_hits);
                if !should_cool {
                    let delay_ms = self.token_manager.get_account_throttle_retry_delay_ms();
                    tracing::warn!(
                        "MCP 请求失败（账号级限流，凭据 #{} 第 {}/{} 次命中，未达冷却阈值，退避 {}ms 后重试，尝试 {}/{}）: {}",
                        ctx.id,
                        hits,
                        min_hits,
                        delay_ms,
                        attempt + 1,
                        max_retries,
                        body
                    );
                    Self::emit_attempt(
                        sink,
                        attempt,
                        ctx.id,
                        endpoint_name,
                        Some(429),
                        outcome::ACCOUNT_THROTTLED,
                        Some(&body),
                        attempt_start,
                    );
                    if delay_ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    }
                    last_error = Some(
                        rate_limit_error
                            .unwrap_or_else(|| UpstreamRateLimitError::new(None))
                            .into(),
                    );
                    continue;
                }
                let cooldown_secs = self
                    .token_manager
                    .get_account_throttle_cooldown_secs()
                    .max(1);
                let cooldown = std::time::Duration::from_secs(cooldown_secs);
                tracing::warn!(
                    "MCP 请求失败（账号级限流，凭据 #{} 累计 {} 次命中，冷却 {}s 并切换，尝试 {}/{}）: {}",
                    ctx.id,
                    hits,
                    cooldown_secs,
                    attempt + 1,
                    max_retries,
                    body
                );
                let remaining = self.token_manager.report_account_throttled_for_request(
                    ctx.id,
                    cooldown,
                    None,
                    group,
                );
                Self::emit_attempt(
                    sink, attempt, ctx.id, endpoint_name, Some(429),
                    outcome::ACCOUNT_THROTTLED, Some(&body), attempt_start,
                );
                let rate_limit_error =
                    account_rate_limit_with_fallback(rate_limit_error, cooldown_secs);
                if remaining == 0 {
                    return Err(rate_limit_error.into());
                }
                last_error = Some(rate_limit_error.into());
                continue;
            }

            // 瞬态错误
            if matches!(status.as_u16(), 408 | 429) || status.is_server_error() {
                tracing::warn!(
                    "MCP 请求失败（上游瞬态错误，尝试 {}/{}）: {} {}",
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    endpoint_name,
                    Some(status.as_u16()),
                    outcome::TRANSIENT,
                    Some(&body),
                    attempt_start,
                );
                last_error = if let Some(rate_limit) = rate_limit_error {
                    if !rate_limit.should_retry_locally() {
                        return Err(rate_limit.into());
                    }
                    Some(rate_limit.into())
                } else {
                    Some(anyhow::anyhow!("MCP 请求失败: {} {}", status, body))
                };
                if attempt + 1 < max_retries {
                    // 429 限流用更长退避；408/5xx 仍用通用快速退避
                    let delay = if status.as_u16() == 429 {
                        Self::retry_delay_throttle(attempt)
                    } else {
                        Self::retry_delay(attempt)
                    };
                    sleep(delay).await;
                }
                continue;
            }

            // 其他 4xx
            if status.is_client_error() {
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    endpoint_name,
                    Some(status.as_u16()),
                    outcome::BAD_REQUEST,
                    Some(&body),
                    attempt_start,
                );
                anyhow::bail!("MCP 请求失败: {} {}", status, body);
            }

            // 兜底
            Self::emit_attempt(
                sink,
                attempt,
                ctx.id,
                endpoint_name,
                Some(status.as_u16()),
                outcome::UNKNOWN,
                Some(&body),
                attempt_start,
            );
            last_error = Some(anyhow::anyhow!("MCP 请求失败: {} {}", status, body));
            if attempt + 1 < max_retries {
                sleep(Self::retry_delay(attempt)).await;
            }
        }

        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!("MCP 请求失败：已达到最大重试次数（{}次）", max_retries)
        }))
    }

    /// 内部方法：带重试逻辑的 API 调用
    ///
    /// 重试策略：
    /// - 每个凭据最多重试 MAX_RETRIES_PER_CREDENTIAL 次
    /// - 总重试次数 = min(凭据数量 × 每凭据重试次数, MAX_TOTAL_RETRIES)
    /// - 硬上限 9 次，避免无限重试
    async fn call_api_with_retry(
        &self,
        request_body: &str,
        is_stream: bool,
        sink: Option<&dyn TraceSink>,
        group: Option<&str>,
    ) -> anyhow::Result<KiroCallResult> {
        // 重试预算按当前请求所属分组的账号数计算，避免小分组按全局账号数获得过多无效重试
        let total_credentials = self.token_manager.total_count_in_group(group).max(1);
        let max_retries = (total_credentials * MAX_RETRIES_PER_CREDENTIAL).min(MAX_TOTAL_RETRIES);
        let mut last_error: Option<anyhow::Error> = None;
        let mut force_refreshed: HashSet<u64> = HashSet::new();
        // 本次请求内报过模型过载或单模型拒绝的账号：重试时换别的健康账号
        let mut overloaded: HashSet<u64> = HashSet::new();
        let mut overload_retries = 0;
        let mut model_refusal_retries = 0;
        let mut responses_rechecked: HashSet<u64> = HashSet::new();
        let mut cred_invocations: HashMap<u64, (String, usize)> = HashMap::new();
        let api_type = if is_stream { "流式" } else { "非流式" };
        // Keep the canonical body: endpoint-specific transformations must run again
        // after stripping history, especially if a later attempt selects another endpoint.
        let mut effective_body: Cow<'_, str> = Cow::Borrowed(request_body);
        let mut stripped_reasoning = false;

        // 尝试从请求体中提取模型与会话标识
        let (model, session_id) = Self::extract_routing_hints(request_body);

        for attempt in 0..max_retries {
            let attempt_start = Instant::now();
            // 获取调用上下文（绑定 index、credentials、token）；同一会话优先沿用上一轮凭据
            let mut ctx = match self
                .token_manager
                .acquire_context_routed_avoiding(
                    model.as_deref(),
                    group,
                    session_id.as_deref(),
                    &overloaded,
                )
                .await
            {
                Ok((c, route)) => {
                    // 只在首次选号时计入命中率并上报 trace；重试轮次的判定受本请求内
                    // 刚发生的失败影响，不代表会话层面的粘性效果。
                    if attempt == 0 {
                        self.token_manager.record_route(&route);
                        if let Some(sink) = sink {
                            sink.on_route(TraceRoute {
                                session_id: session_id.clone(),
                                sticky_outcome: route.sticky_outcome.as_str(),
                                previous_credential_id: route.previous_credential_id,
                            });
                        }
                    }
                    c
                }
                Err(e) => {
                    if is_rate_limit_error(&e) {
                        // 选号阶段的限流：本地 RPM 打满时没有请求发到上游，单独归类；
                        // 其余（如 Token 刷新被上游 429）仍按瞬态错误记。
                        let kind = if is_local_rate_limit(&e) {
                            outcome::LOCAL_RATE_LIMITED
                        } else {
                            outcome::TRANSIENT
                        };
                        Self::emit_attempt(
                            sink, attempt, 0, "", None, kind,
                            Some(&e.to_string()), attempt_start,
                        );
                        return Err(e);
                    }
                    if e.is::<NoAvailableCredentialsError>() {
                        return Err(e);
                    }
                    if let Some(rate_limit) = take_rate_limit_error(&mut last_error) {
                        return Err(rate_limit);
                    }
                    Self::emit_attempt(
                        sink, attempt, 0, "", None, outcome::UNKNOWN,
                        Some(&e.to_string()), attempt_start,
                    );
                    last_error = Some(e);
                    continue;
                }
            };

            // 确保 Enterprise / IdC 账号的真实 profileArn 已解析（流式端点强制要求）
            if let Err(e) = self.ensure_profile_arn(&mut ctx).await {
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    "",
                    None,
                    outcome::TRANSIENT,
                    Some(&e.to_string()),
                    attempt_start,
                );
                if is_rate_limit_error(&e) {
                    return Err(e);
                }
                overloaded.insert(ctx.id);
                last_error = Some(e);
                continue;
            }

            let config = self.token_manager.config();
            let machine_id = machine_id::generate_from_credentials(&ctx.credentials, config);

            let endpoint = match self.endpoint_for(&ctx.credentials) {
                Ok(e) => e,
                Err(e) => {
                    Self::emit_attempt(
                        sink, attempt, ctx.id, "", None, outcome::UNKNOWN,
                        Some(&e.to_string()), attempt_start,
                    );
                    last_error = Some(e);
                    self.token_manager
                        .report_failure_for_request(ctx.id, model.as_deref(), group);
                    continue;
                }
            };
            let endpoint_name = endpoint.name();

            let (invocation_id, sdk_attempt) = {
                let entry = cred_invocations
                    .entry(ctx.id)
                    .or_insert_with(|| (uuid::Uuid::new_v4().to_string(), 0));
                entry.1 = entry.1.saturating_add(1).min(MAX_RETRIES_PER_CREDENTIAL);
                (entry.0.clone(), entry.1)
            };

            let rctx = RequestContext {
                credentials: &ctx.credentials,
                token: &ctx.token,
                machine_id: &machine_id,
                config,
                api_domain: self.token_manager.api_domain(),
                invocation_id: &invocation_id,
                sdk_attempt,
                sdk_max_attempts: MAX_RETRIES_PER_CREDENTIAL,
            };

            let global_proxy = self.token_manager.proxy();
            let effective_proxy = ctx.credentials.effective_proxy(global_proxy.as_ref());
            let responses_eligible = endpoint_name == crate::kiro::endpoint::ide::IDE_ENDPOINT_NAME
                && !ctx.credentials.is_api_key_credential();
            let want_responses = if responses_eligible {
                self.feature_flags
                    .should_use_responses(ctx.id, &rctx, effective_proxy.as_ref())
                    .await
            } else {
                false
            };

            let (use_responses, active_endpoint_name, url, body) = if want_responses {
                match responses_api::build_responses_request_body(
                    &effective_body,
                    ctx.credentials.streaming_profile_arn().as_deref(),
                ) {
                    Ok(resp_body) => (
                        true,
                        "ide_responses",
                        responses_api::build_responses_url(
                            &self.feature_flags.runtime_base_url(&rctx),
                        ),
                        resp_body,
                    ),
                    Err(err) => {
                        tracing::warn!(
                            credential_id = ctx.id,
                            error = %err,
                            "构造 CreateResponse 请求体失败，回退至 generateAssistantResponse"
                        );
                        (
                            false,
                            endpoint_name,
                            endpoint.api_url(&rctx),
                            endpoint.transform_api_body(&effective_body, &rctx),
                        )
                    }
                }
            } else {
                (
                    false,
                    endpoint_name,
                    endpoint.api_url(&rctx),
                    endpoint.transform_api_body(&effective_body, &rctx),
                )
            };

            tracing::debug!("使用端点 [{}] POST {}", active_endpoint_name, url);
            tracing::debug!("实际发送请求体: {}", body);

            // 一次尝试使用同一个 Client；热更新在下一次请求或重试时生效。
            let client = match self.client_for(&ctx.credentials) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(
                        "凭据 #{} 构建 HTTP 客户端失败（尝试 {}/{}）: {}",
                        ctx.id,
                        attempt + 1,
                        max_retries,
                        e
                    );
                    Self::emit_attempt(
                        sink,
                        attempt,
                        ctx.id,
                        active_endpoint_name,
                        None,
                        outcome::NETWORK_ERROR,
                        Some(&e.to_string()),
                        attempt_start,
                    );
                    overloaded.insert(ctx.id);
                    let has_own_proxy = ctx
                        .credentials
                        .proxy_url
                        .as_deref()
                        .is_some_and(|u| !u.trim().is_empty());
                    if has_own_proxy {
                        if let Some(sid) = session_id.as_deref() {
                            self.token_manager.session_affinity().unbind_if_matches(sid, ctx.id);
                        }
                        let has_available = self.token_manager.report_failure_for_request(
                            ctx.id,
                            model.as_deref(),
                            group,
                        );
                        if !has_available {
                            return Err(NoAvailableCredentialsError::new(format!(
                                "{} API 请求失败（所有凭据已用尽）: {}",
                                api_type, e
                            ))
                            .into());
                        }
                        last_error = Some(e);
                        continue;
                    }
                    last_error = Some(e);
                    continue;
                }
            };
            let request = if use_responses {
                let base = client.post(&url).body(body);
                responses_api::decorate_responses_request(base, &rctx)
            } else {
                let base = client
                    .post(&url)
                    .body(body)
                    .header("content-type", endpoint.content_type());
                endpoint.decorate_api(base, &rctx)
            };

            // 打印实际发送的请求头（RUST_LOG=debug 时输出，便于排查问题；敏感认证头必须脱敏）
            let request = request.build().map_err(|e| anyhow::anyhow!("构建请求失败: {}", e))?;
            if tracing::enabled!(tracing::Level::DEBUG) {
                for (k, v) in request.headers() {
                    let name = k.as_str();
                    if name.eq_ignore_ascii_case("authorization")
                        || name.eq_ignore_ascii_case("proxy-authorization")
                        || name.eq_ignore_ascii_case("x-api-key")
                    {
                        tracing::debug!("  header {}: [REDACTED]", k);
                    } else {
                        tracing::debug!("  header {}: {}", k, v.to_str().unwrap_or("<binary>"));
                    }
                }
            }
            let cost_meter = if let Some(store) = &self.cost_store {
                let kind = if sink.is_some() { "api" } else { "admin_test" };
                Some(store.start_call(ctx.id, model.as_deref().unwrap_or(""), active_endpoint_name,
                    attempt, kind, sink.and_then(TraceSink::request_id)).await)
            } else {
                None
            };
            let response = match client.execute(request).await {
                Ok(resp) => resp,
                Err(e) => {
                    if let Some(meter) = cost_meter {
                        meter.finish("network_error").await;
                    }
                    tracing::warn!(
                        "API 请求发送失败（尝试 {}/{}）: {}",
                        attempt + 1,
                        max_retries,
                        e
                    );
                    Self::emit_attempt(
                        sink, attempt, ctx.id, active_endpoint_name, None,
                        outcome::NETWORK_ERROR, Some(&e.to_string()), attempt_start,
                    );
                    // 仅对已建立连接后的上游响应总超时直接返回 504；代理/TCP 连接超时应继续参与凭据故障转移
                    if !e.is_connect() && e.is_timeout() {
                        return Err(UpstreamTimeoutError { source: e }.into());
                    }
                    overloaded.insert(ctx.id);
                    // 凭据专属代理故障时，重试同一凭据无意义，应解绑粘性并跳过该凭据换下一个。
                    let has_own_proxy = ctx.credentials.proxy_url.as_deref()
                        .map_or(false, |u| !u.trim().is_empty());
                    if has_own_proxy {
                        tracing::warn!(
                            "凭据 #{} 有专属代理且网络请求失败，跳过该凭据",
                            ctx.id
                        );
                        if let Some(sid) = session_id.as_deref() {
                            self.token_manager.session_affinity().unbind_if_matches(sid, ctx.id);
                        }
                        self.token_manager
                            .report_failure_for_request(ctx.id, model.as_deref(), group);
                    }

                    last_error = Some(e.into());
                    if attempt + 1 < max_retries {
                        sleep(Self::retry_delay(attempt)).await;
                    }
                    continue;
                }
            };

            let mut status = response.status();
            let mut rate_limit_error = (status.as_u16() == 429)
                .then(|| UpstreamRateLimitError::from_headers(response.headers()));

            // 成功响应
            if status.is_success() {
                Self::emit_attempt(
                    sink, attempt, ctx.id, active_endpoint_name, Some(status.as_u16()),
                    outcome::SUCCESS, None, attempt_start,
                );
                self.token_manager
                    .report_success_for_request(ctx.id, model.as_deref());
                // 上游接受了请求才把会话钉到这个凭据，失败的凭据不会被绑定
                if let Some(session) = session_id.as_deref() {
                    self.token_manager.bind_session(session, ctx.id);
                }
                return Ok(KiroCallResult {
                    response,
                    credential_id: ctx.id,
                    permit: ctx.permit.take(),
                    cost_meter,
                    _in_flight: ctx._in_flight.clone(),
                    wire_format: if use_responses {
                        StreamWireFormat::ResponsesSse
                    } else {
                        StreamWireFormat::BinaryEventStream
                    },
                });
            }

            if let Some(meter) = cost_meter {
                meter.finish("http_error").await;
            }
            let resp_headers = response.headers().clone();
            let mut retry_after = UpstreamRateLimitError::from_headers(&resp_headers);
            // 失败响应：读取 body 用于日志/错误信息
            let mut body = match response.text().await {
                Ok(body) => body,
                Err(error) => {
                    Self::emit_attempt(
                        sink, attempt, ctx.id, active_endpoint_name, Some(status.as_u16()),
                        outcome::NETWORK_ERROR, Some(&error.to_string()), attempt_start,
                    );
                    if error.is_timeout() {
                        return Err(UpstreamTimeoutError { source: error }.into());
                    }
                    return Err(error.into());
                }
            };

            if use_responses {
                let normalized = responses_api::normalize_responses_http_error(
                    status.as_u16(),
                    &resp_headers,
                    &body,
                );
                status = reqwest::StatusCode::from_u16(normalized.status).unwrap_or(status);
                body = normalized.body;
                if let Some(secs) = normalized.retry_after_secs {
                    let rl = UpstreamRateLimitError::new(Some(secs.to_string()));
                    retry_after = rl.clone();
                    if status.as_u16() == 429 {
                        rate_limit_error = Some(rl);
                    }
                }
            }
            let endpoint_name = active_endpoint_name;

            // 模型过载（429 / 5xx + MODEL_TEMPORARILY_UNAVAILABLE）：本次请求内换号重试
            // 至多 MAX_OVERLOAD_RETRIES 次，仍失败再返回 529 overloaded_error。
            // 不做模型级全局冷却：过载通常只落在个别账号/节点上，全局冷却会把一次过载
            // 放大成冷却期内该模型的所有请求都直接失败。
            if (status.as_u16() == 429 || status.is_server_error())
                && is_model_overloaded_body(&body)
            {
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    endpoint_name,
                    Some(status.as_u16()),
                    outcome::TRANSIENT,
                    Some(&body),
                    attempt_start,
                );
                let delay = retry_after.retry_after().unwrap_or("5").to_string();
                overloaded.insert(ctx.id);
                overload_retries += 1;
                // 容量类 429 自动重试关闭时首次即返回，与该开关的既有语义一致
                let retry_disabled = status.as_u16() == 429
                    && !self.token_manager.get_model_api_429_retry_enabled();
                if retry_disabled
                    || overload_retries > MAX_OVERLOAD_RETRIES
                    || attempt + 1 >= max_retries
                {
                    tracing::warn!(
                        "API 请求失败（模型过载，已重试 {} 次，返回 529）: {} {}",
                        overload_retries - 1,
                        status,
                        body
                    );
                    return Err(UpstreamModelUnavailableError { retry_after: delay }.into());
                }
                let can_switch = self.token_manager.has_selectable_excluding(
                    model.as_deref(),
                    group,
                    &overloaded,
                    true,
                );
                tracing::warn!(
                    "API 请求失败（模型过载，凭据 #{}，{}，尝试 {}/{}）: {} {}",
                    ctx.id,
                    if can_switch { "换号重试" } else { "退避后重试" },
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );
                last_error = Some(UpstreamModelUnavailableError { retry_after: delay }.into());
                // 有别的账号可换就立即换；只剩过载过的账号时短暂退避再试
                if !can_switch {
                    sleep(Self::retry_delay(overload_retries)).await;
                }
                continue;
            }

            // 402 Payment Required 且额度用尽：禁用凭据并故障转移
            if status.as_u16() == 402 && endpoint.is_monthly_request_limit(&body) {
                tracing::warn!(
                    "API 请求失败（额度已用尽，禁用凭据并切换，尝试 {}/{}）: {} {}",
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );
                Self::emit_attempt(
                    sink, attempt, ctx.id, endpoint_name, Some(status.as_u16()),
                    outcome::QUOTA_EXHAUSTED, Some(&body), attempt_start,
                );

                let has_available = self.token_manager.report_quota_exhausted_for_request(
                    ctx.id,
                    model.as_deref(),
                    group,
                );
                if !has_available {
                    return Err(NoAvailableCredentialsError::new(format!(
                        "{} API 请求失败（所有凭据已用尽）: {} {}",
                        api_type, status, body
                    ))
                    .into());
                }

                last_error = Some(anyhow::anyhow!(
                    "{} API 请求失败: {} {}",
                    api_type,
                    status,
                    body
                ));
                continue;
            }

            // 400 Bad Request - 请求问题，重试/切换凭据无意义
            if status.as_u16() == 400 {
                Self::emit_attempt(
                    sink, attempt, ctx.id, endpoint_name, Some(400),
                    outcome::BAD_REQUEST, Some(&body), attempt_start,
                );
                if body.contains("CONTENT_LENGTH_EXCEEDS_THRESHOLD") {
                    return Err(UpstreamContextOverflowError.into());
                }
                // Only a recognized history-signature failure in `compatible` mode can recover
                // by removing history reasoning. In `strict` mode we surface HTTP 400 to match
                // official Anthropic signature verification without penalizing the credential.
                if self.token_manager.thinking_signature_verification()
                    == crate::model::config::ThinkingSignatureVerification::Compatible
                    && !stripped_reasoning
                    && attempt + 1 < max_retries
                    && is_thinking_signature_invalid(&body)
                    && let Some(stripped_body) = strip_history_reasoning_content(&effective_body)
                {
                    effective_body = Cow::Owned(stripped_body);
                    stripped_reasoning = true;
                    last_error = Some(anyhow::anyhow!(
                        "{} API 请求失败: {} {}", api_type, status, body
                    ));
                    tracing::warn!(
                        "上游拒绝历史思考签名，移除 history reasoningContent 后重试一次"
                    );
                    continue;
                }
                // 单号运行期掉模型自愈（如某号突然失去 Opus 权限返回 `400 INVALID_MODEL_ID`）：
                // 仅局部屏蔽该账号上的该模型并解绑本会话粘性，不禁用整个账号（剩余 Sonnet 额度可继续用）；
                // 若池内还有其他支持该模型的健康账号，就在本次请求内无缝换号重试。
                if endpoint.is_model_not_supported(&body)
                    && let Some(ref req_model) = model
                {
                    self.token_manager.report_model_refused_for_request(
                        ctx.id,
                        req_model,
                        session_id.as_deref(),
                    );
                    overloaded.insert(ctx.id);
                    model_refusal_retries += 1;
                    let can_switch = model_refusal_retries <= MAX_MODEL_REFUSAL_RETRIES
                        && attempt + 1 < max_retries
                        && self.token_manager.has_selectable_excluding(
                            model.as_deref(),
                            group,
                            &overloaded,
                            true,
                        );
                    if can_switch {
                        tracing::warn!(
                            credential_id = ctx.id,
                            model = %req_model,
                            attempt = attempt + 1,
                            max_retries,
                            "API 请求失败（凭据 #{} 不支持/已掉模型 {}，已局部拉黑该模型并换号重试）: {} {}",
                            ctx.id,
                            req_model,
                            status,
                            body
                        );
                        last_error = Some(anyhow::anyhow!(
                            "{} API 请求失败: {} {}",
                            api_type,
                            status,
                            body
                        ));
                        continue;
                    }
                }
                anyhow::bail!("{} API 请求失败: {} {}", api_type, status, body);
            }

            // 账号封禁检测（不限状态码，优先于 401/403/429 分支）
            if self.token_manager.get_suspended_detection_enabled()
                && (endpoint.is_account_suspended(&body)
                    || self.token_manager.matches_suspended_ban_keywords(&body))
            {
                tracing::error!(
                    "API 请求失败（账号被封禁，禁用凭据 #{} 并切换，尝试 {}/{}）: {} {}",
                    ctx.id,
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );
                Self::emit_attempt(
                    sink, attempt, ctx.id, endpoint_name, Some(status.as_u16()),
                    outcome::ACCOUNT_SUSPENDED, Some(&body), attempt_start,
                );

                let has_available = self.token_manager.report_suspended_for_request(
                    ctx.id,
                    model.as_deref(),
                    group,
                );
                if !has_available {
                    return Err(NoAvailableCredentialsError::new(format!(
                        "{} API 请求失败（所有凭据已用尽）: {} {}", api_type, status, body
                    )).into());
                }
                last_error = Some(anyhow::anyhow!(
                    "{} API 请求失败（账号封禁）: {} {}",
                    api_type,
                    status,
                    body
                ));
                continue;
            }

            // 401/403 - 更可能是凭据/权限问题：计入失败并允许故障转移
            if matches!(status.as_u16(), 401 | 403) {
                tracing::warn!(
                    "API 请求失败（可能为凭据错误，尝试 {}/{}）: {} {}",
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );
                Self::emit_attempt(
                    sink, attempt, ctx.id, endpoint_name, Some(status.as_u16()),
                    outcome::AUTH_FAILED, Some(&body), attempt_start,
                );

                // token 被上游失效：先尝试 force-refresh，每凭据仅一次机会；
                // CreateResponse (/v1/responses) 的 401 文案可能与旧端点不同，同样允许一次强制刷新。
                let bearer_invalid = endpoint.is_bearer_token_invalid(&body)
                    || (use_responses
                        && status.as_u16() == 401
                        && !ctx.credentials.is_api_key_credential());
                if bearer_invalid && !force_refreshed.contains(&ctx.id) {
                    force_refreshed.insert(ctx.id);
                    tracing::info!("凭据 #{} token 疑似被上游失效，尝试强制刷新", ctx.id);
                    if Self::handle_force_refresh_result(
                        self.token_manager.force_refresh_token_for(ctx.id).await,
                    )? {
                        tracing::info!("凭据 #{} token 强制刷新成功，重试请求", ctx.id);
                        continue;
                    }
                    tracing::warn!("凭据 #{} token 强制刷新失败，计入失败", ctx.id);
                }

                overloaded.insert(ctx.id);
                if let Some(sid) = session_id.as_deref() {
                    self.token_manager.session_affinity().unbind_if_matches(sid, ctx.id);
                }
                let has_available =
                    self.token_manager
                        .report_failure_for_request(ctx.id, model.as_deref(), group);
                if !has_available {
                    return Err(NoAvailableCredentialsError::new(format!(
                        "{} API 请求失败（所有凭据已用尽）: {} {}",
                        api_type, status, body
                    ))
                    .into());
                }

                last_error = Some(anyhow::anyhow!(
                    "{} API 请求失败: {} {}",
                    api_type,
                    status,
                    body
                ));
                continue;
            }

            if status.as_u16() == 429 {
                // 旧端点收到 USER_REQUEST_RATE_EXCEEDED 时，绕过 TTL 强制复查一次
                // GET /featureConfiguration：若 AWS 已将该账号迁入 CreateResponse 实验，
                // 立即在同一请求内切走 POST /v1/responses，不误伤账号进入 429 冷却。
                if !use_responses
                    && responses_eligible
                    && attempt + 1 < max_retries
                    && !responses_rechecked.contains(&ctx.id)
                    && responses_api::is_user_request_rate_exceeded(&body)
                {
                    responses_rechecked.insert(ctx.id);
                    if self
                        .feature_flags
                        .recheck_use_responses(ctx.id, &rctx, effective_proxy.as_ref())
                        .await
                    {
                        tracing::info!(
                            credential_id = ctx.id,
                            "凭据 #{} 在旧端点收到 429 USER_REQUEST_RATE_EXCEEDED，实时复查 /featureConfiguration 已启用 CreateResponse (/v1/responses)，立即切走新协议重试",
                            ctx.id
                        );
                        Self::emit_attempt(
                            sink,
                            attempt,
                            ctx.id,
                            endpoint_name,
                            Some(429),
                            outcome::TRANSIENT,
                            Some(&body),
                            attempt_start,
                        );
                        last_error = Some(
                            rate_limit_error
                                .unwrap_or_else(|| UpstreamRateLimitError::new(None))
                                .into(),
                        );
                        continue;
                    }
                }

                let account_rate_limited = endpoint.is_account_rate_limited(&body);
                match model_api_429_action(
                    account_rate_limited,
                    self.token_manager.get_account_throttle_failover(),
                    self.token_manager.get_model_api_429_retry_enabled(),
                ) {
                    ModelApi429Action::Failover => {
                        let min_hits = self.token_manager.get_account_throttle_min_hits();
                        let hit_window = std::time::Duration::from_secs(
                            self.token_manager
                                .get_account_throttle_hit_window_secs()
                                .max(1),
                        );
                        let (hits, should_cool) = self
                            .token_manager
                            .record_account_throttle_hit(ctx.id, hit_window, min_hits);
                        if !should_cool {
                            let delay_ms =
                                self.token_manager.get_account_throttle_retry_delay_ms();
                            tracing::warn!(
                                "API 请求失败（账号级限流，凭据 #{} 第 {}/{} 次命中，未达冷却阈值，退避 {}ms 后重试，尝试 {}/{}）: {}",
                                ctx.id,
                                hits,
                                min_hits,
                                delay_ms,
                                attempt + 1,
                                max_retries,
                                body
                            );
                            Self::emit_attempt(
                                sink,
                                attempt,
                                ctx.id,
                                endpoint_name,
                                Some(429),
                                outcome::ACCOUNT_THROTTLED,
                                Some(&body),
                                attempt_start,
                            );
                            if delay_ms > 0 {
                                tokio::time::sleep(std::time::Duration::from_millis(delay_ms))
                                    .await;
                            }
                            last_error = Some(
                                rate_limit_error
                                    .unwrap_or_else(|| UpstreamRateLimitError::new(None))
                                    .into(),
                            );
                            continue;
                        }
                        let cooldown_secs = self
                            .token_manager
                            .get_account_throttle_cooldown_secs()
                            .max(1);
                        let cooldown = std::time::Duration::from_secs(cooldown_secs);
                        tracing::warn!(
                            "API 请求失败（账号级限流，凭据 #{} 累计 {} 次命中，冷却 {}s 并切换，尝试 {}/{}）: {}",
                            ctx.id,
                            hits,
                            cooldown_secs,
                            attempt + 1,
                            max_retries,
                            body
                        );

                        let remaining = self
                            .token_manager
                            .report_account_throttled_for_request(
                                ctx.id,
                                cooldown,
                                model.as_deref(),
                                group,
                            );
                        Self::emit_attempt(
                            sink, attempt, ctx.id, endpoint_name, Some(429),
                            outcome::ACCOUNT_THROTTLED, Some(&body), attempt_start,
                        );
                        // Retry-After 约束的是刚被限流的账号；故障转移开启时仍可立即
                        // 尝试其它账号。若最终无账号可用，则把上游值或本地冷却时间
                        // 返回客户端。
                        let rate_limit_error =
                            account_rate_limit_with_fallback(rate_limit_error, cooldown_secs);
                        if remaining == 0 {
                            return Err(rate_limit_error.into());
                        }
                        last_error = Some(rate_limit_error.into());
                        continue;
                    }
                    ModelApi429Action::Return => {
                        let outcome = if account_rate_limited {
                            outcome::ACCOUNT_THROTTLED
                        } else {
                            outcome::TRANSIENT
                        };
                        let reason = if account_rate_limited {
                            "账号级限流但故障转移已关闭"
                        } else {
                            "普通 429 自动重试已关闭"
                        };
                        tracing::warn!(
                            "API 请求失败（{}，直接返回客户端）: {} {}",
                            reason,
                            status,
                            body
                        );
                        Self::emit_attempt(
                            sink, attempt, ctx.id, endpoint_name, Some(429),
                            outcome, Some(&body), attempt_start,
                        );
                        return Err(rate_limit_error
                            .unwrap_or_else(|| UpstreamRateLimitError::new(None))
                            .into());
                    }
                    ModelApi429Action::RetryCurrent => {}
                }
            }

            // 客户端请求格式错误（messages 数组违反协议）：根因在调用方，重试无意义
            // 上游常以 5xx 返回，必须在下方"瞬态错误重试"分支之前拦截，否则会被当作
            // 上游故障重试 max_retries 次，把一个坏请求放大成多次 503（503 风暴）。
            // 直接终止：不重试、不切换凭据、不计入凭据失败。
            if endpoint.is_client_validation_error(&body) {
                tracing::warn!(
                    "API 请求失败（客户端请求格式错误，不重试）: {} {}",
                    status,
                    body
                );
                Self::emit_attempt(
                    sink, attempt, ctx.id, endpoint_name, Some(status.as_u16()),
                    outcome::BAD_REQUEST, Some(&body), attempt_start,
                );
                anyhow::bail!("{} API 请求失败: {} {}", api_type, status, body);
            }

            // 524 / gateway timeout：上游边缘层超时，继续在本次请求内重试通常只会
            // 放大客户端等待时间和 Claude 端 Retrying 轮数；快速返回，让客户端下一次调用
            // 重新建连。
            if status.as_u16() == 524 || endpoint.is_gateway_timeout(&body) {
                tracing::warn!(
                    "API 请求失败（上游网关超时，不重试）: {} {}",
                    status,
                    body
                );
                Self::emit_attempt(
                    sink,
                    attempt,
                    ctx.id,
                    endpoint_name,
                    Some(status.as_u16()),
                    outcome::TRANSIENT,
                    Some(&body),
                    attempt_start,
                );
                anyhow::bail!("{} API 请求失败: {} {}", api_type, status, body);
            }

            // 走到这里的 429 是已允许自动重试的容量类错误；不禁用或切换凭据。
            // 408/5xx 同样维持既有的当前凭据重试行为。
            if matches!(status.as_u16(), 408 | 429) || status.is_server_error() {
                tracing::warn!(
                    "API 请求失败（上游瞬态错误，尝试 {}/{}）: {} {}",
                    attempt + 1,
                    max_retries,
                    status,
                    body
                );
                Self::emit_attempt(
                    sink, attempt, ctx.id, endpoint_name, Some(status.as_u16()),
                    outcome::TRANSIENT, Some(&body), attempt_start,
                );
                last_error = if let Some(rate_limit) = rate_limit_error {
                    if !rate_limit.should_retry_locally() {
                        return Err(rate_limit.into());
                    }
                    Some(rate_limit.into())
                } else {
                    Some(anyhow::anyhow!(
                        "{} API 请求失败: {} {}",
                        api_type,
                        status,
                        body
                    ))
                };
                if attempt + 1 < max_retries {
                    // 429 限流用更长退避给账号配额恢复时间；408/5xx 仍用通用快速退避
                    let delay = if status.as_u16() == 429 {
                        Self::retry_delay_throttle(attempt)
                    } else {
                        Self::retry_delay(attempt)
                    };
                    sleep(delay).await;
                }
                continue;
            }

            // 其他 4xx - 通常为请求/配置问题：直接返回，不计入凭据失败
            if status.is_client_error() {
                Self::emit_attempt(
                    sink, attempt, ctx.id, endpoint_name, Some(status.as_u16()),
                    outcome::BAD_REQUEST, Some(&body), attempt_start,
                );
                anyhow::bail!("{} API 请求失败: {} {}", api_type, status, body);
            }

            // 兜底：当作可重试的瞬态错误处理（不切换凭据）
            tracing::warn!(
                "API 请求失败（未知错误，尝试 {}/{}）: {} {}",
                attempt + 1,
                max_retries,
                status,
                body
            );
            Self::emit_attempt(
                sink, attempt, ctx.id, endpoint_name, Some(status.as_u16()),
                outcome::UNKNOWN, Some(&body), attempt_start,
            );
            last_error = Some(anyhow::anyhow!(
                "{} API 请求失败: {} {}",
                api_type,
                status,
                body
            ));
            if attempt + 1 < max_retries {
                sleep(Self::retry_delay(attempt)).await;
            }
        }

        // 所有重试都失败
        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!(
                "{} API 请求失败：已达到最大重试次数（{}次）",
                api_type,
                max_retries
            )
        }))
    }

    /// 对指定凭据执行一次零积分 AWS 封号实时预探针。
    ///
    /// 使用刻意不存在的 [`SUSPENSION_PROBE_MODEL_ID`] 发起最小化对话请求：
    /// - 健康账号返回 `400 INVALID_MODEL_ID`（0 积分）；
    /// - 封禁账号返回 `403 TEMPORARILY_SUSPENDED` / 命中自定义封号关键词；
    /// - 401 时若为 token 失效则尝试强制刷新并重试一次；
    /// - 网络/代理/超时/429/5xx 等返回 `Inconclusive`，绝不误伤健康账号。
    pub async fn probe_credential_suspension(&self, id: u64) -> SuspensionProbeOutcome {
        const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
        let started = Instant::now();

        let make_outcome = |status: SuspensionProbeStatus,
                            http_status: Option<u16>,
                            detail: Option<String>| {
            SuspensionProbeOutcome {
                credential_id: id,
                status,
                http_status,
                detail,
                latency_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            }
        };

        let mut retried_refresh = false;
        let mut retried_responses_recheck = false;
        loop {
            let mut ctx = match self.token_manager.acquire_probe_context_for(id).await {
                Ok(ctx) => ctx,
                Err(err) => {
                    let msg = err.to_string();
                    let status = if err.is::<crate::kiro::token_manager::RefreshTokenInvalidError>()
                        || msg.contains("invalid_grant")
                    {
                        SuspensionProbeStatus::AuthFailed
                    } else {
                        SuspensionProbeStatus::Inconclusive
                    };
                    return make_outcome(status, None, Some(msg));
                }
            };

            let _ = self.ensure_profile_arn(&mut ctx).await;

            let endpoint = match self.endpoint_for(&ctx.credentials) {
                Ok(e) => e,
                Err(err) => {
                    return make_outcome(
                        SuspensionProbeStatus::Inconclusive,
                        None,
                        Some(err.to_string()),
                    );
                }
            };

            let client = match self.client_for(&ctx.credentials) {
                Ok(c) => c,
                Err(err) => {
                    return make_outcome(
                        SuspensionProbeStatus::Inconclusive,
                        None,
                        Some(err.to_string()),
                    );
                }
            };

            let conversation_state =
                crate::kiro::model::requests::conversation::ConversationState::new(
                    uuid::Uuid::new_v4().to_string(),
                )
                .with_agent_continuation_id(uuid::Uuid::new_v4().to_string())
                .with_agent_task_type("vibe")
                .with_chat_trigger_type("MANUAL")
                .with_current_message(
                    crate::kiro::model::requests::conversation::CurrentMessage::new(
                        crate::kiro::model::requests::conversation::UserInputMessage::new(
                            "hi",
                            SUSPENSION_PROBE_MODEL_ID,
                        )
                        .with_origin("AI_EDITOR"),
                    ),
                );
            let raw_body = match serde_json::to_string(
                &crate::kiro::model::requests::kiro::KiroRequest {
                    conversation_state,
                    profile_arn: None,
                    additional_model_request_fields: None,
                },
            ) {
                Ok(b) => b,
                Err(err) => {
                    return make_outcome(
                        SuspensionProbeStatus::Inconclusive,
                        None,
                        Some(err.to_string()),
                    );
                }
            };

            let config = self.token_manager.config();
            let machine_id = machine_id::generate_from_credentials(&ctx.credentials, config);
            let invocation_id = uuid::Uuid::new_v4().to_string();
            let rctx = RequestContext {
                credentials: &ctx.credentials,
                token: &ctx.token,
                machine_id: &machine_id,
                config,
                api_domain: self.token_manager.api_domain(),
                invocation_id: &invocation_id,
                sdk_attempt: 1,
                sdk_max_attempts: 1,
            };
            let responses_eligible =
                endpoint.name() == crate::kiro::endpoint::ide::IDE_ENDPOINT_NAME
                    && !ctx.credentials.is_api_key_credential();
            let global_proxy = self.token_manager.proxy();
            let effective_proxy = ctx.credentials.effective_proxy(global_proxy.as_ref());
            let want_responses = responses_eligible
                && self
                    .feature_flags
                    .should_use_responses(id, &rctx, effective_proxy.as_ref())
                    .await;
            let (use_responses, url, body) = if want_responses {
                match responses_api::build_responses_request_body(
                    &raw_body,
                    ctx.credentials.streaming_profile_arn().as_deref(),
                ) {
                    Ok(converted) => (
                        true,
                        responses_api::build_responses_url(&self.feature_flags.runtime_base_url(&rctx)),
                        converted,
                    ),
                    Err(_) => (
                        false,
                        endpoint.api_url(&rctx),
                        endpoint.transform_api_body(&raw_body, &rctx),
                    ),
                }
            } else {
                (
                    false,
                    endpoint.api_url(&rctx),
                    endpoint.transform_api_body(&raw_body, &rctx),
                )
            };
            let req_builder = if use_responses {
                responses_api::decorate_responses_request(client.post(&url).body(body), &rctx)
            } else {
                endpoint.decorate_api(
                    client
                        .post(&url)
                        .body(body)
                        .header("content-type", endpoint.content_type()),
                    &rctx,
                )
            };
            let request = match req_builder.build() {
                Ok(r) => r,
                Err(err) => {
                    return make_outcome(
                        SuspensionProbeStatus::Inconclusive,
                        None,
                        Some(format!("构建预探针请求失败: {err}")),
                    );
                }
            };

            let response = match tokio::time::timeout(PROBE_TIMEOUT, client.execute(request)).await {
                Ok(Ok(resp)) => resp,
                Ok(Err(err)) => {
                    return make_outcome(
                        SuspensionProbeStatus::Inconclusive,
                        None,
                        Some(err.to_string()),
                    );
                }
                Err(_) => {
                    return make_outcome(
                        SuspensionProbeStatus::Inconclusive,
                        None,
                        Some("封号预探针请求超时".to_string()),
                    );
                }
            };

            let mut status_code = response.status().as_u16();
            let resp_headers = response.headers().clone();
            let mut resp_body = match tokio::time::timeout(PROBE_TIMEOUT, response.text()).await {
                Ok(Ok(text)) => text,
                Ok(Err(err)) => {
                    return make_outcome(
                        SuspensionProbeStatus::Inconclusive,
                        Some(status_code),
                        Some(err.to_string()),
                    );
                }
                Err(_) => {
                    return make_outcome(
                        SuspensionProbeStatus::Inconclusive,
                        Some(status_code),
                        Some("读取预探针响应体超时".to_string()),
                    );
                }
            };

            if use_responses && !(200..300).contains(&status_code) {
                let normalized = responses_api::normalize_responses_http_error(
                    status_code,
                    &resp_headers,
                    &resp_body,
                );
                status_code = normalized.status;
                resp_body = normalized.body;
            }

            // 已迁入 CreateResponse 的账号在旧端点会返回 429 USER_REQUEST_RATE_EXCEEDED，
            // 实时复查 /featureConfiguration 后切至 /v1/responses 重探一次，避免误判为 Inconclusive。
            if !use_responses
                && status_code == 429
                && responses_eligible
                && !retried_responses_recheck
                && responses_api::is_user_request_rate_exceeded(&resp_body)
            {
                retried_responses_recheck = true;
                if self
                    .feature_flags
                    .recheck_use_responses(id, &rctx, effective_proxy.as_ref())
                    .await
                {
                    continue;
                }
            }

            // 若 401 且为 OAuth token 失效，尝试强制刷新一次再探，避免过期 token 掩盖真实封禁状态
            if status_code == 401
                && !retried_refresh
                && !ctx.credentials.is_api_key_credential()
                && (use_responses || endpoint.is_bearer_token_invalid(&resp_body))
            {
                retried_refresh = true;
                if self.token_manager.force_refresh_token_for(id).await.is_ok() {
                    continue;
                }
            }

            let is_suspended = endpoint.is_account_suspended(&resp_body)
                || self.token_manager.matches_suspended_ban_keywords(&resp_body);
            let verdict = classify_suspension_probe_response(status_code, &resp_body, is_suspended);
            let detail = match verdict {
                SuspensionProbeStatus::Healthy => None,
                _ => truncate_snippet(&resp_body),
            };
            return make_outcome(verdict, Some(status_code), detail);
        }
    }

    /// 向 trace sink 上报一跳结果（sink 为 None 时无开销）
    #[allow(clippy::too_many_arguments)]
    fn emit_attempt(
        sink: Option<&dyn TraceSink>,
        attempt: usize,
        credential_id: u64,
        endpoint: &str,
        http_status: Option<u16>,
        outcome: &str,
        error_body: Option<&str>,
        started: Instant,
    ) {
        let Some(sink) = sink else { return };
        sink.on_attempt(TraceAttempt {
            attempt: attempt as u32,
            credential_id,
            endpoint: endpoint.to_string(),
            http_status,
            outcome: outcome.to_string(),
            error_snippet: error_body.and_then(truncate_snippet),
            duration_ms: started.elapsed().as_millis() as u64,
        });
    }

    /// 一次解析同时取出调度需要的两个提示：
    /// - 模型 id（`conversationState.currentMessage.userInputMessage.modelId`），用于按模型过滤凭据
    /// - 会话 id（`conversationState.conversationId`），用于会话粘性路由
    fn extract_routing_hints(request_body: &str) -> (Option<String>, Option<String>) {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RoutingUserInput {
            model_id: Option<String>,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RoutingCurrentMessage {
            user_input_message: Option<RoutingUserInput>,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RoutingState {
            conversation_id: Option<String>,
            current_message: Option<RoutingCurrentMessage>,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RoutingEnvelope {
            conversation_state: Option<RoutingState>,
        }

        let Ok(env) = serde_json::from_str::<RoutingEnvelope>(request_body) else {
            return (None, None);
        };
        let Some(state) = env.conversation_state else {
            return (None, None);
        };
        let model = state
            .current_message
            .and_then(|m| m.user_input_message)
            .and_then(|u| u.model_id);
        let session = state
            .conversation_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        (model, session)
    }

    fn retry_delay(attempt: usize) -> Duration {
        // 指数退避 + 少量抖动，避免上游抖动时放大故障
        const BASE_MS: u64 = 200;
        const MAX_MS: u64 = 2_000;
        let exp = BASE_MS.saturating_mul(2u64.saturating_pow(attempt.min(6) as u32));
        let backoff = exp.min(MAX_MS);
        let jitter_max = (backoff / 4).max(1);
        let jitter = fastrand::u64(0..=jitter_max);
        Duration::from_millis(backoff.saturating_add(jitter))
    }

    /// 429 限流专用退避：比通用退避更长。
    ///
    /// 上游 429（SERVICE_REQUEST_RATE_EXCEEDED）是账号级速率配额耗尽，需要更长
    /// 时间恢复；用通用的 ≤2s 快速退避只会让请求在配额恢复前反复撞墙、持续触顶。
    /// 这里 base 1s、封顶 8s，给账号配额留出恢复窗口。
    fn retry_delay_throttle(attempt: usize) -> Duration {
        const BASE_MS: u64 = 1_000;
        const MAX_MS: u64 = 8_000;
        let exp = BASE_MS.saturating_mul(2u64.saturating_pow(attempt.min(6) as u32));
        let backoff = exp.min(MAX_MS);
        let jitter_max = (backoff / 4).max(1);
        let jitter = fastrand::u64(0..=jitter_max);
        Duration::from_millis(backoff.saturating_add(jitter))
    }

    /// 返回是否刷新成功；类型化刷新 429 原样传播，其他刷新失败交回调用方按认证失败处理。
    fn handle_force_refresh_result(result: anyhow::Result<()>) -> anyhow::Result<bool> {
        match result {
            Ok(()) => Ok(true),
            Err(error) if is_rate_limit_error(&error) => Err(error),
            Err(_) => Ok(false),
        }
    }
}

/// Match an explicit upstream error code, not arbitrary words in an error message.
/// A generic invalid signature may refer to authentication and must not mutate history.
fn is_thinking_signature_invalid(body: &str) -> bool {
    const CODE: &str = "THINKING_SIGNATURE_INVALID";
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return body.trim() == CODE;
    };
    ["reason", "code", "__type"]
        .iter()
        .any(|key| value.get(key).and_then(|v| v.as_str()) == Some(CODE))
}

/// Remove only native reasoning from history assistant messages. Preserve current
/// input, effort, tools, routing metadata and all other history fields unchanged.
fn strip_history_reasoning_content(request_body: &str) -> Option<String> {
    let mut value: serde_json::Value = serde_json::from_str(request_body).ok()?;
    let history = value.get_mut("conversationState")?.get_mut("history")?.as_array_mut()?;
    let mut changed = false;
    for message in history {
        if let Some(assistant) = message
            .get_mut("assistantResponseMessage")
            .and_then(|value| value.as_object_mut())
        {
            changed |= assistant.remove("reasoningContent").is_some();
        }
    }
    changed.then(|| serde_json::to_string(&value).ok()).flatten()
}

fn is_rate_limit_error(error: &anyhow::Error) -> bool {
    error.downcast_ref::<UpstreamRateLimitError>().is_some()
}

fn is_local_rate_limit(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<UpstreamRateLimitError>()
        .is_some_and(UpstreamRateLimitError::is_local)
}

fn take_rate_limit_error(last_error: &mut Option<anyhow::Error>) -> Option<anyhow::Error> {
    if last_error
        .as_ref()
        .is_some_and(|error| error.downcast_ref::<UpstreamRateLimitError>().is_some())
    {
        last_error.take()
    } else {
        None
    }
}

fn model_api_429_action(
    account_rate_limited: bool,
    failover_enabled: bool,
    ordinary_retry_enabled: bool,
) -> ModelApi429Action {
    if account_rate_limited {
        if failover_enabled {
            ModelApi429Action::Failover
        } else {
            ModelApi429Action::Return
        }
    } else if ordinary_retry_enabled {
        ModelApi429Action::RetryCurrent
    } else {
        ModelApi429Action::Return
    }
}

/// 账号级 429 最终返回客户端时，缺少上游 Retry-After 则补上本地冷却时间。
fn account_rate_limit_with_fallback(
    rate_limit: Option<UpstreamRateLimitError>,
    cooldown_secs: u64,
) -> UpstreamRateLimitError {
    match rate_limit {
        Some(error) if error.retry_after().is_some() => error,
        _ => UpstreamRateLimitError::new(Some(cooldown_secs.to_string())),
    }
}

#[cfg(test)]
mod rate_limit_tests {
    use super::*;

    #[test]
    fn mcp_validation_treats_caller_accepted_errors_as_success() {
        fn is_no_results(error: &anyhow::Error) -> bool {
            error.to_string().contains("Tool returned no results")
        }

        let valid: anyhow::Result<()> = Ok(());
        let no_results: anyhow::Result<()> = Err(anyhow::anyhow!("Tool returned no results"));
        let malformed: anyhow::Result<()> = Err(anyhow::anyhow!("invalid JSON"));

        assert_eq!(
            KiroProvider::mcp_validation_outcome(&valid, is_no_results),
            outcome::SUCCESS
        );
        assert_eq!(
            KiroProvider::mcp_validation_outcome(&no_results, is_no_results),
            outcome::SUCCESS
        );
        assert_eq!(
            KiroProvider::mcp_validation_outcome(&malformed, is_no_results),
            outcome::UNKNOWN
        );
    }

    #[test]
    fn preserves_typed_rate_limit_when_later_credential_selection_fails() {
        let mut last_error = Some(anyhow::Error::new(UpstreamRateLimitError::new(Some(
            "45".to_string(),
        ))));

        // A concurrent request may cool the final credential before the next acquisition.
        // The earlier upstream 429 must win over the later generic selection failure.
        let returned = take_rate_limit_error(&mut last_error)
            .unwrap_or_else(|| anyhow::anyhow!("所有凭据均已禁用"));

        let rate_limit = returned
            .downcast_ref::<UpstreamRateLimitError>()
            .expect("应保留最初的类型化 429");
        assert_eq!(rate_limit.retry_after(), Some("45"));
        assert!(last_error.is_none());
    }

    #[test]
    fn does_not_relabel_generic_error_as_rate_limit() {
        let mut last_error = Some(anyhow::anyhow!("所有凭据均已禁用"));
        assert!(take_rate_limit_error(&mut last_error).is_none());
        assert!(last_error.is_some());
    }

    #[test]
    fn account_rate_limit_uses_cooldown_when_retry_after_is_missing() {
        let error = account_rate_limit_with_fallback(
            Some(UpstreamRateLimitError::new(None)),
            300,
        );

        assert_eq!(error.retry_after(), Some("300"));
    }

    #[test]
    fn account_rate_limit_preserves_explicit_upstream_retry_after() {
        let error = account_rate_limit_with_fallback(
            Some(UpstreamRateLimitError::new(Some("90".to_string()))),
            300,
        );

        assert_eq!(error.retry_after(), Some("90"));
    }

    #[test]
    fn account_rate_limit_only_uses_failover_switch() {
        assert_eq!(
            model_api_429_action(true, true, false),
            ModelApi429Action::Failover
        );
        assert_eq!(
            model_api_429_action(true, false, true),
            ModelApi429Action::Return
        );
    }

    #[test]
    fn ordinary_rate_limit_only_uses_retry_switch() {
        assert_eq!(
            model_api_429_action(false, false, true),
            ModelApi429Action::RetryCurrent
        );
        assert_eq!(
            model_api_429_action(false, true, false),
            ModelApi429Action::Return
        );
    }

    #[test]
    fn force_refresh_rate_limit_is_propagated_instead_of_counted_as_auth_failure() {
        let error = anyhow::Error::new(UpstreamRateLimitError::new(Some("60".to_string())));
        let returned = KiroProvider::handle_force_refresh_result(Err(error))
            .expect_err("强制刷新 429 应立即传播");

        let rate_limit = returned
            .downcast_ref::<UpstreamRateLimitError>()
            .expect("应保留类型化 429");
        assert_eq!(rate_limit.retry_after(), Some("60"));
    }

    #[test]
    fn generic_force_refresh_failure_remains_an_auth_failure() {
        let outcome = KiroProvider::handle_force_refresh_result(Err(anyhow::anyhow!(
            "invalid refresh token",
        )))
        .unwrap();
        assert!(!outcome);
    }

    #[test]
    fn current_acquire_rate_limit_is_detected_before_outer_retry() {
        let error = anyhow::Error::new(UpstreamRateLimitError::new(Some("30".to_string())));
        assert!(is_rate_limit_error(&error));
    }
}

#[cfg(test)]
mod history_reasoning_retry_tests {
    use super::*;
    use axum::{Router, body::Bytes, http::StatusCode};
    use serde_json::{Value, json};

    fn request_body() -> Value {
        json!({
            "conversationState": {
                "conversationId": "test-reasoning-session",
                "currentMessage": {"userInputMessage": {"content": "continue", "modelId": "claude-opus-5.5"}},
                "history": [
                    {"userInputMessage": {"content": "hello", "reasoningContent": "untouched"}},
                    {"assistantResponseMessage": {"content": "answer", "toolUses": [{"toolUseId": "tool-1"}], "reasoningContent": {"reasoningText": {"text": "private", "signature": "old"}}}},
                    {"assistantResponseMessage": {"content": " ", "reasoningContent": {"redactedContent": "sealed"}}}
                ]
            },
            "additionalModelRequestFields": {"output_config": {"effort": "high"}},
            "profileArn": "original-profile"
        })
    }

    #[test]
    fn detection_requires_explicit_thinking_signature_code() {
        for body in [
            r#"{"reason":"THINKING_SIGNATURE_INVALID"}"#,
            r#"{"code":"THINKING_SIGNATURE_INVALID"}"#,
            r#"{"__type":"THINKING_SIGNATURE_INVALID"}"#,
            "THINKING_SIGNATURE_INVALID",
        ] {
            assert!(is_thinking_signature_invalid(body), "{body}");
        }
        for body in [
            r#"{"reason":"INVALID_SIGNATURE"}"#,
            r#"{"message":"Invalid signature while thinking"}"#,
            r#"{"reason":"NOT_THINKING_SIGNATURE_INVALID"}"#,
            r#"{"reason":"CONTENT_LENGTH_EXCEEDS_THRESHOLD"}"#,
            "malformed THINKING_SIGNATURE_INVALID body",
            "{}",
        ] {
            assert!(!is_thinking_signature_invalid(body), "{body}");
        }
    }

    #[test]
    fn stripping_is_history_only_and_idempotent() {
        let original = request_body();
        let stripped = strip_history_reasoning_content(&original.to_string()).unwrap();
        let actual: Value = serde_json::from_str(&stripped).unwrap();
        let mut expected = original;
        for index in [1, 2] {
            expected["conversationState"]["history"][index]["assistantResponseMessage"]
                .as_object_mut().unwrap().remove("reasoningContent");
        }
        assert_eq!(actual, expected);
        assert!(strip_history_reasoning_content(&stripped).is_none());
    }

    #[test]
    fn stripping_does_not_retry_when_no_history_reasoning_exists() {
        for body in ["invalid", "{}", r#"{"conversationState":{"history":[]}}"#,
            r#"{"conversationState":{"history":[{"userInputMessage":{"reasoningContent":"keep"}}]}}"#] {
            assert!(strip_history_reasoning_content(body).is_none());
        }
    }

    struct Endpoint(String);
    impl KiroEndpoint for Endpoint {
        fn name(&self) -> &'static str { "signature-test" }
        fn api_url(&self, _: &RequestContext<'_>) -> String { self.0.clone() }
        fn mcp_url(&self, _: &RequestContext<'_>) -> String { self.0.clone() }
        fn decorate_api(&self, request: reqwest::RequestBuilder, _: &RequestContext<'_>) -> reqwest::RequestBuilder { request }
        fn decorate_mcp(&self, request: reqwest::RequestBuilder, _: &RequestContext<'_>) -> reqwest::RequestBuilder { request }
        fn transform_api_body(&self, body: &str, _: &RequestContext<'_>) -> String {
            let mut value: Value = serde_json::from_str(body).unwrap();
            // Endpoint adaptation must run on the original canonical body on every hop.
            assert!(value.get("endpointTransformed").is_none());
            value["endpointTransformed"] = json!(true);
            value.to_string()
        }
    }

    #[derive(Default)]
    struct Sink(Mutex<Vec<TraceAttempt>>);
    impl TraceSink for Sink {
        fn on_attempt(&self, attempt: TraceAttempt) { self.0.lock().push(attempt); }
    }

    async fn execute_case(is_stream: bool, second_success: bool, first_error: &str, include_reasoning: bool) -> (bool, Vec<Value>, Vec<TraceAttempt>) {
        execute_case_with_mode(
            is_stream,
            second_success,
            first_error,
            include_reasoning,
            crate::model::config::ThinkingSignatureVerification::Compatible,
        )
        .await
    }

    async fn execute_case_with_mode(
        is_stream: bool,
        second_success: bool,
        first_error: &str,
        include_reasoning: bool,
        verification_mode: crate::model::config::ThinkingSignatureVerification,
    ) -> (bool, Vec<Value>, Vec<TraceAttempt>) {
        let requests = Arc::new(Mutex::new(Vec::<Value>::new()));
        let recorded = requests.clone();
        let first_error = first_error.to_owned();
        let app = Router::new().fallback(move |body: Bytes| {
            let recorded = recorded.clone();
            let first_error = first_error.clone();
            async move {
                let mut records = recorded.lock();
                records.push(serde_json::from_slice(&body).unwrap());
                if records.len() > 1 && second_success {
                    (StatusCode::OK, "ok".to_string())
                } else {
                    (StatusCode::BAD_REQUEST, first_error)
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        let credentials = KiroCredentials {
            id: Some(1), auth_method: Some("api_key".into()),
            kiro_api_key: Some("ksk_offline_signature_test".into()), ..Default::default()
        };
        let mut config = crate::model::config::Config::default();
        config.thinking_signature_verification = verification_mode;
        let manager = Arc::new(MultiTokenManager::new(
            config, vec![credentials], None, None, false
        ).unwrap());
        let endpoints = HashMap::from([("signature-test".to_string(), Arc::new(Endpoint(url)) as Arc<dyn KiroEndpoint>)]);
        let provider = KiroProvider::new(manager, endpoints, "signature-test".into());
        let sink = Sink::default();
        let mut request = request_body().to_string();
        if !include_reasoning { request = strip_history_reasoning_content(&request).unwrap(); }
        let result = tokio::time::timeout(Duration::from_secs(5),
            provider.call_api_with_retry(&request, is_stream, Some(&sink), None)).await.unwrap();
        let success = result.is_ok();
        drop(result);
        server.abort();
        let bodies = requests.lock().clone();
        let attempts = std::mem::take(&mut *sink.0.lock());
        (success, bodies, attempts)
    }

    #[tokio::test]
    async fn signature_failure_retries_stripped_body_for_both_response_modes() {
        for stream in [false, true] {
            let (ok, requests, attempts) = execute_case(stream, true,
                r#"{"reason":"THINKING_SIGNATURE_INVALID"}"#, true).await;
            assert!(ok);
            assert_eq!(requests.len(), 2);
            let expected: Value = serde_json::from_str(&strip_history_reasoning_content(&requests[0].to_string()).unwrap()).unwrap();
            assert_eq!(requests[1], expected);
            assert_eq!(attempts.len(), 2);
            assert_eq!(attempts[0].http_status, Some(400));
            assert_eq!(attempts[0].outcome, outcome::BAD_REQUEST);
            assert_eq!(attempts[1].outcome, outcome::SUCCESS);
        }
    }

    #[tokio::test]
    async fn repeated_signature_failure_is_not_retried_indefinitely() {
        let (ok, requests, attempts) = execute_case(false, false,
            r#"{"reason":"THINKING_SIGNATURE_INVALID"}"#, true).await;
        assert!(!ok);
        assert_eq!(requests.len(), 2);
        assert_eq!(attempts.len(), 2);
    }

    #[tokio::test]
    async fn unrelated_400_and_missing_reasoning_are_not_retried() {
        for (error, has_reasoning) in [
            (r#"{"reason":"THINKING_SIGNATURE_INVALID"}"#, false),
            (r#"{"reason":"CONTENT_LENGTH_EXCEEDS_THRESHOLD"}"#, true),
            (r#"{"message":"Invalid signature while thinking"}"#, true),
        ] {
            let (ok, requests, _) = execute_case(false, true, error, has_reasoning).await;
            assert!(!ok);
            assert_eq!(requests.len(), 1);
        }
    }

    #[tokio::test]
    async fn strict_signature_mode_does_not_strip_or_retry_invalid_signature() {
        for stream in [false, true] {
            let (ok, requests, attempts) = execute_case_with_mode(
                stream,
                true,
                r#"{"reason":"THINKING_SIGNATURE_INVALID"}"#,
                true,
                crate::model::config::ThinkingSignatureVerification::Strict,
            )
            .await;
            assert!(!ok);
            assert_eq!(requests.len(), 1);
            assert_eq!(attempts.len(), 1);
            assert_eq!(attempts[0].http_status, Some(400));
            assert_eq!(attempts[0].outcome, outcome::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn suspension_probe_classifies_healthy_suspended_and_inconclusive_at_zero_credits() {
        async fn run_probe(status: StatusCode, body: &'static str) -> (SuspensionProbeOutcome, Vec<Value>) {
            let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
            let cap = captured.clone();
            let app = Router::new().fallback(move |raw: Bytes| {
                let cap = cap.clone();
                async move {
                    cap.lock().push(serde_json::from_slice(&raw).unwrap());
                    (status, body.to_string())
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });

            let credentials = KiroCredentials {
                id: Some(7),
                auth_method: Some("api_key".into()),
                kiro_api_key: Some("ksk_probe_test".into()),
                ..Default::default()
            };
            let manager = Arc::new(
                MultiTokenManager::new(
                    crate::model::config::Config::default(),
                    vec![credentials],
                    None,
                    None,
                    false,
                )
                .unwrap(),
            );
            let endpoints = HashMap::from([(
                "signature-test".to_string(),
                Arc::new(Endpoint(url)) as Arc<dyn KiroEndpoint>,
            )]);
            let provider = KiroProvider::new(manager, endpoints, "signature-test".into());
            let outcome = provider.probe_credential_suspension(7).await;
            server.abort();
            let reqs = captured.lock().clone();
            (outcome, reqs)
        }

        // 1) 健康账号返回 400 INVALID_MODEL_ID（0 积分消耗），请求体携带探针模型 ID
        let (healthy, reqs) = run_probe(
            StatusCode::BAD_REQUEST,
            r#"{"reason":"INVALID_MODEL_ID","message":"Model is not supported"}"#,
        )
        .await;
        assert_eq!(healthy.status, SuspensionProbeStatus::Healthy);
        assert_eq!(healthy.http_status, Some(400));
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0]["conversationState"]["currentMessage"]["userInputMessage"]["modelId"],
            SUSPENSION_PROBE_MODEL_ID
        );

        // 2) 封禁账号返回 403 TEMPORARILY_SUSPENDED
        let (suspended, _) = run_probe(
            StatusCode::FORBIDDEN,
            r#"{"reason":"TEMPORARILY_SUSPENDED","message":"Account is temporarily suspended"}"#,
        )
        .await;
        assert_eq!(suspended.status, SuspensionProbeStatus::Suspended);
        assert_eq!(suspended.http_status, Some(403));

        // 3) 401 归类为 AuthFailed，不误判封号
        let (auth_fail, _) = run_probe(StatusCode::UNAUTHORIZED, r#"{"message":"Unauthorized"}"#).await;
        assert_eq!(auth_fail.status, SuspensionProbeStatus::AuthFailed);

        // 4) 503 瞬态错误归类为 Inconclusive，不误判封号
        let (inconclusive, _) = run_probe(StatusCode::SERVICE_UNAVAILABLE, r#"{"message":"busy"}"#).await;
        assert_eq!(inconclusive.status, SuspensionProbeStatus::Inconclusive);
    }

    #[tokio::test]
    async fn call_api_fails_over_on_400_invalid_model_id_and_keeps_other_models_on_credential() {
        use axum::{Router, body::Bytes, http::StatusCode, routing::post};
        use crate::kiro::endpoint::{KiroEndpoint, RequestContext};

        struct FakeEndpoint(String);
        impl KiroEndpoint for FakeEndpoint {
            fn name(&self) -> &'static str {
                "model-refusal-test"
            }
            fn api_url(&self, _ctx: &RequestContext<'_>) -> String {
                self.0.clone()
            }
            fn mcp_url(&self, _ctx: &RequestContext<'_>) -> String {
                self.0.clone()
            }
            fn decorate_api(
                &self,
                req: reqwest::RequestBuilder,
                ctx: &RequestContext<'_>,
            ) -> reqwest::RequestBuilder {
                req.header("Authorization", format!("Bearer {}", ctx.token))
            }
            fn decorate_mcp(
                &self,
                req: reqwest::RequestBuilder,
                _ctx: &RequestContext<'_>,
            ) -> reqwest::RequestBuilder {
                req
            }
            fn transform_api_body(&self, body: &str, _ctx: &RequestContext<'_>) -> String {
                body.to_string()
            }
        }

        let hit_tokens = Arc::new(Mutex::new(Vec::<String>::new()));
        let hit_tokens_srv = hit_tokens.clone();
        let app = Router::new().route(
            "/generateAssistantResponse",
            post(move |headers: axum::http::HeaderMap, _body: Bytes| {
                let hit_tokens_srv = hit_tokens_srv.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    hit_tokens_srv.lock().push(auth.clone());
                    if auth == "Bearer tok-dropped-opus" {
                        (
                            StatusCode::BAD_REQUEST,
                            r#"{"reason":"INVALID_MODEL_ID","message":"Model is not supported"}"#,
                        )
                    } else {
                        (StatusCode::OK, "ok")
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let expires = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let cred1 = KiroCredentials {
            id: Some(1),
            priority: 0,
            access_token: Some("tok-dropped-opus".into()),
            expires_at: Some(expires.clone()),
            profile_arn: Some("arn:aws:codewhisperer:us-east-1:111:profile/ONE".into()),
            ..Default::default()
        };
        let cred2 = KiroCredentials {
            id: Some(2),
            priority: 1,
            access_token: Some("tok-healthy-opus".into()),
            expires_at: Some(expires),
            profile_arn: Some("arn:aws:codewhisperer:us-east-1:111:profile/TWO".into()),
            ..Default::default()
        };
        let manager = Arc::new(
            MultiTokenManager::new(
                crate::model::config::Config::default(),
                vec![cred1, cred2],
                None,
                None,
                false,
            )
            .unwrap(),
        );
        // 预先将粘性会话钉在 #1 上，模拟会话中途 #1 突然掉 Opus
        manager.bind_session("sess-opus-drop", 1);

        let url = format!("http://{addr}/generateAssistantResponse");
        let endpoints = HashMap::from([(
            "model-refusal-test".to_string(),
            Arc::new(FakeEndpoint(url)) as Arc<dyn KiroEndpoint>,
        )]);
        let provider = KiroProvider::new(manager.clone(), endpoints, "model-refusal-test".into());

        let req_body = serde_json::json!({
            "conversationState": {
                "conversationId": "sess-opus-drop",
                "currentMessage": {
                    "userInputMessage": {
                        "content": "hello",
                        "modelId": "claude-opus-4.6",
                        "userInputMessageContext": {}
                    }
                }
            }
        })
        .to_string();

        // 同一次请求内从 #1 无缝切换至 #2 成功
        let call = provider
            .call_api_with_retry(&req_body, false, None, None)
            .await
            .expect("400 INVALID_MODEL_ID 应在同一请求内换健康账号成功");
        assert_eq!(call.credential_id, 2);
        assert_eq!(
            *hit_tokens.lock(),
            vec![
                "Bearer tok-dropped-opus".to_string(),
                "Bearer tok-healthy-opus".to_string()
            ]
        );

        // 会话粘性已重新绑定到健康账号 #2，不再回粘 #1
        assert_eq!(manager.session_affinity().lookup("sess-opus-drop"), Some(2));
        // #1 仅被局部拉黑 claude-opus-4.6，未被禁用，且仍可承接 claude-sonnet-4.6
        assert!(!manager.clone_credential(1).unwrap().disabled);
        assert_eq!(
            manager
                .select_next_credential(Some("claude-opus-4.6"), None)
                .map(|(id, _)| id),
            Some(2)
        );
        assert_eq!(
            manager
                .select_next_credential(Some("claude-sonnet-4.6"), None)
                .map(|(id, _)| id),
            Some(1)
        );

        server.abort();
    }

    #[tokio::test]
    async fn call_api_routes_ide_oauth_to_create_response_when_feature_flag_enabled() {
        use axum::{Router, body::Bytes, http::StatusCode, routing::{get, post}};
        use crate::kiro::endpoint::{KiroEndpoint, RequestContext};
        use crate::kiro::model::events::Event;
        use crate::kiro::parser::decoder::{EventStreamDecoder, StreamWireFormat};

        struct LocalIdeEndpoint(String);
        impl KiroEndpoint for LocalIdeEndpoint {
            fn name(&self) -> &'static str {
                crate::kiro::endpoint::ide::IDE_ENDPOINT_NAME
            }
            fn api_url(&self, _ctx: &RequestContext<'_>) -> String {
                format!("{}/generateAssistantResponse", self.0)
            }
            fn mcp_url(&self, _ctx: &RequestContext<'_>) -> String {
                format!("{}/mcp", self.0)
            }
            fn decorate_api(
                &self,
                req: reqwest::RequestBuilder,
                ctx: &RequestContext<'_>,
            ) -> reqwest::RequestBuilder {
                req.header("Authorization", format!("Bearer {}", ctx.token))
            }
            fn decorate_mcp(
                &self,
                req: reqwest::RequestBuilder,
                _ctx: &RequestContext<'_>,
            ) -> reqwest::RequestBuilder {
                req
            }
            fn transform_api_body(&self, body: &str, _ctx: &RequestContext<'_>) -> String {
                body.to_string()
            }
        }

        let captured_headers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let captured_body = Arc::new(Mutex::new(Option::<Value>::None));
        let legacy_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let hdrs_srv = captured_headers.clone();
        let body_srv = captured_body.clone();
        let legacy_srv = legacy_hits.clone();
        let flag_key = crate::kiro::responses_api::create_response_feature_key().to_string();

        let app = Router::new()
            .route(
                "/featureConfiguration",
                get(move |headers: axum::http::HeaderMap| {
                    let flag_key = flag_key.clone();
                    async move {
                        assert!(headers.get("x-amzn-kiro-profile-arn").is_some());
                        (
                            StatusCode::OK,
                            json!({"configuration": { flag_key: "create_response" }}).to_string(),
                        )
                    }
                }),
            )
            .route(
                "/v1/responses",
                post(move |headers: axum::http::HeaderMap, raw: Bytes| {
                    let hdrs_srv = hdrs_srv.clone();
                    let body_srv = body_srv.clone();
                    async move {
                        let pairs: Vec<(String, String)> = headers
                            .iter()
                            .filter_map(|(k, v)| {
                                Some((k.as_str().to_string(), v.to_str().ok()?.to_string()))
                            })
                            .collect();
                        *hdrs_srv.lock() = pairs;
                        *body_srv.lock() = Some(serde_json::from_slice(&raw).unwrap());
                        let sse = concat!(
                            "data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"reasoning\",\"id\":\"r1\"}}\n",
                            "data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"thinking...\"}\n",
                            "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"reasoning\",\"id\":\"r1\",\"encrypted_content\":\"{\\\"reasoningText\\\":{\\\"text\\\":\\\"thinking...\\\",\\\"signature\\\":\\\"sig-cr\\\"}}\"}}\n",
                            "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"m1\",\"content_index\":0,\"delta\":\"hello from responses\"}\n",
                            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"kiro:context_usage_percentage\":18.0,\"kiro:credits\":{\"value\":0.04}}}}\n\n",
                        );
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                            sse,
                        )
                    }
                }),
            )
            .route(
                "/generateAssistantResponse",
                post(move || {
                    let legacy_srv = legacy_srv.clone();
                    async move {
                        legacy_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        (StatusCode::INTERNAL_SERVER_ERROR, "legacy should not be called")
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let expires = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let cred = KiroCredentials {
            id: Some(1),
            access_token: Some("tok-cr".into()),
            expires_at: Some(expires),
            profile_arn: Some("arn:aws:codewhisperer:us-east-1:111:profile/CR".into()),
            ..Default::default()
        };
        let manager = Arc::new(
            MultiTokenManager::new(
                crate::model::config::Config::default(),
                vec![cred],
                None,
                None,
                false,
            )
            .unwrap(),
        );
        let endpoints = HashMap::from([(
            "ide".to_string(),
            Arc::new(LocalIdeEndpoint(base_url.clone())) as Arc<dyn KiroEndpoint>,
        )]);
        let provider = KiroProvider::new(manager, endpoints, "ide".into());
        provider.set_responses_base_url_override(base_url);

        let req_body = json!({
            "conversationState": {
                "conversationId": "conv-cr",
                "agentContinuationId": "cont-cr",
                "agentTaskType": "vibe",
                "currentMessage": {
                    "userInputMessage": {
                        "content": "ping",
                        "modelId": "claude-opus-4.6",
                        "origin": "AI_EDITOR",
                        "userInputMessageContext": {}
                    }
                }
            }
        })
        .to_string();

        let mut call = provider
            .call_api_with_retry(&req_body, true, None, None)
            .await
            .expect("命中 create_response 灰度后应直接走 /v1/responses 并成功");
        assert_eq!(call.wire_format, StreamWireFormat::ResponsesSse);
        assert_eq!(legacy_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 校验 KAS 原生请求头（x-amzn-kiro-profile 而非 x-amzn-kiro-profile-arn，无 amz-sdk-* 头）
        let hdrs = captured_headers.lock().clone();
        let hdr = |name: &str| {
            hdrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        assert!(hdr("user-agent").unwrap().contains("KAS/0.66.102-hotfix.1 acp-client/kiro-ide"));
        assert_eq!(hdr("x-amzn-kiro-origin"), Some("AI_EDITOR"));
        assert_eq!(hdr("x-amzn-kiro-attempt"), Some("1;max=3"));
        assert_eq!(
            hdr("x-amzn-kiro-profile"),
            Some("arn:aws:codewhisperer:us-east-1:111:profile/CR")
        );
        assert!(hdr("amz-sdk-invocation-id").is_none());

        // 校验请求体已转换为 OpenAI Responses 结构
        let sent = captured_body.lock().clone().unwrap();
        assert_eq!(sent["model"], "claude-opus-4.6");
        assert_eq!(sent["stream"], true);
        assert_eq!(sent["input"][0]["content"], "ping");

        // 校验 EventStreamDecoder 透明解码为标准 Event 序列
        let mut decoder = EventStreamDecoder::new().with_wire_format(call.wire_format);
        let mut events = Vec::new();
        while let Some(chunk) = call.response.chunk().await.unwrap() {
            decoder.feed(&chunk).unwrap();
            for frame in decoder.decode_iter() {
                events.push(Event::from_frame(frame.unwrap()).unwrap());
            }
        }
        assert!(events.iter().any(|e| matches!(
            e,
            Event::ReasoningContent(r) if r.signature.as_deref() == Some("sig-cr")
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::AssistantResponse(a) if a.content == "hello from responses"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Metering(m) if m.unit == "credit" && (m.usage - 0.04).abs() < 1e-9
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::ContextUsage(c) if (c.context_usage_percentage - 18.0).abs() < 1e-6
        )));

        server.abort();
    }

    #[tokio::test]
    async fn call_api_429_user_request_rate_exceeded_rechecks_and_switches_to_responses() {
        use axum::{Router, http::StatusCode, routing::{get, post}};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use crate::kiro::endpoint::{KiroEndpoint, RequestContext};
        use crate::kiro::parser::decoder::StreamWireFormat;

        struct LocalIdeEndpoint(String);
        impl KiroEndpoint for LocalIdeEndpoint {
            fn name(&self) -> &'static str {
                crate::kiro::endpoint::ide::IDE_ENDPOINT_NAME
            }
            fn api_url(&self, _ctx: &RequestContext<'_>) -> String {
                format!("{}/generateAssistantResponse", self.0)
            }
            fn mcp_url(&self, _ctx: &RequestContext<'_>) -> String {
                format!("{}/mcp", self.0)
            }
            fn decorate_api(
                &self,
                req: reqwest::RequestBuilder,
                ctx: &RequestContext<'_>,
            ) -> reqwest::RequestBuilder {
                req.header("Authorization", format!("Bearer {}", ctx.token))
            }
            fn decorate_mcp(
                &self,
                req: reqwest::RequestBuilder,
                _ctx: &RequestContext<'_>,
            ) -> reqwest::RequestBuilder {
                req
            }
            fn transform_api_body(&self, body: &str, _ctx: &RequestContext<'_>) -> String {
                body.to_string()
            }
        }

        let migrated = Arc::new(AtomicBool::new(false));
        let flag_hits = Arc::new(AtomicUsize::new(0));
        let responses_hits = Arc::new(AtomicUsize::new(0));

        let migrated_flag = migrated.clone();
        let flag_hits_srv = flag_hits.clone();
        let migrated_legacy = migrated.clone();
        let resp_hits_srv = responses_hits.clone();
        let flag_key = crate::kiro::responses_api::create_response_feature_key().to_string();

        let app = Router::new()
            .route(
                "/featureConfiguration",
                get(move || {
                    let migrated_flag = migrated_flag.clone();
                    let flag_hits_srv = flag_hits_srv.clone();
                    let flag_key = flag_key.clone();
                    async move {
                        flag_hits_srv.fetch_add(1, Ordering::SeqCst);
                        if migrated_flag.load(Ordering::SeqCst) {
                            (
                                StatusCode::OK,
                                json!({"configuration": { flag_key: "create_response" }}).to_string(),
                            )
                        } else {
                            (StatusCode::OK, json!({"configuration": {}}).to_string())
                        }
                    }
                }),
            )
            .route(
                "/generateAssistantResponse",
                post(move || {
                    let migrated_legacy = migrated_legacy.clone();
                    async move {
                        // 模拟请求发出期间 AWS 将该账号切入 CreateResponse 实验并对旧接口返 429
                        migrated_legacy.store(true, Ordering::SeqCst);
                        (
                            StatusCode::TOO_MANY_REQUESTS,
                            r#"{"reason":"USER_REQUEST_RATE_EXCEEDED","message":"Too many requests"}"#,
                        )
                    }
                }),
            )
            .route(
                "/v1/responses",
                post(move || {
                    let resp_hits_srv = resp_hits_srv.clone();
                    async move {
                        resp_hits_srv.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                            "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"m1\",\"content_index\":0,\"delta\":\"switched\"}\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n",
                        )
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let expires = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let cred = KiroCredentials {
            id: Some(1),
            access_token: Some("tok-mig".into()),
            expires_at: Some(expires),
            profile_arn: Some("arn:aws:codewhisperer:us-east-1:111:profile/MIG".into()),
            ..Default::default()
        };
        let manager = Arc::new(
            MultiTokenManager::new(
                crate::model::config::Config::default(),
                vec![cred],
                None,
                None,
                false,
            )
            .unwrap(),
        );
        let endpoints = HashMap::from([(
            "ide".to_string(),
            Arc::new(LocalIdeEndpoint(base_url.clone())) as Arc<dyn KiroEndpoint>,
        )]);
        let provider = KiroProvider::new(manager.clone(), endpoints, "ide".into());
        provider.set_responses_base_url_override(base_url);

        let req_body = json!({
            "conversationState": {
                "conversationId": "conv-mig",
                "currentMessage": {
                    "userInputMessage": {
                        "content": "hello",
                        "modelId": "claude-opus-4.6",
                        "origin": "AI_EDITOR",
                        "userInputMessageContext": {}
                    }
                }
            }
        })
        .to_string();

        let call = provider
            .call_api_with_retry(&req_body, true, None, None)
            .await
            .expect("旧接口 429 后应复查 featureConfiguration 并无缝切到 /v1/responses 成功");
        assert_eq!(call.wire_format, StreamWireFormat::ResponsesSse);
        assert_eq!(flag_hits.load(Ordering::SeqCst), 2);
        assert_eq!(responses_hits.load(Ordering::SeqCst), 1);
        assert!(!manager.clone_credential(1).unwrap().disabled);

        server.abort();
    }

    #[tokio::test]
    async fn probe_credential_suspension_supports_create_response_migrated_accounts() {
        use axum::{Router, http::StatusCode, routing::{get, post}};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use crate::kiro::endpoint::{KiroEndpoint, RequestContext};

        struct LocalIdeEndpoint(String);
        impl KiroEndpoint for LocalIdeEndpoint {
            fn name(&self) -> &'static str {
                "ide"
            }
            fn api_url(&self, _ctx: &RequestContext<'_>) -> String {
                format!("{}/generateAssistantResponse", self.0)
            }
            fn mcp_url(&self, _ctx: &RequestContext<'_>) -> String {
                format!("{}/mcp", self.0)
            }
            fn decorate_api(
                &self,
                req: reqwest::RequestBuilder,
                ctx: &RequestContext<'_>,
            ) -> reqwest::RequestBuilder {
                req.header("Authorization", format!("Bearer {}", ctx.token))
            }
            fn decorate_mcp(
                &self,
                req: reqwest::RequestBuilder,
                _ctx: &RequestContext<'_>,
            ) -> reqwest::RequestBuilder {
                req
            }
            fn transform_api_body(&self, body: &str, _ctx: &RequestContext<'_>) -> String {
                body.to_string()
            }
        }

        let migrated = Arc::new(AtomicBool::new(false));
        let suspended_mode = Arc::new(AtomicBool::new(false));
        let responses_hits = Arc::new(AtomicUsize::new(0));
        let flag_key = crate::kiro::responses_api::create_response_feature_key().to_string();

        let migrated_flag = migrated.clone();
        let migrated_legacy = migrated.clone();
        let resp_hits_srv = responses_hits.clone();
        let susp_srv = suspended_mode.clone();

        let app = Router::new()
            .route(
                "/featureConfiguration",
                get(move || {
                    let migrated_flag = migrated_flag.clone();
                    let flag_key = flag_key.clone();
                    async move {
                        if migrated_flag.load(Ordering::SeqCst) {
                            (
                                StatusCode::OK,
                                json!({"configuration": { flag_key: "create_response" }}).to_string(),
                            )
                        } else {
                            (StatusCode::OK, json!({"configuration": {}}).to_string())
                        }
                    }
                }),
            )
            .route(
                "/generateAssistantResponse",
                post(move || {
                    let migrated_legacy = migrated_legacy.clone();
                    async move {
                        migrated_legacy.store(true, Ordering::SeqCst);
                        (
                            StatusCode::TOO_MANY_REQUESTS,
                            r#"{"reason":"USER_REQUEST_RATE_EXCEEDED","message":"Too many requests"}"#,
                        )
                    }
                }),
            )
            .route(
                "/v1/responses",
                post(move || {
                    let resp_hits_srv = resp_hits_srv.clone();
                    let susp_srv = susp_srv.clone();
                    async move {
                        resp_hits_srv.fetch_add(1, Ordering::SeqCst);
                        if susp_srv.load(Ordering::SeqCst) {
                            (
                                StatusCode::FORBIDDEN,
                                r#"{"error":{"code":"temporarily_suspended","message":"Account suspended"}}"#,
                            )
                        } else {
                            (
                                StatusCode::NOT_FOUND,
                                r#"{"error":{"type":"not_found","code":"model_not_found","message":"unknown probe model"}}"#,
                            )
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let expires = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let cred = KiroCredentials {
            id: Some(11),
            access_token: Some("tok-probe-cr".into()),
            expires_at: Some(expires),
            profile_arn: Some("arn:aws:codewhisperer:us-east-1:111:profile/PROBE".into()),
            ..Default::default()
        };
        let manager = Arc::new(
            MultiTokenManager::new(
                crate::model::config::Config::default(),
                vec![cred],
                None,
                None,
                false,
            )
            .unwrap(),
        );
        let endpoints = HashMap::from([(
            "ide".to_string(),
            Arc::new(LocalIdeEndpoint(base_url.clone())) as Arc<dyn KiroEndpoint>,
        )]);
        let provider = KiroProvider::new(manager, endpoints, "ide".into());
        provider.set_responses_base_url_override(base_url);

        // 1) 首次旧端点 429 USER_REQUEST_RATE_EXCEEDED → 复查 featureConfiguration → 切至 /v1/responses → 404 model_not_found 判定 Healthy
        let healthy = provider.probe_credential_suspension(11).await;
        assert_eq!(healthy.status, SuspensionProbeStatus::Healthy);
        assert_eq!(healthy.http_status, Some(400));
        assert_eq!(responses_hits.load(Ordering::SeqCst), 1);

        // 2) 后续已缓存走 /v1/responses，返回 403 temporarily_suspended 判定 Suspended
        suspended_mode.store(true, Ordering::SeqCst);
        let suspended = provider.probe_credential_suspension(11).await;
        assert_eq!(suspended.status, SuspensionProbeStatus::Suspended);
        assert_eq!(suspended.http_status, Some(403));
        assert_eq!(responses_hits.load(Ordering::SeqCst), 2);

        // 3) 显式驱逐与删除凭据自动 eviction hook 均可释放 FeatureConfigCache 槽位
        assert_eq!(provider.feature_flags.slot_count(), 1);
        provider.evict_credential(11);
        assert_eq!(provider.feature_flags.slot_count(), 0);
        let _ = provider.probe_credential_suspension(11).await;
        assert_eq!(provider.feature_flags.slot_count(), 1);
        provider.token_manager().delete_credential(11).unwrap();
        assert_eq!(provider.feature_flags.slot_count(), 0);

        server.abort();
    }
}
