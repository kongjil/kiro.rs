//! Kiro IDE 新版 `CreateResponse` 协议支持（`GET /featureConfiguration` + `POST /v1/responses`）
//!
//! 2026 年起 AWS Kiro IDE（`1.7.x` / `KAS`）逐步按账号灰度将对话从旧接口
//! `POST /generateAssistantResponse`（AWS binary event-stream）迁移至新版接口
//! `POST https://runtime.{region}.kiro.dev/v1/responses`（OpenAI Responses 风格 JSON + SSE）。
//!
//! - 账号灰度判定：向 `GET https://runtime.{region}.kiro.dev/featureConfiguration?origin=AI_EDITOR&version={kiroVersion}`
//!   查询，以加盐 SHA-256 键 `sha256("kiro-feature-config-key-salt-3e9b1d7a" + "create_response_api")`
//!   读取取值；当值为 `"create_response"` 时该账号应走 `/v1/responses`（若继续发旧接口，
//!   AWS 即使在仍有积分时也会对已迁移账号返回 `429 USER_REQUEST_RATE_EXCEEDED`）。
//! - 缓存策略对齐真实 Kiro IDE `ExperimentConfigService`：
//!   成功结果按凭据缓存 15 分钟、失败 60 秒后重试、单次超时 5 秒、过期后后台异步刷新并沿用
//!   上次已知结果（不阻塞请求）；旧接口遇到 `429 USER_REQUEST_RATE_EXCEEDED` 时按每账号 30 秒
//!   最小间隔强制复查一次，若确认已迁入实验则同请求内立即切走 `/v1/responses`。
//! - 流式解码零重复：[`ResponsesSseAdapter`] 将 `/v1/responses` 的 SSE 事件实时转译为与
//!   `generateAssistantResponse` 同构的合成 [`Frame`]，使下游流式/非流式/WebSearch/成本账本
//!   100% 透明复用。

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use reqwest::RequestBuilder;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::http_client::{ProxyConfig, shared_management_client};
use crate::kiro::endpoint::RequestContext;
use crate::kiro::kiro_version;
use crate::kiro::parser::error::{ParseError, ParseResult};
use crate::kiro::parser::frame::Frame;
use crate::kiro::parser::header::{HeaderValue, Headers};

/// Kiro IDE `ExperimentConfigService` 特性键加盐前缀（来自真实 Kiro IDE 逆向常量）。
pub const KIRO_FEATURE_CONFIG_SALT: &str = "kiro-feature-config-key-salt-3e9b1d7a";
/// `CreateResponse` 灰度实验特性名。
pub const CREATE_RESPONSE_FLAG_NAME: &str = "create_response_api";
/// 开启 `CreateResponse` 时对应的实验值。
pub const CREATE_RESPONSE_FLAG_VALUE: &str = "create_response";

/// 真实 Kiro IDE Agent Service（KAS）版本号，用于 `/v1/responses` 的 `User-Agent`。
pub const KIRO_AGENT_SERVICE_VERSION: &str = "0.66.102-hotfix.1";
/// 真实 Kiro IDE 在 `x-amzn-kiro-attempt` 中声明的最大尝试次数。
pub const KIRO_RESPONSES_IDE_ATTEMPTS: usize = 3;

/// `featureConfiguration` 缓存有效期（对齐 IDE 15 分钟）。
const FEATURE_FLAG_TTL: Duration = Duration::from_secs(15 * 60);
/// 查询失败后的退避重试间隔（对齐 IDE 60 秒）。
const FEATURE_FLAG_RETRY: Duration = Duration::from_secs(60);
/// 单次 `GET /featureConfiguration` 超时上限（对齐 IDE 5 秒）。
const FEATURE_FLAG_TIMEOUT: Duration = Duration::from_secs(5);
/// 旧端点 `429 USER_REQUEST_RATE_EXCEEDED` 触发强制复查的每账号最小间隔（30 秒）。
const FEATURE_FLAG_RECHECK_GAP: Duration = Duration::from_secs(30);
/// `featureConfiguration` 响应体读取上限（1 MiB）。
const MAX_FEATURE_CONFIG_BYTES: usize = 1 << 20;
/// `FeatureConfigCache::slots` 容量上限（兜底防无界增长，优先淘汰过期/空闲槽位）。
const MAX_FEATURE_FLAG_SLOTS: usize = 4096;
/// 单条 SSE 文本行最大长度（对齐 IDE 4 MiB）。
pub const MAX_RESPONSES_SSE_LINE_BYTES: usize = 4 * 1024 * 1024;

/// 推导 Kiro IDE `featureConfiguration` 的 wire key：`sha256(salt + feature_name)` 的小写十六进制。
pub fn derive_feature_wire_key(feature_name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KIRO_FEATURE_CONFIG_SALT.as_bytes());
    hasher.update(feature_name.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// 返回 `create_response_api` 对应的缓存 wire key。
pub fn create_response_feature_key() -> &'static str {
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| derive_feature_wire_key(CREATE_RESPONSE_FLAG_NAME))
}

/// `CreateResponse` 与 `featureConfiguration` 所在的 Kiro runtime 主机名。
pub fn kiro_runtime_host(region: &str) -> String {
    format!("runtime.{region}.kiro.dev")
}

/// 对简单查询参数值执行百分号编码（用于 `version` 参数）。
fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// 构造 `GET /featureConfiguration` URL。
pub fn build_feature_configuration_url(base_url: &str, version: &str) -> String {
    format!(
        "{}/featureConfiguration?origin=AI_EDITOR&version={}",
        base_url.trim_end_matches('/'),
        encode_query_component(version)
    )
}

/// 构造 `POST /v1/responses` URL。
pub fn build_responses_url(base_url: &str) -> String {
    format!("{}/v1/responses", base_url.trim_end_matches('/'))
}

/// 解析 `GET /featureConfiguration` JSON 响应，判断是否命中 `"create_response"` 实验组。
///
/// 缺失该键或字段类型非字符串时均视为对照组（返回 `Ok(false)`）。
pub fn parse_create_response_flag(body: &str) -> anyhow::Result<bool> {
    let parsed: Value = serde_json::from_str(body)
        .map_err(|e| anyhow::anyhow!("解析 featureConfiguration 响应失败: {e}"))?;
    let Some(config_map) = parsed.get("configuration").and_then(Value::as_object) else {
        return Ok(false);
    };
    let Some(raw) = config_map.get(create_response_feature_key()) else {
        return Ok(false);
    };
    match raw.as_str() {
        Some(value) => Ok(value == CREATE_RESPONSE_FLAG_VALUE),
        None => {
            tracing::debug!(
                value = %raw,
                "featureConfiguration 中 create_response_api 取值非字符串，按对照组处理"
            );
            Ok(false)
        }
    }
}

fn identity_fingerprint(token: &str, profile_arn: Option<&str>) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.update([0u8]);
    if let Some(arn) = profile_arn {
        hasher.update(arn.as_bytes());
    }
    let digest = hasher.finalize();
    let mut fp = [0u8; 16];
    fp.copy_from_slice(&digest[..16]);
    fp
}

#[derive(Default)]
struct FlagState {
    identity: [u8; 16],
    known: bool,
    responses: bool,
    failed: bool,
    until: Option<Instant>,
    rechecked_at: Option<Instant>,
    /// 单飞状态：`(flight_id, rx)`，避免 token 切换后旧任务或 panic 任务污染当前槽位。
    in_flight: Option<(u64, watch::Receiver<Option<bool>>)>,
    next_flight_id: u64,
    last_logged_api: Option<bool>,
}

#[derive(Default)]
struct FlagSlot {
    state: Mutex<FlagState>,
}

/// 每凭据 `GET /featureConfiguration` 灰度实验缓存。
#[derive(Default)]
pub struct FeatureConfigCache {
    slots: Mutex<HashMap<u64, Arc<FlagSlot>>>,
    #[cfg(test)]
    base_url_override: Mutex<Option<String>>,
}

impl FeatureConfigCache {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn set_base_url_override(&self, base_url: impl Into<String>) {
        *self.base_url_override.lock() = Some(base_url.into());
    }

    /// 返回当前凭据访问 `featureConfiguration` 与 `/v1/responses` 的基础 URL。
    pub fn runtime_base_url(&self, ctx: &RequestContext<'_>) -> String {
        #[cfg(test)]
        if let Some(override_url) = self.base_url_override.lock().clone() {
            return override_url;
        }
        let region = ctx.credentials.effective_api_region(ctx.config);
        format!("https://{}", kiro_runtime_host(region))
    }

    /// 移除已删除或已淘汰凭据的灰度实验缓存槽位，防止长期运行后内存泄漏。
    pub fn remove_credential(&self, credential_id: u64) {
        self.slots.lock().remove(&credential_id);
    }

    #[cfg(test)]
    pub(crate) fn slot_count(&self) -> usize {
        self.slots.lock().len()
    }

    fn slot_for(&self, credential_id: u64) -> Arc<FlagSlot> {
        let mut slots = self.slots.lock();
        if let Some(existing) = slots.get(&credential_id) {
            return existing.clone();
        }
        if slots.len() >= MAX_FEATURE_FLAG_SLOTS {
            let now = Instant::now();
            // 优先清理所有已过期且无在途查询的槽位
            slots.retain(|_, slot| {
                let st = slot.state.lock();
                st.in_flight.is_some() || st.until.is_some_and(|u| now < u)
            });
            // 若仍达上限，按最早过期/未命中优先淘汰一个空闲槽位
            if slots.len() >= MAX_FEATURE_FLAG_SLOTS {
                let victim = slots
                    .iter()
                    .filter_map(|(&id, slot)| {
                        let st = slot.state.lock();
                        st.in_flight.is_none().then_some((id, st.until))
                    })
                    .min_by_key(|(_, until)| *until)
                    .map(|(id, _)| id);
                if let Some(id) = victim {
                    slots.remove(&id);
                }
            }
        }
        slots
            .entry(credential_id)
            .or_insert_with(|| Arc::new(FlagSlot::default()))
            .clone()
    }

    /// 查询凭据当前是否应走 `POST /v1/responses`。
    pub async fn should_use_responses(
        &self,
        credential_id: u64,
        ctx: &RequestContext<'_>,
        effective_proxy: Option<&ProxyConfig>,
    ) -> bool {
        let result = self
            .read_flag(credential_id, ctx, effective_proxy, false)
            .await;
        self.note_api_used(credential_id, result);
        result
    }

    /// 在旧端点 `generateAssistantResponse` 收到 `429 USER_REQUEST_RATE_EXCEEDED` 后，
    /// 绕过 TTL 缓存强制复查一次 `GET /featureConfiguration`（每账号 30 秒最多一次）。
    pub async fn recheck_use_responses(
        &self,
        credential_id: u64,
        ctx: &RequestContext<'_>,
        effective_proxy: Option<&ProxyConfig>,
    ) -> bool {
        let result = self
            .read_flag(credential_id, ctx, effective_proxy, true)
            .await;
        if result {
            self.note_api_used(credential_id, true);
        }
        result
    }

    fn note_api_used(&self, credential_id: u64, responses: bool) {
        let slot = self.slot_for(credential_id);
        let prev = {
            let mut st = slot.state.lock();
            let prev = st.last_logged_api;
            st.last_logged_api = Some(responses);
            prev
        };
        if prev == Some(responses) || (prev.is_none() && !responses) {
            return;
        }
        let api_name = if responses {
            "CreateResponse (/v1/responses)"
        } else {
            "generateAssistantResponse"
        };
        tracing::info!(
            credential_id,
            chat_api = api_name,
            "凭据 #{} 对话协议切换为 {}",
            credential_id,
            api_name
        );
    }

    async fn read_flag(
        &self,
        credential_id: u64,
        ctx: &RequestContext<'_>,
        effective_proxy: Option<&ProxyConfig>,
        recheck: bool,
    ) -> bool {
        let profile_arn = ctx.credentials.streaming_profile_arn();
        let identity = identity_fingerprint(ctx.token, profile_arn.as_deref());
        let slot = self.slot_for(credential_id);
        let now = Instant::now();

        enum Decision {
            Immediate(bool),
            Wait(watch::Receiver<Option<bool>>),
            SpawnAndReturn {
                flight_id: u64,
                rx: watch::Receiver<Option<bool>>,
                tx: watch::Sender<Option<bool>>,
                wait: bool,
                immediate: bool,
            },
        }

        let decision = {
            let mut st = slot.state.lock();
            if st.identity != identity {
                // Token 刷新或 profile 变更后重新查一次，但保留上次已知结论用于并发回退；
                // 同时解除对旧身份 in_flight 的复用，避免新 token 复用旧 token 的失败请求。
                st.identity = identity;
                st.until = None;
                st.in_flight = None;
            }
            if recheck {
                if st.in_flight.is_none()
                    && st
                        .rechecked_at
                        .is_some_and(|t| now.saturating_duration_since(t) < FEATURE_FLAG_RECHECK_GAP)
                {
                    Decision::Immediate(st.known && st.responses)
                } else {
                    st.rechecked_at = Some(now);
                    if let Some((_, rx)) = st.in_flight.as_ref() {
                        Decision::Wait(rx.clone())
                    } else {
                        st.next_flight_id = st.next_flight_id.wrapping_add(1);
                        let flight_id = st.next_flight_id;
                        let (tx, rx) = watch::channel(None);
                        st.in_flight = Some((flight_id, rx.clone()));
                        Decision::SpawnAndReturn {
                            flight_id,
                            rx,
                            tx,
                            wait: true,
                            immediate: false,
                        }
                    }
                }
            } else if st.until.is_some_and(|until| now < until) {
                Decision::Immediate(st.known && st.responses)
            } else if st.known {
                // 缓存过期：立即返回上次已知值，并在后台异步刷新（不阻塞请求）
                let known_val = st.responses;
                if st.in_flight.is_some() {
                    Decision::Immediate(known_val)
                } else {
                    st.next_flight_id = st.next_flight_id.wrapping_add(1);
                    let flight_id = st.next_flight_id;
                    let (tx, rx) = watch::channel(None);
                    st.in_flight = Some((flight_id, rx.clone()));
                    Decision::SpawnAndReturn {
                        flight_id,
                        rx,
                        tx,
                        wait: false,
                        immediate: known_val,
                    }
                }
            } else if st.failed {
                // 首次查询失败后已过退避期：后台重试，不再次阻塞请求
                if st.in_flight.is_some() {
                    Decision::Immediate(false)
                } else {
                    st.next_flight_id = st.next_flight_id.wrapping_add(1);
                    let flight_id = st.next_flight_id;
                    let (tx, rx) = watch::channel(None);
                    st.in_flight = Some((flight_id, rx.clone()));
                    Decision::SpawnAndReturn {
                        flight_id,
                        rx,
                        tx,
                        wait: false,
                        immediate: false,
                    }
                }
            } else if let Some((_, rx)) = st.in_flight.as_ref() {
                Decision::Wait(rx.clone())
            } else {
                // 该凭据首次查询：同步等待（最多 5s）拿到精确结果
                st.next_flight_id = st.next_flight_id.wrapping_add(1);
                let flight_id = st.next_flight_id;
                let (tx, rx) = watch::channel(None);
                st.in_flight = Some((flight_id, rx.clone()));
                Decision::SpawnAndReturn {
                    flight_id,
                    rx,
                    tx,
                    wait: true,
                    immediate: false,
                }
            }
        };

        let mut wait_rx = match decision {
            Decision::Immediate(val) => return val,
            Decision::Wait(rx) => rx,
            Decision::SpawnAndReturn {
                flight_id,
                rx,
                tx,
                wait,
                immediate,
            } => {
                let prepared = self.build_feature_config_request(
                    ctx,
                    profile_arn.as_deref(),
                    effective_proxy,
                );
                let slot_bg = slot.clone();
                let fetch_identity = identity;
                tokio::spawn(async move {
                    // RAII 守卫：即便异步任务被取消或 panic，也确保清掉本次 flight_id 的 in_flight 占位。
                    struct InFlightCleanup {
                        slot: Arc<FlagSlot>,
                        flight_id: u64,
                    }
                    impl Drop for InFlightCleanup {
                        fn drop(&mut self) {
                            let mut st = self.slot.state.lock();
                            if st
                                .in_flight
                                .as_ref()
                                .is_some_and(|(id, _)| *id == self.flight_id)
                            {
                                st.in_flight = None;
                            }
                        }
                    }
                    let _cleanup = InFlightCleanup {
                        slot: slot_bg.clone(),
                        flight_id,
                    };

                    let outcome = match prepared {
                        Ok((client, request)) => fetch_feature_flag(client, request).await,
                        Err(err) => Err(err),
                    };
                    let done_now = Instant::now();
                    let final_value = {
                        let mut st = slot_bg.state.lock();
                        if st.in_flight.as_ref().is_some_and(|(id, _)| *id == flight_id) {
                            st.in_flight = None;
                        }
                        if st.identity != fetch_identity {
                            // 请求在途期间凭据身份已刷新（如 token 轮换），不写入槽位避免污染新身份 TTL，
                            // 但本次查询结果仍真实回传给发起本次单飞请求的等待者。
                            tracing::debug!(
                                credential_id,
                                "忽略已过期身份的 featureConfiguration 缓存写入"
                            );
                            outcome.unwrap_or(st.known && st.responses)
                        } else {
                            match outcome {
                                Ok(enabled) => {
                                    if !st.known || st.responses != enabled {
                                        tracing::debug!(
                                            credential_id,
                                            create_response_api = enabled,
                                            "凭据 #{} featureConfiguration create_response_api = {}",
                                            credential_id,
                                            enabled
                                        );
                                    }
                                    st.known = true;
                                    st.failed = false;
                                    st.responses = enabled;
                                    st.until = Some(done_now + FEATURE_FLAG_TTL);
                                }
                                Err(err) => {
                                    st.until = Some(done_now + FEATURE_FLAG_RETRY);
                                    st.failed = !st.known;
                                    tracing::debug!(
                                        credential_id,
                                        error = %err,
                                        "读取凭据 #{} featureConfiguration 失败，暂沿用上次/旧端点状态",
                                        credential_id
                                    );
                                }
                            }
                            st.known && st.responses
                        }
                    };
                    let _ = tx.send(Some(final_value));
                });

                if !wait {
                    return immediate;
                }
                rx
            }
        };

        // 同步等待单飞查询结果，增加保护性上界确保永远不会卡死请求
        let deadline = FEATURE_FLAG_TIMEOUT + Duration::from_secs(1);
        match tokio::time::timeout(deadline, wait_rx.wait_for(|v| v.is_some())).await {
            Ok(Ok(guard)) => guard.unwrap_or(false),
            _ => false,
        }
    }

    fn build_feature_config_request(
        &self,
        ctx: &RequestContext<'_>,
        profile_arn: Option<&str>,
        effective_proxy: Option<&ProxyConfig>,
    ) -> anyhow::Result<(reqwest::Client, reqwest::Request)> {
        let client = shared_management_client(effective_proxy, ctx.config.tls_backend)?;
        let version = kiro_version::effective(&ctx.config.kiro_version);
        let base_url = self.runtime_base_url(ctx);
        let url = build_feature_configuration_url(&base_url, &version);

        let user_agent = format!(
            "aws-sdk-js/1.0.0 ua/2.1 os/{} lang/js md/nodejs#{} api/codewhispererruntime#1.0.0 m/N,E KiroIDE-{}-{}",
            ctx.config.system_version, ctx.config.node_version, version, ctx.machine_id
        );
        let x_amz_user_agent = format!("aws-sdk-js/1.0.0 KiroIDE-{}-{}", version, ctx.machine_id);

        let mut req = client
            .get(&url)
            .timeout(FEATURE_FLAG_TIMEOUT)
            .header("Authorization", format!("Bearer {}", ctx.token))
            .header("User-Agent", user_agent)
            .header("x-amz-user-agent", x_amz_user_agent)
            .header("x-amzn-codewhisperer-optout", "true")
            .header("Accept", "application/json");

        if let Some(token_type) = ctx.credentials.token_type_header() {
            req = req.header("tokentype", token_type);
        }
        if let Some(arn) = profile_arn.filter(|s| !s.trim().is_empty()) {
            req = req.header("x-amzn-kiro-profile-arn", arn);
        }

        let built = req
            .build()
            .map_err(|e| anyhow::anyhow!("构造 featureConfiguration 请求失败: {e}"))?;
        Ok((client, built))
    }
}

async fn fetch_feature_flag(
    client: reqwest::Client,
    request: reqwest::Request,
) -> anyhow::Result<bool> {
    let mut response = client.execute(request).await?;
    let status = response.status();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let remaining = MAX_FEATURE_CONFIG_BYTES.saturating_sub(bytes.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        bytes.extend_from_slice(&chunk[..take]);
    }
    let body = String::from_utf8_lossy(&bytes);
    if !status.is_success() {
        anyhow::bail!("HTTP {}: {}", status.as_u16(), body.trim());
    }
    parse_create_response_flag(&body)
}

// ============================================================================
// CreateResponse (POST /v1/responses) 请求构造与头装饰
// ============================================================================

/// 构造真实 Kiro IDE 发送给 `/v1/responses` 的 `User-Agent`：
/// `KiroIDE <version> <machine_id> KAS/<agent_version> acp-client/kiro-ide`
pub fn responses_user_agent(kiro_ver: &str, machine_id: &str) -> String {
    let mid = machine_id.trim();
    if mid.is_empty() {
        format!("KiroIDE {kiro_ver} KAS/{KIRO_AGENT_SERVICE_VERSION} acp-client/kiro-ide")
    } else {
        format!("KiroIDE {kiro_ver} {mid} KAS/{KIRO_AGENT_SERVICE_VERSION} acp-client/kiro-ide")
    }
}

/// 为 `POST /v1/responses` 追加真实 Kiro IDE（KAS）请求头。
///
/// 注意：与 `generateAssistantResponse` 不同，`/v1/responses` 使用 `x-amzn-kiro-profile`
/// （而非 `x-amzn-kiro-profile-arn`），且不发送 `aws-sdk-js` 系列的 `amz-sdk-*` 头。
pub fn decorate_responses_request(req: RequestBuilder, ctx: &RequestContext<'_>) -> RequestBuilder {
    let version = kiro_version::effective(&ctx.config.kiro_version);
    let attempt = ctx.sdk_attempt.clamp(1, KIRO_RESPONSES_IDE_ATTEMPTS);

    let mut req = req
        .header("content-type", "application/json")
        .header("accept", "text/event-stream")
        .header("user-agent", responses_user_agent(&version, ctx.machine_id))
        .header("x-amzn-kiro-origin", "AI_EDITOR")
        .header("x-amzn-codewhisperer-optout", "true")
        .header(
            "x-amzn-kiro-attempt",
            format!("{attempt};max={KIRO_RESPONSES_IDE_ATTEMPTS}"),
        )
        .header("Authorization", format!("Bearer {}", ctx.token));

    if let Some(token_type) = ctx.credentials.token_type_header() {
        req = req.header("tokentype", token_type);
    }
    if let Some(arn) = ctx.credentials.streaming_profile_arn() {
        req = req.header("x-amzn-kiro-profile", arn);
    }
    req
}

/// 将标准 `KiroRequest` JSON（`conversationState` / `additionalModelRequestFields`）
/// 转换为 `POST /v1/responses` 所需的 OpenAI Responses 风格请求体 JSON。
pub fn build_responses_request_body(
    canonical_kiro_json: &str,
    profile_arn: Option<&str>,
) -> anyhow::Result<String> {
    let root: Value = serde_json::from_str(canonical_kiro_json)
        .map_err(|e| anyhow::anyhow!("解析标准 KiroRequest JSON 失败: {e}"))?;
    let state = root
        .get("conversationState")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("KiroRequest 缺少 conversationState"))?;
    let current = state
        .get("currentMessage")
        .and_then(|v| v.get("userInputMessage"))
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("KiroRequest 缺少 currentMessage.userInputMessage"))?;

    let model = current
        .get("modelId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let origin = current
        .get("origin")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("AI_EDITOR")
        .to_string();
    let effective_profile_arn = profile_arn
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            root.get("profileArn")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .map(str::to_string);

    let mut metadata = Map::new();
    let agent_mode = state
        .get("agentTaskType")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("vibe");
    metadata.insert("kiro:agent_mode".to_string(), json!(agent_mode));
    if let Some(conv_id) = state
        .get("conversationId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        metadata.insert("kiro:conversation_id".to_string(), json!(conv_id));
    }
    if let Some(cont_id) = state
        .get("agentContinuationId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        metadata.insert("kiro:agent_continuation_id".to_string(), json!(cont_id));
    }

    let mut input: Vec<Value> = Vec::new();
    if let Some(history) = state.get("history").and_then(Value::as_array) {
        for entry in history {
            if let Some(user_msg) = entry.get("userInputMessage").and_then(Value::as_object) {
                input.extend(convert_user_turn_items(user_msg));
            }
            if let Some(asst_msg) = entry
                .get("assistantResponseMessage")
                .and_then(Value::as_object)
            {
                input.extend(convert_assistant_turn_items(asst_msg));
            }
        }
    }
    let current_items = convert_user_turn_items(current);
    if current_items.is_empty() && input.is_empty() {
        input.push(json!({"role": "user", "content": " "}));
    } else {
        input.extend(current_items);
    }

    let mut tools: Vec<Value> = Vec::new();
    if let Some(tool_list) = current
        .get("userInputMessageContext")
        .and_then(|c| c.get("tools"))
        .and_then(Value::as_array)
    {
        for tool in tool_list {
            let Some(spec) = tool.get("toolSpecification").and_then(Value::as_object) else {
                continue;
            };
            let name = spec
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let description = spec
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let mut item = Map::new();
            item.insert("type".to_string(), json!("function"));
            item.insert("name".to_string(), json!(name));
            item.insert("description".to_string(), json!(description));
            if let Some(schema) = spec
                .get("inputSchema")
                .and_then(|s| s.get("json"))
                .filter(|v| !v.is_null())
            {
                item.insert("parameters".to_string(), schema.clone());
            }
            tools.push(Value::Object(item));
        }
    }

    let mut body = Map::new();
    body.insert("model".to_string(), json!(model));
    body.insert("input".to_string(), Value::Array(input));
    if !tools.is_empty() {
        body.insert("tools".to_string(), Value::Array(tools));
    }
    body.insert("stream".to_string(), json!(true));
    body.insert("origin".to_string(), json!(origin));
    if let Some(arn) = effective_profile_arn {
        body.insert("profileArn".to_string(), json!(arn));
    }
    if !metadata.is_empty() {
        body.insert("metadata".to_string(), Value::Object(metadata));
    }
    if let Some(reasoning) = build_responses_reasoning(root.get("additionalModelRequestFields")) {
        body.insert("reasoning".to_string(), Value::Object(reasoning));
    }

    serde_json::to_string(&Value::Object(body))
        .map_err(|e| anyhow::anyhow!("序列化 CreateResponse 请求体失败: {e}"))
}

fn build_responses_reasoning(fields: Option<&Value>) -> Option<Map<String, Value>> {
    let fields = fields?.as_object()?;
    let nested = |parent: &str, key: &str| -> Option<String> {
        fields
            .get(parent)
            .and_then(Value::as_object)
            .and_then(|m| m.get(key))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let mut out = Map::new();
    if let Some(v) = nested("thinking", "type") {
        out.insert("type".to_string(), json!(v));
    }
    if let Some(effort) = nested("output_config", "effort").or_else(|| nested("reasoning", "effort"))
    {
        out.insert("effort".to_string(), json!(effort));
    }
    if let Some(summary) = nested("thinking", "display") {
        out.insert("summary".to_string(), json!(summary));
    }
    if out.is_empty() { None } else { Some(out) }
}

fn convert_user_turn_items(msg: &Map<String, Value>) -> Vec<Value> {
    let mut items = Vec::new();
    if let Some(tool_results) = msg
        .get("userInputMessageContext")
        .and_then(|c| c.get("toolResults"))
        .and_then(Value::as_array)
    {
        for tr in tool_results {
            let call_id = tr
                .get("toolUseId")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let mut text_parts: Vec<String> = Vec::new();
            if let Some(content_arr) = tr.get("content").and_then(Value::as_array) {
                for block in content_arr {
                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                        text_parts.push(t.to_string());
                    } else if let Some(j) = block.get("json").filter(|v| !v.is_null())
                        && let Ok(serialized) = serde_json::to_string(j)
                    {
                        text_parts.push(serialized);
                    }
                }
            }
            items.push(json!({
                "type": "function_call_output",
                "call_id": call_id,
                "output": text_parts.join("\n"),
            }));
        }
    }

    let text = msg
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let mut media_parts: Vec<Value> = Vec::new();
    if let Some(images) = msg.get("images").and_then(Value::as_array) {
        for img in images {
            let bytes = img
                .get("source")
                .and_then(|s| s.get("bytes"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if bytes.is_empty() {
                continue;
            }
            let fmt = match img
                .get("format")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("png")
                .to_ascii_lowercase()
                .as_str()
            {
                "jpg" => "jpeg".to_string(),
                other => other.to_string(),
            };
            media_parts.push(json!({
                "type": "input_image",
                "image_url": format!("data:image/{fmt};base64,{bytes}"),
            }));
        }
    }

    if !media_parts.is_empty() {
        let mut content_parts = Vec::with_capacity(media_parts.len() + 1);
        if !text.is_empty() {
            content_parts.push(json!({"type": "input_text", "text": text}));
        }
        content_parts.extend(media_parts);
        items.push(json!({"role": "user", "content": content_parts}));
    } else if !text.is_empty() {
        items.push(json!({"role": "user", "content": text}));
    }

    items
}

fn convert_assistant_turn_items(msg: &Map<String, Value>) -> Vec<Value> {
    let mut items = Vec::new();
    if let Some(reasoning) = msg.get("reasoningContent").filter(|v| v.is_object()) {
        if let Ok(encoded) = serde_json::to_string(reasoning) {
            items.push(json!({
                "type": "reasoning",
                "summary": [],
                "encrypted_content": encoded,
            }));
        }
    }
    if let Some(content) = msg
        .get("content")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        items.push(json!({"role": "assistant", "content": content}));
    }
    if let Some(tool_uses) = msg.get("toolUses").and_then(Value::as_array) {
        for tu in tool_uses {
            let call_id = tu
                .get("toolUseId")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let name = tu.get("name").and_then(Value::as_str).unwrap_or_default();
            let input_val = tu
                .get("input")
                .filter(|v| !v.is_null())
                .cloned()
                .unwrap_or_else(|| json!({}));
            let arguments = serde_json::to_string(&input_val).unwrap_or_else(|_| "{}".to_string());
            items.push(json!({
                "type": "function_call",
                "call_id": call_id,
                "name": name,
                "arguments": arguments,
            }));
        }
    }
    items
}

// ============================================================================
// CreateResponse HTTP 错误规范化（统一复用 KiroProvider 现有故障转移逻辑）
// ============================================================================

/// 规范化后的 `CreateResponse` 非 200 HTTP 错误，可直接喂入 `KiroProvider` 现有分支。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedResponsesError {
    pub status: u16,
    pub body: String,
    pub retry_after_secs: Option<u64>,
}

/// 将 `CreateResponse` 错误码映射为旧协议 `generateAssistantResponse` 的 `reason`。
pub fn map_responses_error_reason(status: u16, code: &str) -> String {
    if status == 413 {
        return "CONTENT_LENGTH_EXCEEDS_THRESHOLD".to_string();
    }
    let code = code.trim();
    if code.is_empty() {
        return String::new();
    }
    match code {
        "rate_limit_exceeded" => "USER_REQUEST_RATE_EXCEEDED".to_string(),
        "context_length_exceeded" => "CONTENT_LENGTH_EXCEEDS_THRESHOLD".to_string(),
        "server_is_overloaded" => "MODEL_TEMPORARILY_UNAVAILABLE".to_string(),
        "model_not_found" => "INVALID_MODEL_ID".to_string(),
        "invalid_function_parameters" => "TOOL_SCHEMA_INVALID".to_string(),
        "invalid_json" => "REQUEST_BODY_INVALID_JSON".to_string(),
        "kiro:model_requires_user_opt_in" => "MODEL_REQUIRES_USER_OPT_IN".to_string(),
        "credit_balance_exhausted" | "insufficient_quota" => "MONTHLY_REQUEST_COUNT".to_string(),
        "temporarily_suspended" | "account_suspended" => "TEMPORARILY_SUSPENDED".to_string(),
        other => {
            if let Some(rest) = other.strip_prefix("kiro:") {
                rest.to_ascii_uppercase()
            } else {
                other.to_string()
            }
        }
    }
}

fn millis_to_retry_after_secs(ms: f64) -> Option<u64> {
    if !ms.is_finite() || ms <= 0.0 {
        return None;
    }
    let secs = (ms / 1000.0).ceil() as u64;
    Some(secs.clamp(1, 3600))
}

/// 将 `POST /v1/responses` 的非 200 错误响应规范化为 `{"message","reason"}` + 兼容状态码。
pub fn normalize_responses_http_error(
    status: u16,
    headers: &http::HeaderMap,
    raw_body: &str,
) -> NormalizedResponsesError {
    let mut message = String::new();
    let mut err_type = String::new();
    let mut code = String::new();
    let mut body_retry_ms: Option<f64> = None;

    if let Ok(parsed) = serde_json::from_str::<Value>(raw_body) {
        if let Some(err) = parsed.get("error").and_then(Value::as_object) {
            if let Some(m) = err.get("message").and_then(Value::as_str) {
                message = m.to_string();
            }
            if let Some(t) = err.get("type").and_then(Value::as_str) {
                err_type = t.to_string();
            }
            if let Some(c) = err.get("code").and_then(Value::as_str) {
                code = c.to_string();
            }
        }
        if message.is_empty() {
            message = parsed
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| parsed.get("Message").and_then(Value::as_str))
                .unwrap_or_default()
                .to_string();
        }
        if code.is_empty() {
            if let Some(r) = parsed.get("reason").and_then(Value::as_str) {
                code = r.to_string();
            }
        }
        if err_type.is_empty() {
            if let Some(t) = parsed.get("__type").and_then(Value::as_str) {
                err_type = t.to_string();
            }
        }
        body_retry_ms = parsed
            .get("retryAfterMilliseconds")
            .and_then(Value::as_f64)
            .or_else(|| {
                parsed
                    .pointer("/error/retryAfterMilliseconds")
                    .and_then(Value::as_f64)
            });
    }

    if message.is_empty() {
        let trimmed = raw_body.trim();
        message = if trimmed.is_empty() {
            format!("CreateResponse HTTP {status}")
        } else {
            trimmed.to_string()
        };
    }

    // 额度耗尽优先映射为 402 + MONTHLY_REQUEST_COUNT，确保自动禁用并换号
    let is_quota_exhausted = status == 402
        || matches!(
            code.as_str(),
            "credit_balance_exhausted" | "insufficient_quota"
        )
        || matches!(
            err_type.as_str(),
            "insufficient_quota" | "credit_balance_exhausted"
        );

    let effective_status = if is_quota_exhausted {
        402
    } else if status == 413 || code == "context_length_exceeded" {
        400
    } else if status == 404 && code == "model_not_found" {
        400
    } else {
        status
    };

    let mut reason = map_responses_error_reason(status, &code);
    if is_quota_exhausted && reason.is_empty() {
        reason = "MONTHLY_REQUEST_COUNT".to_string();
    } else if reason.is_empty() && err_type == "too_many_requests" {
        reason = "USER_REQUEST_RATE_EXCEEDED".to_string();
    }

    let retry_after_secs = headers
        .get("x-amzn-kiro-ratelimit-retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .and_then(millis_to_retry_after_secs)
        .or_else(|| body_retry_ms.and_then(millis_to_retry_after_secs));

    let mut out = Map::new();
    out.insert("message".to_string(), json!(message));
    if !reason.is_empty() {
        out.insert("reason".to_string(), json!(reason));
    }

    NormalizedResponsesError {
        status: effective_status,
        body: Value::Object(out).to_string(),
        retry_after_secs,
    }
}

/// 判断旧端点 `429` 响应是否为 `USER_REQUEST_RATE_EXCEEDED`（账号迁入 `CreateResponse` 时的典型信号）。
pub fn is_user_request_rate_exceeded(body: &str) -> bool {
    if !body.contains("USER_REQUEST_RATE_EXCEEDED") {
        return false;
    }
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("reason")
                .and_then(Value::as_str)
                .or_else(|| v.pointer("/error/reason").and_then(Value::as_str))
                .map(|r| r == "USER_REQUEST_RATE_EXCEEDED")
        })
        .unwrap_or(true)
}

// ============================================================================
// CreateResponse SSE → 合成 AWS Event Stream Frame 适配器
// ============================================================================

/// 将 `POST /v1/responses` 的 SSE 字节流实时转换为与 `generateAssistantResponse`
/// 完全兼容的 [`Frame`] 序列。
pub struct ResponsesSseAdapter {
    line_buf: Vec<u8>,
    queue: VecDeque<Frame>,
    /// `function_call` 的 `item.id` → `call_id` 映射。
    call_ids: HashMap<String, String>,
    /// `call_id` → 工具名称（`ToolUseEvent` 反序列化必填 `name`）。
    call_names: HashMap<String, String>,
    /// 最近打开的工具调用 ID（用于不带 `item_id` 的参数增量事件兜底）。
    last_call: Option<String>,
    /// 已打开尚未收尾的工具调用集合。
    open_calls: HashSet<String>,
    /// 已收尾（含 incomplete）的工具调用集合，防止重复 `.done` 重新打开零参工具调用。
    closed_calls: HashSet<String>,
    /// 已收到过任意参数分片的工具调用集合（避免 `.done` 重复吐参）。
    argued_calls: HashSet<String>,
    /// 已通过 `.delta` 流式输出过正文的片段（`"{item_id}\0{content_index}"`）。
    text_streamed: HashSet<String>,
    /// 当前推理块是否已经通过 `reasoning_text.delta` / `reasoning.delta` 流式吐出过思考文本。
    reasoning_streamed: bool,
    /// 当前推理块已通过 `reasoning_summary_text.delta/.done` 吐出过的摘要分段索引集合（`summary_index`）。
    reasoning_summary_streamed: HashSet<usize>,
    /// 本轮响应是否包含 `refusal` 内容块。
    refused: bool,
    max_line_bytes: usize,
}

impl Default for ResponsesSseAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponsesSseAdapter {
    pub fn new() -> Self {
        Self {
            line_buf: Vec::with_capacity(4096),
            queue: VecDeque::new(),
            call_ids: HashMap::new(),
            call_names: HashMap::new(),
            last_call: None,
            open_calls: HashSet::new(),
            closed_calls: HashSet::new(),
            argued_calls: HashSet::new(),
            text_streamed: HashSet::new(),
            reasoning_streamed: false,
            reasoning_summary_streamed: HashSet::new(),
            refused: false,
            max_line_bytes: MAX_RESPONSES_SSE_LINE_BYTES,
        }
    }

    /// 喂入一段原始 SSE 响应字节，按换行切片并解析所有完整事件行。
    /// 若单包中某行超长或 JSON 损坏，先记录错误但继续消费同包后续事件行（如 `response.completed`），防止丢帧。
    pub fn feed(&mut self, data: &[u8]) -> ParseResult<()> {
        let mut rest = data;
        let mut first_err: Option<ParseError> = None;
        while let Some(nl_pos) = rest.iter().position(|&b| b == b'\n') {
            let segment = &rest[..nl_pos];
            rest = &rest[nl_pos + 1..];
            let new_len = self.line_buf.len() + segment.len();
            if new_len > self.max_line_bytes {
                self.line_buf.clear();
                first_err.get_or_insert(ParseError::MessageTooLarge {
                    length: new_len.min(u32::MAX as usize) as u32,
                    max: self.max_line_bytes as u32,
                });
                continue;
            }
            self.line_buf.extend_from_slice(segment);
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let parsed = parse_sse_line(&self.line_buf);
            self.line_buf.clear();
            if self.line_buf.capacity() > 64 * 1024 {
                self.line_buf.shrink_to(4096);
            }
            match parsed {
                Ok(Some(event)) => self.process_event(&event),
                Ok(None) => {}
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }
        }

        if !rest.is_empty() {
            let new_len = self.line_buf.len() + rest.len();
            if new_len > self.max_line_bytes {
                self.line_buf.clear();
                first_err.get_or_insert(ParseError::MessageTooLarge {
                    length: new_len.min(u32::MAX as usize) as u32,
                    max: self.max_line_bytes as u32,
                });
            } else {
                self.line_buf.extend_from_slice(rest);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    /// 弹出下一个已就绪的合成 [`Frame`]。
    pub fn pop_frame(&mut self) -> Option<Frame> {
        self.queue.pop_front()
    }

    /// 尾部是否存在尚未以换行结束的有效数据（纯空白、SSE 注释以及 `data: [DONE]` / 空 `data:` 不算截断）。
    pub fn has_pending_data(&self) -> bool {
        if !self.queue.is_empty() {
            return true;
        }
        let trimmed = self.line_buf.trim_ascii();
        if trimmed.is_empty() || trimmed.starts_with(b":") {
            return false;
        }
        if let Some(rest) = trimmed.strip_prefix(b"data:") {
            let payload = rest.trim_ascii();
            if payload.is_empty() || payload == b"[DONE]" {
                return false;
            }
        }
        true
    }

    fn emit_event(&mut self, event_type: &str, payload: Value) {
        let mut headers = Headers::new();
        headers.insert(
            ":message-type".to_string(),
            HeaderValue::String("event".to_string()),
        );
        headers.insert(
            ":event-type".to_string(),
            HeaderValue::String(event_type.to_string()),
        );
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        self.queue.push_back(Frame {
            headers,
            payload: bytes,
        });
    }

    fn emit_error(&mut self, error_code: &str, payload: String) {
        let mut headers = Headers::new();
        headers.insert(
            ":message-type".to_string(),
            HeaderValue::String("error".to_string()),
        );
        headers.insert(
            ":error-code".to_string(),
            HeaderValue::String(error_code.to_string()),
        );
        self.queue.push_back(Frame {
            headers,
            payload: payload.into_bytes(),
        });
    }

    fn process_event(&mut self, event: &Value) {
        let Some(event_type) = event.get("type").and_then(Value::as_str) else {
            return;
        };
        match event_type {
            "response.output_text.delta" => {
                if let Some(delta) = event
                    .get("delta")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    self.text_streamed.insert(part_key(event));
                    self.emit_event("assistantResponseEvent", json!({"content": delta}));
                }
            }
            "response.output_text.done" => {
                let key = part_key(event);
                if !self.text_streamed.contains(&key) {
                    if let Some(text) = event
                        .get("text")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.text_streamed.insert(key);
                        self.emit_event("assistantResponseEvent", json!({"content": text}));
                    }
                }
            }
            "response.refusal.delta" => {
                self.refused = true;
                if let Some(delta) = event
                    .get("delta")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    self.text_streamed.insert(part_key(event));
                    self.emit_event("assistantResponseEvent", json!({"content": delta}));
                }
            }
            "response.refusal.done" => {
                self.refused = true;
                let key = part_key(event);
                if !self.text_streamed.contains(&key) {
                    if let Some(refusal) = event
                        .get("refusal")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.text_streamed.insert(key);
                        self.emit_event("assistantResponseEvent", json!({"content": refusal}));
                    }
                }
            }
            "response.reasoning_text.delta" | "response.reasoning.delta" => {
                if let Some(delta) = event
                    .get("delta")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    self.reasoning_streamed = true;
                    self.emit_event("reasoningContentEvent", json!({"text": delta}));
                }
            }
            "response.reasoning_summary_text.delta" => {
                if !self.reasoning_streamed {
                    if let Some(delta) = event
                        .get("delta")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.reasoning_summary_streamed
                            .insert(summary_part_index(event));
                        self.emit_event("reasoningContentEvent", json!({"text": delta}));
                    }
                }
            }
            "response.reasoning_summary_text.done" => {
                if !self.reasoning_streamed {
                    let idx = summary_part_index(event);
                    if !self.reasoning_summary_streamed.contains(&idx) {
                        if let Some(text) = event
                            .get("text")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            self.reasoning_summary_streamed.insert(idx);
                            self.emit_event("reasoningContentEvent", json!({"text": text}));
                        }
                    }
                }
            }
            "response.output_item.added" => {
                if let Some(item) = event.get("item").and_then(Value::as_object) {
                    match item.get("type").and_then(Value::as_str) {
                        Some("reasoning") => {
                            self.reasoning_streamed = false;
                            self.reasoning_summary_streamed.clear();
                        }
                        Some("function_call") => {
                            self.start_call(item);
                        }
                        _ => {}
                    }
                }
            }
            "response.function_call_arguments.delta" => {
                if let Some(delta) = event
                    .get("delta")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    if let Some(id) = self.call_for(event) {
                        self.argued_calls.insert(id.clone());
                        let name = self.call_names.get(&id).cloned().unwrap_or_default();
                        self.emit_event(
                            "toolUseEvent",
                            json!({"toolUseId": id, "name": name, "input": delta}),
                        );
                    }
                }
            }
            "response.function_call_arguments.done" => {
                if let Some(id) = self.call_for(event) {
                    if !self.argued_calls.contains(&id) {
                        if let Some(args) = event
                            .get("arguments")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            self.argued_calls.insert(id.clone());
                            let name = self.call_names.get(&id).cloned().unwrap_or_default();
                            self.emit_event(
                                "toolUseEvent",
                                json!({"toolUseId": id, "name": name, "input": args}),
                            );
                        }
                    }
                }
            }
            "response.output_item.done" => {
                if let Some(item) = event.get("item").and_then(Value::as_object) {
                    match item.get("type").and_then(Value::as_str) {
                        Some("message") => self.finish_message(item),
                        Some("reasoning") => self.finish_reasoning(item),
                        Some("function_call") => self.finish_call(item),
                        _ => {}
                    }
                }
            }
            "response.completed" | "response.incomplete" => {
                self.handle_completed(event_type, event);
            }
            "response.failed" => {
                let err_obj = event
                    .get("response")
                    .and_then(|r| r.get("error"))
                    .and_then(Value::as_object);
                self.handle_stream_error(err_obj);
            }
            "error" => {
                let err_obj = event
                    .get("error")
                    .and_then(Value::as_object)
                    .or_else(|| event.as_object());
                self.handle_stream_error(err_obj);
            }
            _ => {
                // kiro:keep_alive, kiro:code_reference.added, response.created/in_progress 等忽略
            }
        }
    }

    fn start_call(&mut self, item: &Map<String, Value>) {
        let Some(id) = first_non_empty_str(item, &["call_id", "id"]) else {
            return;
        };
        if self.open_calls.contains(&id) || self.closed_calls.contains(&id) {
            return;
        }
        if let Some(item_id) = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.call_ids.insert(item_id.to_string(), id.clone());
        }
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if !name.is_empty() {
            self.call_names.insert(id.clone(), name.clone());
        }
        self.last_call = Some(id.clone());
        self.open_calls.insert(id.clone());

        let mut payload = Map::new();
        payload.insert("toolUseId".to_string(), json!(id));
        payload.insert("name".to_string(), json!(name));
        if let Some(args) = item
            .get("arguments")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.argued_calls.insert(id);
            payload.insert("input".to_string(), json!(args));
        }
        self.emit_event("toolUseEvent", Value::Object(payload));
    }

    fn call_for(&self, event: &Value) -> Option<String> {
        let explicit_item_id = event
            .get("item_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let explicit_call_id = event
            .get("call_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());

        if let Some(item_id) = explicit_item_id {
            if let Some(mapped) = self.call_ids.get(item_id) {
                return self.open_calls.contains(mapped).then(|| mapped.clone());
            }
        }
        if let Some(call_id) = explicit_call_id {
            if self.open_calls.contains(call_id) {
                return Some(call_id.to_string());
            }
        }
        // 事件显式携带了 item_id 或 call_id 但未匹配到任何活跃调用时，绝不误路由到其它调用
        if explicit_item_id.is_some() || explicit_call_id.is_some() {
            return None;
        }
        self.last_call
            .as_ref()
            .filter(|id| self.open_calls.contains(*id))
            .cloned()
    }

    fn finish_call(&mut self, item: &Map<String, Value>) {
        let mut id = first_non_empty_str(item, &["call_id", "id"]).unwrap_or_default();
        if let Some(item_id) = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Some(mapped) = self.call_ids.get(item_id) {
                id = mapped.clone();
            }
        }
        if id.is_empty() || self.closed_calls.contains(&id) {
            return;
        }
        if let Some(item_name) = item
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.call_names.insert(id.clone(), item_name.to_string());
        }
        if !self.open_calls.contains(&id) {
            let has_name = item
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if !has_name || self.argued_calls.contains(&id) {
                return;
            }
            self.start_call(item);
        }
        self.open_calls.remove(&id);
        self.closed_calls.insert(id.clone());
        if self.last_call.as_deref() == Some(id.as_str()) {
            self.last_call = None;
        }

        // 若上游标记该工具调用为 incomplete，不发出 stop=true，交由下游既有的截断检测/恢复处理
        if item.get("status").and_then(Value::as_str) == Some("incomplete") {
            return;
        }

        let name = self.call_names.get(&id).cloned().unwrap_or_default();
        if let Some(args) = item
            .get("arguments")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if !self.argued_calls.contains(&id) {
                self.argued_calls.insert(id.clone());
                self.emit_event(
                    "toolUseEvent",
                    json!({"toolUseId": id, "name": name, "input": args}),
                );
            }
        }
        self.emit_event(
            "toolUseEvent",
            json!({"toolUseId": id, "name": name, "stop": true}),
        );
    }

    fn finish_message(&mut self, item: &Map<String, Value>) {
        let Some(content) = item.get("content").and_then(Value::as_array) else {
            return;
        };
        let item_id = item.get("id").and_then(Value::as_str).unwrap_or_default();
        for (idx, part) in content.iter().enumerate() {
            let Some(part_obj) = part.as_object() else {
                continue;
            };
            let key = format!("{item_id}\0{idx}");
            match part_obj.get("type").and_then(Value::as_str) {
                Some("output_text") | Some("text") => {
                    if !self.text_streamed.contains(&key) {
                        if let Some(text) = part_obj
                            .get("text")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            self.text_streamed.insert(key);
                            self.emit_event("assistantResponseEvent", json!({"content": text}));
                        }
                    }
                }
                Some("refusal") => {
                    self.refused = true;
                    if !self.text_streamed.contains(&key) {
                        if let Some(refusal) = part_obj
                            .get("refusal")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            self.text_streamed.insert(key);
                            self.emit_event("assistantResponseEvent", json!({"content": refusal}));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn finish_reasoning(&mut self, item: &Map<String, Value>) {
        let mut emitted_full_reasoning = self.reasoning_streamed;
        let had_streamed_summary = !self.reasoning_summary_streamed.is_empty();
        if let Some(raw) = item
            .get("encrypted_content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Ok(envelope) = serde_json::from_str::<Value>(raw) {
                if let Some(rt) = envelope.get("reasoningText").and_then(Value::as_object) {
                    if !emitted_full_reasoning && !had_streamed_summary {
                        if let Some(text) = rt
                            .get("text")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            emitted_full_reasoning = true;
                            self.emit_event("reasoningContentEvent", json!({"text": text}));
                        }
                    }
                    if let Some(sig) = rt
                        .get("signature")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.emit_event("reasoningContentEvent", json!({"signature": sig}));
                    }
                }
                if let Some(redacted) = envelope
                    .get("redactedContent")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    self.emit_event(
                        "reasoningContentEvent",
                        json!({"redactedContent": redacted}),
                    );
                }
            }
        }
        if !emitted_full_reasoning {
            if let Some(summary) = item.get("summary").and_then(Value::as_array) {
                for (idx, part) in summary.iter().enumerate() {
                    if self.reasoning_summary_streamed.contains(&idx) {
                        continue;
                    }
                    if let Some(text) = part
                        .as_object()
                        .filter(|o| o.get("type").and_then(Value::as_str) == Some("summary_text"))
                        .and_then(|o| o.get("text"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.emit_event("reasoningContentEvent", json!({"text": text}));
                    }
                }
            }
        }
        self.reasoning_streamed = false;
        self.reasoning_summary_streamed.clear();
    }

    fn handle_completed(&mut self, event_type: &str, event: &Value) {
        let response = event.get("response").and_then(Value::as_object);
        let mut stop_reason = "END_TURN".to_string();
        let is_incomplete = event_type == "response.incomplete"
            || response
                .and_then(|r| r.get("status"))
                .and_then(Value::as_str)
                == Some("incomplete");
        if is_incomplete {
            let reason = response
                .and_then(|r| r.get("incomplete_details"))
                .and_then(|d| d.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            stop_reason = match reason {
                "max_output_tokens" => "MAX_TOKENS".to_string(),
                "content_filter" => "CONTENT_FILTERED".to_string(),
                "compaction_required_for_model_handoff" => {
                    "COMPACTION_REQUIRED_FOR_MODEL_HANDOFF".to_string()
                }
                other if !other.is_empty() => other.to_ascii_uppercase(),
                _ => "END_TURN".to_string(),
            };
        }
        // 模型吐出 refusal 内容块且无其他截断原因时，统一映射为 CONTENT_FILTERED，
        // 使下游 MetadataEvent::content_filter_refusal_info() 产出标准 Anthropic stop_reason="refusal"。
        if self.refused && stop_reason == "END_TURN" {
            stop_reason = "CONTENT_FILTERED".to_string();
        }

        let usage = response
            .and_then(|r| r.get("usage"))
            .and_then(Value::as_object);

        let mut metadata = Map::new();
        metadata.insert("stopReason".to_string(), json!(stop_reason));
        if let Some(token_usage) = usage.and_then(extract_token_usage) {
            metadata.insert("tokenUsage".to_string(), token_usage);
        }
        self.emit_event("metadataEvent", Value::Object(metadata));

        if let Some(usage) = usage {
            if let Some(pct) = usage
                .get("kiro:context_usage_percentage")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
            {
                self.emit_event("contextUsageEvent", json!({"contextUsagePercentage": pct}));
            }
            if let Some(credits) = usage.get("kiro:credits").and_then(Value::as_object) {
                if let Some(val) = credits
                    .get("value")
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite() && *v >= 0.0)
                {
                    let unit = credits
                        .get("unit")
                        .and_then(Value::as_str)
                        .filter(|s| matches!(*s, "credit" | "credits"))
                        .unwrap_or("credit");
                    self.emit_event(
                        "meteringEvent",
                        json!({
                            "unit": unit,
                            "unitPlural": "credits",
                            "usage": val,
                        }),
                    );
                }
            }
        }
    }

    fn handle_stream_error(&mut self, err_obj: Option<&Map<String, Value>>) {
        let mut err_type = err_obj
            .and_then(|m| m.get("type"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if err_type == "error" {
            err_type.clear();
        }
        let mut code = err_obj
            .and_then(|m| m.get("code"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if err_type.is_empty()
            && matches!(
                code.as_str(),
                "invalid_request"
                    | "not_found"
                    | "too_many_requests"
                    | "insufficient_quota"
                    | "server_error"
                    | "model_error"
            )
        {
            err_type = std::mem::take(&mut code);
        }
        let raw_msg = err_obj
            .and_then(|m| m.get("message"))
            .and_then(Value::as_str)
            .unwrap_or_default();

        let mut reason = map_responses_error_reason(0, &code);
        if reason.is_empty() {
            reason = match err_type.as_str() {
                "insufficient_quota" | "credit_balance_exhausted" => {
                    "MONTHLY_REQUEST_COUNT".to_string()
                }
                "too_many_requests" => "USER_REQUEST_RATE_EXCEEDED".to_string(),
                _ => String::new(),
            };
        }
        let label = if !err_type.is_empty() {
            err_type.as_str()
        } else if !code.is_empty() {
            code.as_str()
        } else {
            "unknown"
        };
        let mut message = if raw_msg.is_empty() {
            format!("CreateResponse stream failed ({label})")
        } else {
            raw_msg.to_string()
        };

        let error_code = match (code.as_str(), err_type.as_str()) {
            ("server_is_overloaded", _) => "MODEL_TEMPORARILY_UNAVAILABLE",
            ("rate_limit_exceeded", _) | (_, "too_many_requests") => "ThrottlingException",
            ("context_length_exceeded", _) => {
                if !message.to_ascii_lowercase().contains("too long")
                    && !message.to_ascii_lowercase().contains("context length")
                {
                    message = format!("Input is too long: {message}");
                }
                "ValidationException"
            }
            ("insufficient_quota" | "credit_balance_exhausted", _) | (_, "insufficient_quota") => {
                "AccessDeniedException"
            }
            (
                "invalid_function_parameters"
                | "invalid_json"
                | "model_not_found"
                | "kiro:model_requires_user_opt_in",
                _,
            )
            | (_, "invalid_request" | "not_found") => "ValidationException",
            _ if !reason.is_empty() => reason.as_str(),
            _ => "InternalServerError",
        };

        let mut payload = Map::new();
        payload.insert("message".to_string(), json!(message));
        if !reason.is_empty() {
            payload.insert("reason".to_string(), json!(reason));
        }
        self.emit_error(error_code, Value::Object(payload).to_string());
    }
}

fn parse_sse_line(raw: &[u8]) -> ParseResult<Option<Value>> {
    let line = std::str::from_utf8(raw).map_err(|e| {
        ParseError::HeaderParseFailed(format!("CreateResponse SSE 行非合法 UTF-8: {e}"))
    })?;
    let Some(data) = line.strip_prefix("data:") else {
        // event:, id:, retry:, 注释与空行均跳过
        return Ok(None);
    };
    let data = data.trim();
    if data.is_empty() || data == "[DONE]" {
        return Ok(None);
    }
    if !data.starts_with('{') {
        tracing::debug!("跳过非 JSON 的 CreateResponse SSE 数据行: {:.200}", data);
        return Ok(None);
    }
    let event: Value = serde_json::from_str(data).map_err(ParseError::PayloadDeserialize)?;
    Ok(Some(event))
}

fn part_key(event: &Value) -> String {
    let item_id = event
        .get("item_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let idx = event
        .get("content_index")
        .and_then(|v| (!v.is_null()).then(|| v.to_string()))
        .unwrap_or_else(|| "0".to_string());
    format!("{item_id}\0{idx}")
}

fn summary_part_index(event: &Value) -> usize {
    event
        .get("summary_index")
        .or_else(|| event.get("content_index"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize
}

fn first_non_empty_str(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = map.get(*key).and_then(Value::as_str) {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

/// 仅当 `usage` 实际携带 token 计数字段时提取 `MetadataEvent.tokenUsage`；
/// Kiro 当前仅下发 `kiro:credits` 与 `kiro:context_usage_percentage` 时返回 `None`，避免伪造 0。
fn extract_token_usage(usage: &Map<String, Value>) -> Option<Value> {
    let camel_present = [
        "uncachedInputTokens",
        "outputTokens",
        "cacheReadInputTokens",
        "cacheWriteInputTokens",
    ]
    .iter()
    .any(|k| usage.get(*k).and_then(Value::as_i64).is_some());
    if camel_present {
        return Some(json!({
            "uncachedInputTokens": usage.get("uncachedInputTokens").and_then(Value::as_i64).unwrap_or(0).max(0),
            "outputTokens": usage.get("outputTokens").and_then(Value::as_i64).unwrap_or(0).max(0),
            "cacheReadInputTokens": usage.get("cacheReadInputTokens").and_then(Value::as_i64).unwrap_or(0).max(0),
            "cacheWriteInputTokens": usage.get("cacheWriteInputTokens").and_then(Value::as_i64).unwrap_or(0).max(0),
        }));
    }

    let input_tokens = usage.get("input_tokens").and_then(Value::as_i64);
    let output_tokens = usage.get("output_tokens").and_then(Value::as_i64);
    if input_tokens.is_none() && output_tokens.is_none() {
        return None;
    }
    let cached = usage
        .get("input_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let total_in = input_tokens.unwrap_or(0).max(0);
    let uncached = total_in.saturating_sub(cached);
    Some(json!({
        "uncachedInputTokens": uncached,
        "outputTokens": output_tokens.unwrap_or(0).max(0),
        "cacheReadInputTokens": cached,
        "cacheWriteInputTokens": 0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kiro::model::events::Event;

    #[test]
    fn wire_key_matches_kiro_ide_salted_sha256() {
        let key = derive_feature_wire_key("create_response_api");
        assert_eq!(key.len(), 64);
        assert!(
            key.starts_with("8242f5d7e306898a"),
            "unexpected wire key: {key}"
        );
        assert_eq!(create_response_feature_key(), key);
    }

    #[test]
    fn parse_feature_flag_handles_control_experiment_and_non_string() {
        let key = create_response_feature_key();
        let enabled_json = json!({"configuration": { key: "create_response" }}).to_string();
        assert!(parse_create_response_flag(&enabled_json).unwrap());

        let control_json = json!({"configuration": { key: "legacy" }}).to_string();
        assert!(!parse_create_response_flag(&control_json).unwrap());

        let missing_json = json!({"configuration": { "other": "create_response" }}).to_string();
        assert!(!parse_create_response_flag(&missing_json).unwrap());

        let bool_json = json!({"configuration": { key: true }}).to_string();
        assert!(!parse_create_response_flag(&bool_json).unwrap());
    }

    #[test]
    fn build_responses_request_converts_history_tools_images_reasoning_and_metadata() {
        let canonical = json!({
            "conversationState": {
                "conversationId": "conv-1",
                "agentContinuationId": "cont-2",
                "agentTaskType": "vibe",
                "history": [
                    {
                        "userInputMessage": {
                            "content": "inspect image",
                            "modelId": "claude-opus-4.6",
                            "images": [
                                {"format": "png", "source": {"bytes": "iVBORw0KGgo="}}
                            ]
                        }
                    },
                    {
                        "assistantResponseMessage": {
                            "content": "calling tool",
                            "reasoningContent": {
                                "reasoningText": {"text": "plan", "signature": "sig-1"}
                            },
                            "toolUses": [
                                {"toolUseId": "call_1", "name": "read_file", "input": {"path": "/a.rs"}}
                            ]
                        }
                    },
                    {
                        "userInputMessage": {
                            "content": "",
                            "modelId": "claude-opus-4.6",
                            "userInputMessageContext": {
                                "toolResults": [
                                    {
                                        "toolUseId": "call_1",
                                        "content": [{"text": "line1"}, {"text": "line2"}]
                                    }
                                ]
                            }
                        }
                    }
                ],
                "currentMessage": {
                    "userInputMessage": {
                        "content": "summarize",
                        "modelId": "claude-opus-4.6",
                        "origin": "AI_EDITOR",
                        "userInputMessageContext": {
                            "tools": [
                                {
                                    "toolSpecification": {
                                        "name": "read_file",
                                        "description": "Read a file",
                                        "inputSchema": {
                                            "json": {"type": "object", "properties": {"path": {"type": "string"}}}
                                        }
                                    }
                                }
                            ]
                        }
                    }
                }
            },
            "additionalModelRequestFields": {
                "output_config": {"effort": "high"}
            }
        })
        .to_string();

        let body_str = build_responses_request_body(
            &canonical,
            Some("arn:aws:codewhisperer:us-east-1:123:profile/TEST"),
        )
        .unwrap();
        let body: Value = serde_json::from_str(&body_str).unwrap();

        assert_eq!(body["model"], "claude-opus-4.6");
        assert_eq!(body["stream"], true);
        assert_eq!(body["origin"], "AI_EDITOR");
        assert_eq!(
            body["profileArn"],
            "arn:aws:codewhisperer:us-east-1:123:profile/TEST"
        );
        assert_eq!(body["metadata"]["kiro:agent_mode"], "vibe");
        assert_eq!(body["metadata"]["kiro:conversation_id"], "conv-1");
        assert_eq!(body["metadata"]["kiro:agent_continuation_id"], "cont-2");
        assert_eq!(body["reasoning"]["effort"], "high");

        let input = body["input"].as_array().unwrap();
        assert_eq!(input.len(), 6);
        assert_eq!(input[0]["role"], "user");
        assert_eq!(input[0]["content"][0]["type"], "input_text");
        assert_eq!(input[0]["content"][1]["type"], "input_image");
        assert_eq!(
            input[0]["content"][1]["image_url"],
            "data:image/png;base64,iVBORw0KGgo="
        );

        assert_eq!(input[1]["type"], "reasoning");
        let replayed: Value =
            serde_json::from_str(input[1]["encrypted_content"].as_str().unwrap()).unwrap();
        assert_eq!(replayed["reasoningText"]["signature"], "sig-1");

        assert_eq!(input[2]["role"], "assistant");
        assert_eq!(input[2]["content"], "calling tool");

        assert_eq!(input[3]["type"], "function_call");
        assert_eq!(input[3]["call_id"], "call_1");
        assert_eq!(input[3]["name"], "read_file");
        assert_eq!(input[3]["arguments"], r#"{"path":"/a.rs"}"#);

        assert_eq!(input[4]["type"], "function_call_output");
        assert_eq!(input[4]["call_id"], "call_1");
        assert_eq!(input[4]["output"], "line1\nline2");

        assert_eq!(input[5]["role"], "user");
        assert_eq!(input[5]["content"], "summarize");

        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["name"], "read_file");
        assert_eq!(body["tools"][0]["parameters"]["type"], "object");
    }

    #[test]
    fn sse_adapter_decodes_reasoning_text_tools_and_usage_across_split_chunks() {
        let sse = concat!(
            "event: response.created\n",
            "data: {\"type\":\"response.created\"}\n\n",
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\"}}\n",
            "data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"step 1\"}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\",\"encrypted_content\":\"{\\\"reasoningText\\\":{\\\"text\\\":\\\"step 1\\\",\\\"signature\\\":\\\"sig-xyz\\\"}}\"}}\n",
            "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"content_index\":0,\"delta\":\"Hel\"}\n",
            "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"content_index\":0,\"delta\":\"lo\"}\n",
            "data: {\"type\":\"response.output_text.done\",\"item_id\":\"msg_1\",\"content_index\":0,\"text\":\"Hello\"}\n",
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_abc\",\"name\":\"read_file\"}}\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"delta\":\"{\\\"path\\\":\"}\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"delta\":\"\\\"/tmp/a\\\"}\"}\n",
            "data: {\"type\":\"response.function_call_arguments.done\",\"item_id\":\"fc_1\",\"arguments\":\"{\\\"path\\\":\\\"/tmp/a\\\"}\"}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_abc\",\"name\":\"read_file\",\"status\":\"completed\"}}\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"kiro:context_usage_percentage\":42.5,\"kiro:credits\":{\"value\":0.125}}}}\n",
            "data: [DONE]\n\n",
        );

        let mut adapter = ResponsesSseAdapter::new();
        // 故意按 17 字节小块切分喂入，验证跨 chunk 边界与 UTF-8 安全
        for chunk in sse.as_bytes().chunks(17) {
            adapter.feed(chunk).unwrap();
        }
        assert!(!adapter.has_pending_data() || !adapter.queue.is_empty());

        let mut events = Vec::new();
        while let Some(frame) = adapter.pop_frame() {
            events.push(Event::from_frame(frame).unwrap());
        }
        assert!(!adapter.has_pending_data());

        // 校验推理（不重复吐 text，且携带 signature）
        let reasoning_texts: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::ReasoningContent(r) => r.text.clone(),
                _ => None,
            })
            .collect();
        assert_eq!(reasoning_texts, vec!["step 1"]);
        let reasoning_sigs: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::ReasoningContent(r) => r.signature.clone(),
                _ => None,
            })
            .collect();
        assert_eq!(reasoning_sigs, vec!["sig-xyz"]);

        // 校验正文（.done 不重复吐 Hello）
        let text: String = events
            .iter()
            .filter_map(|e| match e {
                Event::AssistantResponse(a) => Some(a.content.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(text, "Hello");

        // 校验工具调用（所有增量与 stop 帧均携带非空 name，且参数不重复）
        let tool_events: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::ToolUse(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        assert!(tool_events.iter().all(|t| t.name == "read_file" && t.tool_use_id == "call_abc"));
        let joined_args: String = tool_events.iter().map(|t| t.input.as_str()).collect();
        assert_eq!(joined_args, r#"{"path":"/tmp/a"}"#);
        assert!(tool_events.last().unwrap().stop);

        // 校验 metadata、contextUsage 与 meteringEvent（unit 满足成本账本校验）
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Metadata(m) if m.stop_reason.as_deref() == Some("END_TURN") && m.token_usage.is_none()
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::ContextUsage(c) if (c.context_usage_percentage - 42.5).abs() < 1e-6
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Metering(m) if m.unit == "credit" && (m.usage - 0.125).abs() < 1e-9
        )));
    }

    #[test]
    fn sse_adapter_handles_refusal_incomplete_and_stream_error() {
        let sse = concat!(
            "data: {\"type\":\"response.refusal.done\",\"item_id\":\"m1\",\"content_index\":0,\"refusal\":\"cannot comply\"}\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n",
            "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"server_is_overloaded\",\"message\":\"busy\"}}}\n",
        );
        let mut adapter = ResponsesSseAdapter::new();
        adapter.feed(sse.as_bytes()).unwrap();
        let mut events = Vec::new();
        while let Some(frame) = adapter.pop_frame() {
            events.push(Event::from_frame(frame).unwrap());
        }
        assert!(events.iter().any(|e| matches!(
            e,
            Event::AssistantResponse(a) if a.content == "cannot comply"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Metadata(m) if m.content_filter_refusal_info().is_some()
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Error { error_code, error_message }
                if error_code == "MODEL_TEMPORARILY_UNAVAILABLE" && error_message.contains("MODEL_TEMPORARILY_UNAVAILABLE")
        )));
    }

    #[test]
    fn normalize_http_error_maps_all_create_response_codes() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-amzn-kiro-ratelimit-retry-after",
            http::HeaderValue::from_static("12500"),
        );

        let rl = normalize_responses_http_error(
            429,
            &headers,
            r#"{"error":{"type":"too_many_requests","code":"rate_limit_exceeded","message":"slow down"}}"#,
        );
        assert_eq!(rl.status, 429);
        assert_eq!(rl.retry_after_secs, Some(13));
        assert!(rl.body.contains("USER_REQUEST_RATE_EXCEEDED"));

        let too_large = normalize_responses_http_error(413, &http::HeaderMap::new(), "too big");
        assert_eq!(too_large.status, 400);
        assert!(too_large.body.contains("CONTENT_LENGTH_EXCEEDS_THRESHOLD"));

        let missing_model = normalize_responses_http_error(
            404,
            &http::HeaderMap::new(),
            r#"{"error":{"type":"not_found","code":"model_not_found","message":"no opus"}}"#,
        );
        assert_eq!(missing_model.status, 400);
        assert!(missing_model.body.contains("INVALID_MODEL_ID"));

        let quota = normalize_responses_http_error(
            402,
            &http::HeaderMap::new(),
            r#"{"error":{"type":"insufficient_quota","code":"credit_balance_exhausted","message":"empty"}}"#,
        );
        assert_eq!(quota.status, 402);
        assert!(quota.body.contains("MONTHLY_REQUEST_COUNT"));

        let sig = normalize_responses_http_error(
            400,
            &http::HeaderMap::new(),
            r#"{"error":{"code":"kiro:thinking_signature_invalid","message":"bad sig"}}"#,
        );
        assert_eq!(sig.status, 400);
        assert!(sig.body.contains("THINKING_SIGNATURE_INVALID"));

        let suspended = normalize_responses_http_error(
            403,
            &http::HeaderMap::new(),
            r#"{"error":{"code":"temporarily_suspended","message":"suspended"}}"#,
        );
        assert_eq!(suspended.status, 403);
        assert!(suspended.body.contains("TEMPORARILY_SUSPENDED"));

        let nested_retry = normalize_responses_http_error(
            429,
            &http::HeaderMap::new(),
            r#"{"error":{"type":"too_many_requests","retryAfterMilliseconds":3200,"message":"slow"}}"#,
        );
        assert_eq!(nested_retry.retry_after_secs, Some(4));
    }

    #[test]
    fn sse_adapter_prevents_duplicate_zero_arg_tool_and_misattributed_deltas() {
        let sse = concat!(
            // 1) 零参工具调用重复收到 .done，不能重复打开或重复吐 stop=true
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_zero\",\"name\":\"get_time\"}}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_zero\",\"name\":\"get_time\"}}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_zero\",\"name\":\"get_time\"}}\n",
            // 2) 已关闭 call 后收到无 item_id 的游离 delta，或带未知 item_id 的 delta，不能误归属
            "data: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"{\\\"stray\\\":1}\"}\n",
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"fc_2\",\"type\":\"function_call\",\"call_id\":\"call_two\",\"name\":\"read_file\"}}\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_unknown\",\"delta\":\"{\\\"wrong\\\":true}\"}\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_2\",\"delta\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"fc_2\",\"type\":\"function_call\",\"call_id\":\"call_two\",\"name\":\"read_file\"}}\n",
            // 3) stream error 仅传 code="insufficient_quota" 或 "too_many_requests" 时仍应映射 reason
            "data: {\"type\":\"error\",\"error\":{\"code\":\"insufficient_quota\",\"message\":\"no credits\"}}\n",
            "data: {\"type\":\"error\",\"error\":{\"code\":\"too_many_requests\",\"message\":\"rate limited\"}}\n",
        );

        let mut adapter = ResponsesSseAdapter::new();
        adapter.feed(sse.as_bytes()).unwrap();
        let mut events = Vec::new();
        while let Some(frame) = adapter.pop_frame() {
            events.push(Event::from_frame(frame).unwrap());
        }

        let zero_events: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::ToolUse(t) if t.tool_use_id == "call_zero" => Some(t),
                _ => None,
            })
            .collect();
        // start(1) + stop(1)，不会因第二次 .done 再发射第 3/4 个事件
        assert_eq!(zero_events.len(), 2);
        assert_eq!(zero_events.iter().filter(|t| t.stop).count(), 1);
        assert!(zero_events.iter().all(|t| t.input.is_empty()));

        let two_args: String = events
            .iter()
            .filter_map(|e| match e {
                Event::ToolUse(t) if t.tool_use_id == "call_two" => Some(t.input.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(two_args, r#"{"path":"a.rs"}"#);

        assert!(events.iter().any(|e| matches!(
            e,
            Event::Error { error_code, error_message }
                if error_code == "AccessDeniedException" && error_message.contains("MONTHLY_REQUEST_COUNT")
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Error { error_code, error_message }
                if error_code == "ThrottlingException" && error_message.contains("USER_REQUEST_RATE_EXCEEDED")
        )));
    }

    #[test]
    fn build_responses_body_normalizes_jpg_mime_type() {
        let kiro_json = serde_json::json!({
            "conversationState": {
                "currentMessage": {
                    "userInputMessage": {
                        "content": "look",
                        "modelId": "claude-sonnet-4.5",
                        "images": [
                            {"format": "JPG", "source": {"bytes": "AAAA"}}
                        ]
                    }
                }
            }
        })
        .to_string();
        let out = build_responses_request_body(&kiro_json, None).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["input"][0]["content"][1]["image_url"],
            "data:image/jpeg;base64,AAAA"
        );
    }

    #[test]
    fn sse_adapter_eof_after_done_without_trailing_newline_is_not_pending() {
        let mut adapter = ResponsesSseAdapter::new();
        adapter
            .feed(
                b"data: {\"type\":\"response.output_text.delta\",\"item_id\":\"m1\",\"content_index\":0,\"delta\":\"ok\"}\n\
                  data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\
                  data: [DONE]",
            )
            .unwrap();
        while adapter.pop_frame().is_some() {}
        assert!(
            !adapter.has_pending_data(),
            "EOF 紧跟不带换行的 data: [DONE] 不应被误判为流截断"
        );

        // SSE keepalive 注释与空 data: 也不算截断
        let mut comment_adapter = ResponsesSseAdapter::new();
        comment_adapter.feed(b": keep-alive").unwrap();
        assert!(!comment_adapter.has_pending_data());

        let mut empty_data_adapter = ResponsesSseAdapter::new();
        empty_data_adapter.feed(b"data:   ").unwrap();
        assert!(!empty_data_adapter.has_pending_data());

        // 真正截断的 JSON 或半截 [DON 仍须返回 true
        let mut truncated_done = ResponsesSseAdapter::new();
        truncated_done.feed(b"data: [DON").unwrap();
        assert!(truncated_done.has_pending_data());

        let mut truncated_json = ResponsesSseAdapter::new();
        truncated_json
            .feed(b"data: {\"type\":\"response.output_text.delta\"")
            .unwrap();
        assert!(truncated_json.has_pending_data());
    }

    #[test]
    fn sse_adapter_emits_non_streamed_message_from_output_item_done_without_duplicates() {
        let sse = concat!(
            // 1) 纯非流式 message：无 delta、无 output_text.done，只在 output_item.done 出现
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"msg_plain\",\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"full-once\"}]}}\n",
            // 2) 已由 output_text.done 输出的文本，后续 output_item.done 不得重复
            "data: {\"type\":\"response.output_text.done\",\"item_id\":\"msg_done\",\"content_index\":0,\"text\":\"via-done\"}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"msg_done\",\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"via-done\"}]}}\n",
            // 3) 已由 delta 流式输出（省略 content_index 归 0），后续 output_item.done 不得重复
            "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_delta\",\"delta\":\"streamed\"}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"msg_delta\",\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"streamed\"}]}}\n",
            // 4) 纯非流式 refusal 在 output_item.done 出现：既吐正文又触发 CONTENT_FILTERED
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"msg_ref\",\"type\":\"message\",\"content\":[{\"type\":\"refusal\",\"refusal\":\"cannot comply\"}]}}\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n",
        );

        let mut adapter = ResponsesSseAdapter::new();
        adapter.feed(sse.as_bytes()).unwrap();
        let mut texts = Vec::new();
        let mut stop_reason = None;
        while let Some(frame) = adapter.pop_frame() {
            match Event::from_frame(frame).unwrap() {
                Event::AssistantResponse(e) => texts.push(e.content),
                Event::Metadata(m) => stop_reason = m.stop_reason,
                _ => {}
            }
        }
        assert_eq!(texts, vec!["full-once", "via-done", "streamed", "cannot comply"]);
        assert_eq!(stop_reason.as_deref(), Some("CONTENT_FILTERED"));
    }

    #[test]
    fn sse_adapter_supports_reasoning_summary_text_without_duplicating_full_reasoning() {
        let sse = concat!(
            // 块 1：仅下发 reasoning_summary_text.delta，应在实时流式吐出且 finish_reasoning 不重复
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"rs_1\",\"type\":\"reasoning\"}}\n",
            "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"step 1 \"}\n",
            "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"step 2\"}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"rs_1\",\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"step 1 step 2\"}]}}\n",
            // 块 2：既有 reasoning_text.delta 又有 reasoning_summary_text.delta，不得重复叠加摘要
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"rs_2\",\"type\":\"reasoning\"}}\n",
            "data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"deep thought\"}\n",
            "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"summary dup\"}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"rs_2\",\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"summary dup\"}]}}\n",
            // 块 3：无任何 delta，仅在 output_item.done.summary 提供摘要
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"rs_3\",\"type\":\"reasoning\"}}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"rs_3\",\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"fallback summary\"}]}}\n",
        );

        let mut adapter = ResponsesSseAdapter::new();
        adapter.feed(sse.as_bytes()).unwrap();
        let mut reasoning = Vec::new();
        while let Some(frame) = adapter.pop_frame() {
            if let Event::ReasoningContent(e) = Event::from_frame(frame).unwrap() {
                if let Some(t) = e.text {
                    reasoning.push(t);
                }
            }
        }
        assert_eq!(reasoning, vec!["step 1 ", "step 2", "deep thought", "fallback summary"]);
    }

    #[test]
    fn feature_config_cache_evicts_removed_credentials_and_caps_slots() {
        let cache = FeatureConfigCache::new();
        let _ = cache.slot_for(10);
        let _ = cache.slot_for(20);
        assert_eq!(cache.slot_count(), 2);

        cache.remove_credential(10);
        assert_eq!(cache.slot_count(), 1);
    }

    #[test]
    fn sse_adapter_multi_part_reasoning_summary_and_salvages_completed_after_bad_line() {
        // 1) 多段 summary（summary_index=0 由 delta 流式下发，summary_index=1 仅在 done.summary 中出现）：
        //    不得因 summary_index=0 流式输出而丢失 summary_index=1。
        let sse = concat!(
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"rs_m\",\"type\":\"reasoning\"}}\n",
            "data: {\"type\":\"response.reasoning_summary_text.delta\",\"item_id\":\"rs_m\",\"summary_index\":0,\"delta\":\"part-0 \"}\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"rs_m\",\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"part-0 \"},{\"type\":\"summary_text\",\"text\":\"part-1\"}]}}\n",
            "data: {broken_json_line\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":12,\"output_tokens\":7}}}\n",
        );
        let mut adapter = ResponsesSseAdapter::new();
        let res = adapter.feed(sse.as_bytes());
        assert!(res.is_err(), "malformed line must still report error");

        let mut reasoning = Vec::new();
        let mut saw_metadata = false;
        while let Some(frame) = adapter.pop_frame() {
            match Event::from_frame(frame).unwrap() {
                Event::ReasoningContent(e) => {
                    if let Some(t) = e.text {
                        reasoning.push(t);
                    }
                }
                Event::Metadata(m) => {
                    saw_metadata = true;
                    assert_eq!(m.token_usage.unwrap().output_tokens, 7);
                }
                _ => {}
            }
        }
        assert_eq!(reasoning, vec!["part-0 ", "part-1"]);
        assert!(saw_metadata, "response.completed after bad line must still be salvaged");
    }
}
