//! Anthropic API Handler 函数

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Instant;

use crate::admin::client_keys::SharedClientKeyManager;
use crate::admin::trace_db::{
    SharedTraceStore, TraceAttempt, TraceKeySource, TraceRecord, TraceRoute, TraceSink, outcome,
    usage_source,
};
use crate::admin::usage_stats::{SharedAggregator, SharedRecorder, UsageRecord};
use crate::kiro::error::NoAvailableCredentialsError;
use crate::kiro::model::available_models::{TokenLimits, UpstreamModel};
use crate::kiro::model::events::{Event, TokenUsage};
use crate::kiro::model::requests::kiro::KiroRequest;
use crate::kiro::parser::decoder::EventStreamDecoder;
use crate::kiro::token_manager::ModelDiscoveryError;
use crate::token;
use anyhow::Error;
use axum::{
    Json as JsonExtractor,
    body::Body,
    extract::{Extension, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Json, Response},
};
use bytes::Bytes;
use chrono::Utc;
use futures::{Stream, StreamExt, stream};
use serde_json::json;
use std::time::Duration;
use tokio::time::interval_at;
use uuid::Uuid;

use super::billing::BillingOutcome;
#[cfg(test)]
use super::converter::convert_request_with_mode;
use super::converter::{convert_request_with_shield_and_polarity, get_context_window_size};
use super::identity_shield::EffectiveIdentityShield;
use super::middleware::{AppState, KeyContext};
use super::stream::{SseEvent, StreamContext};
use super::truncation::TruncationRetry;
use super::structured_rewrite::{
    StructuredCollector, append_schema_instruction, inject_system_instruction,
    rewrite_message_json, split_initial_events,
};
use super::types::{
    CountTokensRequest, CountTokensResponse, ErrorResponse, MessagesRequest, Model, ModelsResponse,
    OutputConfig, Thinking,
};
use super::websearch;

/// 请求结束时记录用量的钩子
///
/// 在 handler 入口构造，调用 [`Self::record`] 时把当次请求的 input/output token、
/// 命中的上游凭据 ID、状态写入：
/// - `usage_log.YYYY-MM-DD.jsonl`（持久化历史）
/// - 内存聚合器（仪表盘趋势）
/// - 客户端 Key 计数（按 Key 累计）
#[derive(Clone)]
pub(crate) struct UsageRecordHook {
    pub recorder: Option<SharedRecorder>,
    pub aggregator: Option<SharedAggregator>,
    pub client_keys: Option<SharedClientKeyManager>,
    pub key_id: u64,
    pub model: String,
    pub started_at: Instant,
    pub billing_prices: std::sync::Arc<std::collections::HashMap<String, crate::model::config::BillingPrice>>,
    pub token_manager: Option<std::sync::Arc<crate::kiro::token_manager::MultiTokenManager>>,
    pub count_call: bool,
}

impl UsageRecordHook {
    pub fn from_state(state: &AppState, key_id: u64, model: String) -> Self {
        Self {
            recorder: state.usage_recorder.clone(),
            aggregator: state.usage_aggregator.clone(),
            client_keys: state.client_keys.clone(),
            key_id,
            model,
            started_at: Instant::now(),
            billing_prices: std::sync::Arc::new(state.billing_prices.read().clone()),
            token_manager: state
                .kiro_provider
                .as_ref()
                .map(|provider| provider.token_manager().clone()),
            count_call: true,
        }
    }

    /// 记录一次没有计费策略参与的用量（错误早退等场景），原始与计费后相同。
    pub fn record(
        &self,
        credential_id: u64,
        input_tokens: i32,
        output_tokens: i32,
        cache_creation_tokens: i32,
        cache_read_tokens: i32,
        credits: f64,
        status: &str,
    ) {
        let usage = TokenUsage {
            uncached_input_tokens: input_tokens,
            output_tokens,
            cache_write_input_tokens: cache_creation_tokens,
            cache_read_input_tokens: cache_read_tokens,
        };
        let credits = if credits.is_finite() && credits > 0.0 { credits } else { 0.0 };
        self.record_outcome(
            credential_id,
            &BillingOutcome {
                raw: usage.sanitized(),
                raw_credits: credits,
                billed: usage.sanitized(),
                billed_credits: credits,
            },
            status,
        );
    }

    /// 记录一次结算结果：原始与计费后两套口径一起落盘。
    pub fn record_outcome(&self, credential_id: u64, outcome: &BillingOutcome, status: &str) {
        let raw = outcome.raw.sanitized();
        let billed = outcome.billed.sanitized();
        let sell_multiplier = self
            .client_keys
            .as_ref()
            .map(|manager| manager.sell_multiplier_of(self.key_id))
            .unwrap_or(1.0);
        let cost_multiplier = self
            .token_manager
            .as_ref()
            .map(|manager| manager.billing_cost_multiplier(credential_id))
            .unwrap_or(1.0);
        let rec = UsageRecord {
            ts: Utc::now().to_rfc3339(),
            key_id: self.key_id,
            credential_id,
            model: self.model.clone(),
            input_tokens: billed.uncached_input_tokens as u64,
            output_tokens: billed.output_tokens as u64,
            cache_creation_tokens: billed.cache_write_input_tokens as u64,
            cache_read_tokens: billed.cache_read_input_tokens as u64,
            credits: outcome.billed_credits,
            raw_input_tokens: raw.uncached_input_tokens as u64,
            raw_output_tokens: raw.output_tokens as u64,
            raw_cache_creation_tokens: raw.cache_write_input_tokens as u64,
            raw_cache_read_tokens: raw.cache_read_input_tokens as u64,
            raw_credits: outcome.raw_credits,
            account_cost: outcome.raw_credits * cost_multiplier,
            sell_consumption: outcome.billed_credits * sell_multiplier,
            duration_ms: self.started_at.elapsed().as_millis() as u64,
            status: status.to_string(),
        };
        if let Some(r) = &self.recorder {
            r.record(&rec);
        }
        if let Some(a) = &self.aggregator {
            a.ingest(&rec);
        }
        if status == "success" {
            if let Some(m) = &self.client_keys {
                m.record_usage(&rec, self.count_call);
            }
        }
    }
}

/// 单次请求的链路追踪器
///
/// 在 handler 入口构造，作为 [`TraceSink`] 传入 provider；provider 在重试循环里
/// 每跳调用 [`on_attempt`](TraceSink::on_attempt) 累积一条 [`TraceAttempt`]。
/// 请求结束时调用 [`Self::finalize`] 组装 [`TraceRecord`] 并写入 SQLite。
///
/// `store` 为 None（未启用 Admin / trace）时所有方法都是空操作，零开销。
pub(crate) struct RequestTracer {
    store: Option<SharedTraceStore>,
    trace_id: String,
    ts: String,
    key_id: u64,
    key_source: TraceKeySource,
    client_ip: Option<String>,
    model: String,
    is_stream: bool,
    started_at: Instant,
    /// 首个上游 chunk 到达时刻（仅流式标记；取第一次）
    first_token_at: parking_lot::Mutex<Option<Instant>>,
    attempts: parking_lot::Mutex<Vec<TraceAttempt>>,
    /// 首次选号的路由决策。web_search 一条 trace 内多次 provider 调用，
    /// 「是否沿用了上一轮账号」只看第一次。
    route: parking_lot::Mutex<Option<TraceRoute>>,
    /// 客户端原始思考配置（规范化前）
    client_effort: parking_lot::Mutex<Option<String>>,
    /// 实际发给上游的思考控制
    upstream_effort: parking_lot::Mutex<Option<String>>,
    /// 上游实际返回的思考形式与字符数
    returned_thinking: parking_lot::Mutex<Option<(&'static str, u64)>>,
    /// 最终终止原因（end_turn / tool_use / refusal / max_tokens 等）
    stop_reason: parking_lot::Mutex<Option<String>>,
    /// 若触发了拒答自动回退或会话粘性回退，记录实际执行请求的回退目标模型
    fallback_model: parking_lot::Mutex<Option<String>>,
    /// 上游内容过滤拒答的原始说明（如 `CYBER: ...` / `CONTENT_FILTERED` / `sticky_session_fallback`）
    refusal_detail: parking_lot::Mutex<Option<String>>,
    /// 是否已落库。[`finalize`](Self::finalize) 首次进入即置位，保证同一条 trace
    /// 只写一行；[`Drop`] 兜底时据此判断「本请求从未正常收尾」。
    finalized: std::sync::atomic::AtomicBool,
    /// 最近一跳实际命中的凭据 ID（保留原子快照，供 `finalize` 取走 `attempts` 后仍可做响应头插值）。
    last_credential_id: std::sync::atomic::AtomicU64,
    /// provider 成功返回 `reqwest::Response`，即已收到上游 HTTP 响应头。
    /// 不能用「尚未 finalize」代替这个状态：下游可能在读取 body 前取消。
    upstream_headers_received: std::sync::atomic::AtomicBool,
}

/// usage 三项的来源，落到 trace 行便于区分「上游真值」与「本地估算」。
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) enum UsageSource {
    /// 错误早退等无用量场景
    #[default]
    Unknown,
    /// 上游 metadataEvent.tokenUsage
    Provider,
    /// 本地 CacheMeter 按断点估算
    Simulated,
    /// 无断点 / 计量关闭
    None,
}

impl UsageSource {
    fn as_db(self) -> Option<&'static str> {
        match self {
            Self::Unknown => Option::None,
            Self::Provider => Some(usage_source::PROVIDER),
            Self::Simulated => Some(usage_source::SIMULATED),
            Self::None => Some(usage_source::NONE),
        }
    }

    /// 由「上游是否给了精确用量」与「本地模拟是否覆盖到前缀」推断来源。
    pub fn resolve(has_provider_usage: bool, cache_usage: &super::cache_metering::CacheUsage) -> Self {
        if has_provider_usage {
            Self::Provider
        } else if cache_usage.cache_covered_est > 0 {
            Self::Simulated
        } else {
            Self::None
        }
    }
}

/// 本次请求的用量快照（落入 trace 行，与 usage_log 同源）。
///
/// 顶层字段是计费后口径（下游看到的值），`raw` 是未应用 Key 计费策略的原始口径。
#[derive(Clone, Copy, Default)]
pub(crate) struct TraceUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_tokens: u64,
    pub cache_read_tokens: u64,
    pub credits: f64,
    pub raw: crate::admin::trace_db::TraceRawUsage,
    pub source: UsageSource,
}

impl TraceUsage {
    /// 错误早退等无用量场景
    pub fn zero() -> Self {
        Self::default()
    }

    pub fn from_outcome(outcome: &BillingOutcome, source: UsageSource) -> Self {
        let tokens = |v: i32| v.max(0) as u64;
        let billed = outcome.billed;
        let raw = outcome.raw;
        Self {
            input_tokens: tokens(billed.uncached_input_tokens),
            output_tokens: tokens(billed.output_tokens),
            cache_creation_tokens: tokens(billed.cache_write_input_tokens),
            cache_read_tokens: tokens(billed.cache_read_input_tokens),
            credits: outcome.billed_credits,
            raw: crate::admin::trace_db::TraceRawUsage {
                input_tokens: tokens(raw.uncached_input_tokens),
                output_tokens: tokens(raw.output_tokens),
                cache_creation_tokens: tokens(raw.cache_write_input_tokens),
                cache_read_tokens: tokens(raw.cache_read_input_tokens),
                credits: outcome.raw_credits,
            },
            source,
        }
    }
}

pub(super) struct RequestTraceOptions {
    pub(super) key_ctx: KeyContext,
    pub(super) model: String,
    pub(super) is_stream: bool,
    pub(super) started_at: Instant,
}

impl RequestTracer {
    pub(super) fn new(state: &AppState, options: RequestTraceOptions) -> Self {
        Self {
            store: state.trace_store.clone(),
            trace_id: Uuid::new_v4().to_string(),
            ts: Utc::now().to_rfc3339(),
            key_id: options.key_ctx.key_id,
            key_source: options.key_ctx.key_source,
            client_ip: options.key_ctx.client_ip,
            model: options.model,
            is_stream: options.is_stream,
            started_at: options.started_at,
            first_token_at: parking_lot::Mutex::new(None),
            attempts: parking_lot::Mutex::new(Vec::new()),
            route: parking_lot::Mutex::new(None),
            client_effort: parking_lot::Mutex::new(None),
            upstream_effort: parking_lot::Mutex::new(None),
            returned_thinking: parking_lot::Mutex::new(None),
            stop_reason: parking_lot::Mutex::new(None),
            fallback_model: parking_lot::Mutex::new(None),
            refusal_detail: parking_lot::Mutex::new(None),
            finalized: std::sync::atomic::AtomicBool::new(false),
            last_credential_id: std::sync::atomic::AtomicU64::new(0),
            upstream_headers_received: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// 记录客户端原始思考配置与实际下发给上游的思考控制。
    pub(crate) fn set_thinking_request(&self, client: String, upstream: String) {
        *self.client_effort.lock() = Some(client);
        *self.upstream_effort.lock() = Some(upstream);
    }

    /// 仅更新实际下发给上游的思考控制（用于触发拒答自动回退后同步目标模型的下发配置）。
    pub(crate) fn set_upstream_effort(&self, upstream: String) {
        *self.upstream_effort.lock() = Some(upstream);
    }

    /// 清空已记录的上游思考控制（用于 web_search 循环触发拒答回退重跑前重置）。
    pub(crate) fn clear_upstream_effort(&self) {
        *self.upstream_effort.lock() = None;
    }

    /// 仅记录客户端原始思考配置（用于 web_search 多轮循环在首轮转换前设置）。
    pub(crate) fn set_client_effort(&self, client: String) {
        *self.client_effort.lock() = Some(client);
    }

    /// 仅在尚未设置时记录实际下发给上游的思考控制（多轮循环取首轮）。
    pub(crate) fn set_upstream_effort_if_unset(&self, upstream: String) {
        let mut slot = self.upstream_effort.lock();
        if slot.is_none() {
            *slot = Some(upstream);
        }
    }

    /// 记录上游实际返回的思考形式与字符数。
    pub(crate) fn set_returned_thinking(&self, mode: &'static str, chars: u64) {
        *self.returned_thinking.lock() = Some((mode, chars));
    }

    /// 记录最终终止原因（stop_reason）。
    pub(crate) fn set_stop_reason(&self, reason: impl Into<String>) {
        *self.stop_reason.lock() = Some(reason.into());
    }

    /// 记录上游内容过滤拒答的说明详情（仅在尚未记录回退原因时写入）。
    pub(crate) fn set_refusal_detail(&self, detail: impl Into<String>) {
        let mut slot = self.refusal_detail.lock();
        if slot.is_none() {
            *slot = Some(detail.into());
        }
    }

    /// 记录本次请求触发了拒答自动回退（含目标模型与原始拒答详情）。
    pub(crate) fn record_refusal_fallback(
        &self,
        target_model: impl Into<String>,
        detail: impl Into<String>,
    ) {
        *self.fallback_model.lock() = Some(target_model.into());
        *self.refusal_detail.lock() = Some(detail.into());
    }

    /// 记录本次请求命中会话粘性回退，直接路由至回退模型。
    pub(crate) fn record_sticky_fallback(&self, target_model: impl Into<String>) {
        *self.fallback_model.lock() = Some(target_model.into());
        *self.refusal_detail.lock() = Some("sticky_session_fallback".to_string());
    }

    /// 标记 provider 已成功返回响应头。应在取得 `reqwest::Response` 后立刻调用，
    /// 在创建/轮询下游 response body 之前完成。
    pub(super) fn mark_upstream_headers_received(&self) {
        self.upstream_headers_received
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// 标记首个可发送的内容到达（幂等，仅记录第一次）。
    pub fn mark_first_token(&self) {
        if !self.is_stream {
            return;
        }
        let mut slot = self.first_token_at.lock();
        if slot.is_none() {
            *slot = Some(Instant::now());
        }
    }

    /// 获取最后一跳命中的有效凭据 ID（即使 `finalize` 已消费 `attempts` 仍可读取）。
    pub(crate) fn final_credential_id(&self) -> Option<u64> {
        let id = self
            .last_credential_id
            .load(std::sync::atomic::Ordering::Relaxed);
        (id > 0).then_some(id)
    }

    /// 构造自定义响应头插值上下文。
    pub fn header_context<'a>(
        &'a self,
        credential_id: Option<u64>,
        group: Option<&'a str>,
    ) -> crate::model::custom_headers::HeaderInterpolationContext<'a> {
        crate::model::custom_headers::HeaderInterpolationContext {
            trace_id: &self.trace_id,
            model: &self.model,
            key_id: Some(self.key_id),
            group,
            credential_id,
            client_ip: self.client_ip.as_deref(),
        }
    }

    fn mark_first_content(&self, events: &[SseEvent]) {
        if events.iter().any(|event| match event.event.as_str() {
            "content_block_start" => {
                event.data.pointer("/content_block/type")
                    .and_then(serde_json::Value::as_str) == Some("tool_use")
            }
            "content_block_delta" => ["text", "thinking", "partial_json"].iter().any(|field| {
                event.data.get("delta")
                    .and_then(|delta| delta.get(*field))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| !value.is_empty())
            }),
            _ => false,
        }) {
            self.mark_first_token();
        }
    }

    pub(crate) fn discard(&self) {
        self.finalized.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// 组装并落库一条完整链路。store 为 None 时不做任何事。
    pub fn finalize(
        &self,
        final_status: &str,
        error_type: Option<&str>,
        error_message: Option<&str>,
        interrupted_after_bytes: Option<u64>,
        usage: TraceUsage,
    ) {
        // 幂等：首次进入置位，防止显式收尾后 Drop 兜底再写一次（insert 按 trace_id 覆盖）。
        if self
            .finalized
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        let Some(store) = &self.store else { return };
        let attempts = std::mem::take(&mut *self.attempts.lock());
        // 最终凭据：最后一跳的命中凭据（成功跳即命中凭据，失败跳即最后尝试的凭据）
        let final_credential_id = attempts.last().map(|a| a.credential_id).unwrap_or(0);
        let first_token_ms = self
            .first_token_at
            .lock()
            .map(|t| t.duration_since(self.started_at).as_millis() as u64);
        let route = self.route.lock().take();
        let client_effort = self.client_effort.lock().clone();
        let upstream_effort = self.upstream_effort.lock().clone();
        let (returned_thinking_mode, returned_thinking_chars) = match *self.returned_thinking.lock() {
            Some((mode, chars)) => (Some(mode.to_string()), Some(chars)),
            None if final_status == "success" => (
                Some(crate::admin::trace_db::returned_thinking_mode::NONE.to_string()),
                Some(0),
            ),
            None => (None, None),
        };
        let thinking_match = super::converter::compute_thinking_match(
            client_effort.as_deref(),
            upstream_effort.as_deref(),
            returned_thinking_mode.as_deref(),
            returned_thinking_chars.unwrap_or(0),
            final_status,
        )
        .map(|s| s.to_string());
        let stop_reason = self.stop_reason.lock().clone();
        let fallback_model = self.fallback_model.lock().clone();
        let refusal_detail = self.refusal_detail.lock().clone();
        let rec = TraceRecord {
            trace_id: self.trace_id.clone(),
            ts: self.ts.clone(),
            key_id: self.key_id,
            key_source: self.key_source,
            model: self.model.clone(),
            is_stream: self.is_stream,
            final_status: final_status.to_string(),
            final_credential_id,
            error_type: error_type.map(|s| s.to_string()),
            error_message: error_message.map(|s| s.to_string()),
            total_attempts: attempts.len() as u32,
            duration_ms: self.started_at.elapsed().as_millis() as u64,
            interrupted_after_bytes,
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_creation_tokens: usage.cache_creation_tokens,
            cache_read_tokens: usage.cache_read_tokens,
            credits: usage.credits,
            raw_input_tokens: Some(usage.raw.input_tokens),
            raw_output_tokens: Some(usage.raw.output_tokens),
            raw_cache_creation_tokens: Some(usage.raw.cache_creation_tokens),
            raw_cache_read_tokens: Some(usage.raw.cache_read_tokens),
            raw_credits: Some(usage.raw.credits),
            first_token_ms,
            session_id: route.as_ref().and_then(|r| r.session_id.clone()),
            sticky_outcome: route.as_ref().map(|r| r.sticky_outcome.to_string()),
            previous_credential_id: route.as_ref().and_then(|r| r.previous_credential_id),
            usage_source: usage.source.as_db().map(|s| s.to_string()),
            client_ip: self.client_ip.clone(),
            client_effort,
            upstream_effort,
            returned_thinking_mode,
            returned_thinking_chars,
            thinking_match,
            stop_reason,
            fallback_model,
            refusal_detail,
            attempts,
        };
        store.insert(&rec);
    }
}

/// 兜底落库：请求被取消、走不到任何显式 finalize 时补一行。
///
/// `upstream_headers_received=false` 才表示请求仍在等待上游响应头；若 headers 已到
/// 但 body 尚未被读取/收尾，则应归为流中断，不能误报为等头超时。
///
/// 只记录可观测到的事实（头未到达即被取消），不推断原因：此处无法区分前置 SLB 等头超时、
/// 客户端读超时、用户主动中断、客户端进程退出等——它们在这一层长得完全一样。原因需结合
/// `duration_ms`（如贴近 SLB 的等头超时值）与下游日志判断。
///
/// 已正常收尾的请求已置位 `finalized`，幂等守卫使此处成为空操作，不会双写或覆盖。
impl Drop for RequestTracer {
    fn drop(&mut self) {
        let headers_received = self
            .upstream_headers_received
            .load(std::sync::atomic::Ordering::SeqCst);
        let (error_type, message) = if headers_received {
            (
                outcome::STREAM_INTERRUPTED,
                "request was cancelled after upstream response headers arrived",
            )
        } else {
            (
                outcome::ABANDONED_BEFORE_HEADERS,
                "request was cancelled while awaiting upstream response headers",
            )
        };
        // final_status 复用 "interrupted"（前端归入「中断」徽章），靠 error_type 区分具体类型。
        self.finalize(
            "interrupted",
            Some(error_type),
            Some(message),
            None,
            TraceUsage::zero(),
        );
    }
}

impl TraceSink for RequestTracer {
    fn request_id(&self) -> Option<&str> { Some(&self.trace_id) }

    fn on_attempt(&self, mut attempt: TraceAttempt) {
        if attempt.credential_id > 0 {
            self.last_credential_id
                .store(attempt.credential_id, std::sync::atomic::Ordering::Relaxed);
        }
        let mut attempts = self.attempts.lock();
        // Each provider call numbers retries from zero. A web-search request can make
        // several provider calls under one trace, so assign a request-wide sequence
        // before persisting to the (trace_id, attempt) primary key.
        attempt.attempt = attempts.len() as u32;
        attempts.push(attempt);
    }

    fn on_route(&self, route: TraceRoute) {
        let mut slot = self.route.lock();
        if slot.is_none() {
            *slot = Some(route);
        }
    }
}

/// 取追踪器里最后一跳的 outcome（用于把 provider 的失败分类提升到 record.error_type）。
/// 返回 'static str（outcome 常量），无 attempt 时返回 None。
pub(crate) fn last_attempt_outcome(tracer: &RequestTracer) -> Option<&'static str> {
    let last = tracer.attempts.lock().last()?.outcome.clone();
    Some(canonical_attempt_outcome(&last))
}

fn canonical_attempt_outcome(value: &str) -> &'static str {
    match value {
        outcome::QUOTA_EXHAUSTED => outcome::QUOTA_EXHAUSTED,
        outcome::ACCOUNT_THROTTLED => outcome::ACCOUNT_THROTTLED,
        outcome::ACCOUNT_SUSPENDED => outcome::ACCOUNT_SUSPENDED,
        outcome::AUTH_FAILED => outcome::AUTH_FAILED,
        outcome::TRANSIENT => outcome::TRANSIENT,
        outcome::LOCAL_RATE_LIMITED => outcome::LOCAL_RATE_LIMITED,
        outcome::NETWORK_ERROR => outcome::NETWORK_ERROR,
        outcome::BAD_REQUEST => outcome::BAD_REQUEST,
        _ => outcome::UNKNOWN,
    }
}

/// Image-budget warning threshold (in raw base64 chars, not decoded bytes).
/// Emits a warning when the total base64 char count of all image content in one request exceeds this threshold.
/// The threshold does not reject the request (the upstream makes the final call); it only gives operators more precise diagnostics.
const IMAGE_BUDGET_WARN_BYTES: usize = 800 * 1024;

/// Budget statistics for the image content in one inbound request.
struct ImageBudget {
    count: usize,
    total_b64_bytes: usize,
    largest_b64_bytes: usize,
}

/// Counts the total number of images in the payload and their base64 byte size.
/// Looks only at inline base64 (image source.type == "base64"), skipping url-mode images (which do not
/// go directly into a Bedrock single message body). This is a lightweight O(N) scan that does not decode base64.
fn count_image_budget(payload: &super::types::MessagesRequest) -> ImageBudget {
    let mut count = 0usize;
    let mut total = 0usize;
    let mut largest = 0usize;
    for msg in &payload.messages {
        if let serde_json::Value::Array(arr) = &msg.content {
            for item in arr {
                if item.get("type").and_then(|v| v.as_str()) != Some("image") {
                    continue;
                }
                let Some(src) = item.get("source") else {
                    continue;
                };
                if src.get("type").and_then(|v| v.as_str()) != Some("base64") {
                    continue;
                }
                let n = src
                    .get("data")
                    .and_then(|v| v.as_str())
                    .map(|s| s.len())
                    .unwrap_or(0);
                count += 1;
                total += n;
                if n > largest {
                    largest = n;
                }
            }
        }
    }
    ImageBudget {
        count,
        total_b64_bytes: total,
        largest_b64_bytes: largest,
    }
}

/// 上下文超限时的错误消息。与官方 `prompt is too long: ...` 同前缀——Claude Code
/// 按这个前缀识别上下文超限并提示 / 触发压缩，自定义文案会让它当成普通 API 错误。
const PROMPT_TOO_LONG_MESSAGE: &str =
    "prompt is too long: the request exceeds the model's context window";

/// 上游没给 `Retry-After` 时，模型过载建议客户端等待的秒数。
const OVERLOAD_RETRY_AFTER_SECS: &str = "5";

/// 模型过载：Anthropic 官方的 529 `overloaded_error`。Claude Code、官方 SDK 与常见
/// 中转（new-api、sub2api）都把 529 识别为可重试的过载，比 503 更不容易被当成网关故障。
fn overloaded_response(retry_after: &str) -> Response {
    let status = StatusCode::from_u16(529).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    let mut response = (
        status,
        Json(ErrorResponse::new("overloaded_error", "Overloaded")),
    )
        .into_response();
    if let Ok(value) = retry_after.parse() {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// 上游事件流里的异常帧是否为模型过载（错误串内嵌上游 JSON payload）。
fn is_overload_stream_error(error: &str) -> bool {
    error.contains(crate::kiro::error::MODEL_TEMPORARILY_UNAVAILABLE)
}

pub(super) fn is_no_available_credentials_error(err: &Error) -> bool {
    if err.downcast_ref::<NoAvailableCredentialsError>().is_some() {
        return true;
    }
    let s = err.to_string();
    s.contains("所有凭据均已禁用")
        || s.contains("所有凭据均无法获取有效 Token")
        || s.contains("所有凭据已用尽")
        || s.contains("No available credentials")
}

fn request_has_no_credentials(
    provider: &crate::kiro::provider::KiroProvider,
    payload: &MessagesRequest,
    group: Option<&str>,
) -> bool {
    if websearch::has_web_search_tool(payload) {
        return !provider.token_manager().has_available_credentials(None, group);
    }
    super::converter::map_model(&payload.model).is_some_and(|model| {
        !provider.token_manager().has_available_credentials(Some(&model), group)
    })
}

/// 构造没有 `RequestTracer` 时的插值上下文（早退错误、WebSearch 等路径）。
///
/// 这些路径不会落 trace，`trace_id` 仅作为本次响应的请求 ID 下发。
pub(crate) fn early_header_context<'a>(
    trace_id: &'a str,
    model: &'a str,
    key_ctx: &'a KeyContext,
    credential_id: Option<u64>,
) -> crate::model::custom_headers::HeaderInterpolationContext<'a> {
    crate::model::custom_headers::HeaderInterpolationContext {
        trace_id,
        model,
        key_id: Some(key_ctx.key_id),
        group: key_ctx.group.as_deref(),
        credential_id,
        client_ip: key_ctx.client_ip.as_deref(),
    }
}

/// 向响应头追加自定义响应头（供下游 NewAPI / OneAPI 提取 upstream_request_id，及用户自定义头部）
pub(crate) fn attach_custom_headers(
    resp: &mut Response,
    custom_headers: Option<&crate::model::custom_headers::CustomHeadersManager>,
    ctx: &crate::model::custom_headers::HeaderInterpolationContext,
) {
    if let Some(mgr) = custom_headers {
        mgr.attach_to_response(resp, ctx);
    } else {
        attach_trace_headers(resp, ctx.trace_id);
    }
}

/// 向响应头追加 Trace ID 追踪头（供下游 NewAPI / OneAPI 提取 upstream_request_id）
pub(crate) fn attach_trace_headers(resp: &mut Response, trace_id: &str) {
    if let Ok(val) = header::HeaderValue::from_str(trace_id) {
        resp.headers_mut().insert(
            header::HeaderName::from_static("x-oneapi-request-id"),
            val.clone(),
        );
        resp.headers_mut()
            .insert(header::HeaderName::from_static("x-request-id"), val);
    }
}

/// 将 KiroProvider 错误映射为 HTTP 响应
pub(super) fn map_provider_error(err: Error) -> Response {
    if is_no_available_credentials_error(&err) {
        tracing::warn!(error = %err, "无可用凭据（映射为 401）");
        return (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse::new(
                "authentication_error",
                "No available credentials for this request",
            )),
        )
            .into_response();
    }

    if err
        .downcast_ref::<crate::kiro::error::UpstreamTimeoutError>()
        .is_some()
    {
        return (
            StatusCode::GATEWAY_TIMEOUT,
            Json(ErrorResponse::new("timeout_error", "Request timed out.")),
        )
            .into_response();
    }
    if let Some(unavailable) =
        err.downcast_ref::<crate::kiro::error::UpstreamModelUnavailableError>()
    {
        return overloaded_response(&unavailable.retry_after);
    }
    if err
        .downcast_ref::<crate::kiro::error::UpstreamContextOverflowError>()
        .is_some()
    {
        tracing::warn!(error = %err, "上游拒绝请求：上下文窗口已满（不应重试）");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse::new(
                "invalid_request_error",
                PROMPT_TOO_LONG_MESSAGE,
            )),
        )
            .into_response();
    }

    if let Some(rate_limit) = err.downcast_ref::<crate::kiro::error::UpstreamRateLimitError>() {
        let message = if rate_limit.is_local() {
            tracing::warn!(error = %err, "本地单账号 RPM 限流（映射为 429）");
            "Gateway per-account rate limit reached. Retry later."
        } else {
            tracing::warn!(error = %err, "上游限流（映射为 429）");
            "Upstream rate limit exceeded. Retry later."
        };
        let mut response = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse::new("rate_limit_error", message)),
        )
            .into_response();
        if let Some(value) = rate_limit
            .retry_after()
            .and_then(|value| value.parse::<header::HeaderValue>().ok())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return response;
    }

    let err_str = err.to_string();

    // 上下文窗口满了（对话历史累积超出模型上下文窗口限制）
    if err_str.contains("CONTENT_LENGTH_EXCEEDS_THRESHOLD") {
        tracing::warn!(error = %err, "上游拒绝请求：上下文窗口已满（不应重试）");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse::new(
                "invalid_request_error",
                PROMPT_TOO_LONG_MESSAGE,
            )),
        )
            .into_response();
    }

    // 单次输入太长（请求体本身超出上游限制）
    if err_str.contains("Input is too long") {
        tracing::warn!(error = %err, "上游拒绝请求：输入过长（不应重试）");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse::new(
                "invalid_request_error",
                PROMPT_TOO_LONG_MESSAGE,
            )),
        )
            .into_response();
    }

    if err_str.contains("THINKING_SIGNATURE_INVALID") {
        tracing::warn!(error = %err, "上游拒绝历史思考签名（映射为 400）");
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse::new(
                "invalid_request_error",
                "Invalid `signature` in `thinking` block",
            )),
        )
            .into_response();
    }

    // Bedrock client-side validation errors (tool_use <-> tool_result mismatch, invalid message sequence, etc.)
    // The root cause is the client's own messages array, not an upstream failure, so it must not map to 5xx
    // otherwise it triggers an upstream cooldown that amplifies one client error into a 30+ burst of 503s.
    // Detection is centralized in the endpoint layer (single source of truth for the markers); the provider
    // already bails out without retry on these, and this mapping is the client-facing safety net.
    if crate::kiro::endpoint::default_is_client_validation_error(&err_str) {
        tracing::warn!(
            error = %err,
            "client messages array violates the protocol (Bedrock validation; mapped to 400 to avoid a false cooldown)"
        );
        // Return a stable, client-facing message and avoid echoing the raw upstream
        // error string (which can carry request IDs or internal validation details).
        // The full error is already logged above for diagnostics.
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse::new(
                "invalid_request_error",
                "Invalid message sequence: tool_use and tool_result blocks must be correctly paired and ordered.".to_string(),
            )),
        )
            .into_response();
    }

    tracing::error!("Kiro API 调用失败: {}", err);
    (
        StatusCode::BAD_GATEWAY,
        Json(ErrorResponse::new("api_error", "Internal server error")),
    )
        .into_response()
}

/// 解析普通非流式响应的原始 usage（未应用 Key 计费策略）。
///
/// 精确 provider 快照优先；缺失时才使用 contextUsage/输入估算和本地 CacheMeter 分摊。
fn resolve_raw_non_stream_usage(
    fallback_total_input_tokens: i32,
    context_total_input_tokens: Option<i32>,
    fallback_output_tokens: i32,
    cache_usage: super::cache_metering::CacheUsage,
    provider_usage: Option<TokenUsage>,
) -> TokenUsage {
    if let Some(usage) = provider_usage {
        return usage.sanitized();
    }
    // contextUsage 覆盖生成结束后的整个上下文（含本轮输出），分摊前先扣掉输出。
    let total_input = token::input_tokens_excluding_output(
        context_total_input_tokens,
        fallback_total_input_tokens,
        fallback_output_tokens,
    );
    cache_usage.simulated_usage(total_input, fallback_output_tokens)
}

/// 测试用：`(uncached_input, output, cache_write, cache_read)` 元组形式。
#[cfg(test)]
fn resolve_non_stream_usage(
    fallback_total_input_tokens: i32,
    context_total_input_tokens: Option<i32>,
    fallback_output_tokens: i32,
    cache_usage: super::cache_metering::CacheUsage,
    provider_usage: Option<TokenUsage>,
) -> (i32, i32, i32, i32) {
    let usage = resolve_raw_non_stream_usage(
        fallback_total_input_tokens,
        context_total_input_tokens,
        fallback_output_tokens,
        cache_usage,
        provider_usage,
    );
    (
        usage.uncached_input_tokens,
        usage.output_tokens,
        usage.cache_write_input_tokens,
        usage.cache_read_input_tokens,
    )
}

fn validate_max_tokens(max_tokens: i32) -> Result<(), ErrorResponse> {
    if max_tokens <= 0 {
        Err(ErrorResponse::new(
            "invalid_request_error",
            "max_tokens must be greater than 0",
        ))
    } else {
        Ok(())
    }
}

fn validate_request_capabilities(payload: &MessagesRequest) -> Result<(), ErrorResponse> {
    super::converter::validate_request_capabilities(payload)
        .map_err(|msg| ErrorResponse::new("invalid_request_error", msg))
}

fn resolve_signature_verification_mode(
    state: &AppState,
) -> crate::model::config::ThinkingSignatureVerification {
    state
        .kiro_provider
        .as_ref()
        .map(|p| p.token_manager().thinking_signature_verification())
        .unwrap_or_default()
}

/// 校验请求历史消息中的 `thinking` / `redacted_thinking` 签名完整性，对齐官方 `HTTP 400` 验真行为。
fn validate_thinking_signatures(
    payload: &MessagesRequest,
    mode: crate::model::config::ThinkingSignatureVerification,
) -> Result<(), ErrorResponse> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use super::ids::{ThinkingSignatureStatus, verify_thinking_signature};
    use crate::model::config::ThinkingSignatureVerification;

    for (msg_idx, msg) in payload.messages.iter().enumerate() {
        if msg.role != "assistant" {
            continue;
        }
        let Some(blocks) = msg.content.as_array() else {
            continue;
        };
        for (block_idx, block) in blocks.iter().enumerate() {
            match block.get("type").and_then(|v| v.as_str()) {
                Some("thinking") => {
                    let invalid = || {
                        ErrorResponse::new(
                            "invalid_request_error",
                            format!(
                                "messages.{msg_idx}.content.{block_idx}: Invalid `signature` in `thinking` block"
                            ),
                        )
                    };
                    let Some(thinking_text) = block.get("thinking").and_then(|v| v.as_str()) else {
                        return Err(invalid());
                    };
                    let Some(signature) = block.get("signature").and_then(|v| v.as_str()) else {
                        return Err(invalid());
                    };
                    match verify_thinking_signature(signature, thinking_text) {
                        ThinkingSignatureStatus::ValidSynthetic => {}
                        ThinkingSignatureStatus::TamperedSynthetic
                        | ThinkingSignatureStatus::Malformed => {
                            return Err(invalid());
                        }
                        ThinkingSignatureStatus::ForeignProtobuf => {
                            if mode == ThinkingSignatureVerification::Strict
                                || thinking_text.is_empty()
                            {
                                return Err(invalid());
                            }
                        }
                    }
                }
                Some("redacted_thinking") => {
                    let valid_data = block
                        .get("data")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .is_some_and(|s| STANDARD.decode(s).is_ok_and(|b| !b.is_empty()));
                    if !valid_data {
                        return Err(ErrorResponse::new(
                            "invalid_request_error",
                            format!(
                                "messages.{msg_idx}.content.{block_idx}: Invalid `data` in `redacted_thinking` block"
                            ),
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn merge_token_limits(target: &mut Option<TokenLimits>, incoming: Option<TokenLimits>) {
    let Some(incoming) = incoming else {
        return;
    };
    match target {
        Some(target) => {
            target.max_input_tokens = target.max_input_tokens.max(incoming.max_input_tokens);
            target.max_output_tokens = target.max_output_tokens.max(incoming.max_output_tokens);
        }
        None => *target = Some(incoming),
    }
}

/// 合并多个凭据返回的同一模型计费信息：倍率取最大值（与 token 限额的合并口径一致），
/// 单位取第一个非空值。
fn merge_rate(target: &mut UpstreamModel, incoming: &UpstreamModel) {
    target.rate_multiplier = match (target.rate_multiplier, incoming.rate_multiplier) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    if target.rate_unit.is_none() {
        target.rate_unit = incoming.rate_unit.clone();
    }
}

fn infer_model_owner(model_id: &str) -> &'static str {
    let id = model_id.to_ascii_lowercase();
    if id.starts_with("claude-") {
        "anthropic"
    } else if id.starts_with("gpt-")
        || id.starts_with("chatgpt-")
        || id.starts_with("o1-")
        || id.starts_with("o3-")
        || id.starts_with("o4-")
    {
        "openai"
    } else {
        "kiro"
    }
}

fn context_window_from_upstream(model_id: &str, token_limits: Option<&TokenLimits>) -> i32 {
    token_limits
        .and_then(|limits| limits.max_input_tokens)
        .and_then(|limit| i32::try_from(limit).ok())
        .filter(|limit| *limit > 0)
        .unwrap_or_else(|| get_context_window_size(model_id))
}

fn model_from_upstream(upstream: UpstreamModel) -> Model {
    let max_tokens = upstream
        .token_limits
        .as_ref()
        .and_then(|limits| limits.max_output_tokens)
        .and_then(|limit| i32::try_from(limit).ok())
        .filter(|limit| *limit > 0)
        .unwrap_or(64_000);
    let context_window =
        context_window_from_upstream(&upstream.model_id, upstream.token_limits.as_ref());
    let supported_efforts = upstream.supported_efforts();
    Model {
        rate_multiplier: upstream.rate_multiplier,
        rate_unit: upstream.rate_unit.clone(),
        supported_efforts,
        display_name: upstream
            .model_name
            .clone()
            .unwrap_or_else(|| upstream.model_id.clone()),
        owned_by: infer_model_owner(&upstream.model_id).to_string(),
        id: upstream.model_id,
        object: "model".to_string(),
        created: 0,
        model_type: "chat".to_string(),
        context_window,
        max_tokens,
    }
}

fn aggregate_available_models_with_custom(
    upstream_models: Vec<UpstreamModel>,
    custom_models: &[crate::model::config::CustomModel],
) -> Vec<Model> {
    let mut merged_upstream: BTreeMap<String, UpstreamModel> = BTreeMap::new();
    for incoming in upstream_models {
        match merged_upstream.get_mut(&incoming.model_id) {
            Some(existing) => {
                // merge_rate 需要整体借用 incoming，必须排在下面各字段 move 之前。
                merge_rate(existing, &incoming);
                if existing.model_name.is_none() {
                    existing.model_name = incoming.model_name;
                }
                if existing.description.is_none() {
                    existing.description = incoming.description;
                }
                if existing.additional_model_request_fields_schema.is_none() {
                    existing.additional_model_request_fields_schema =
                        incoming.additional_model_request_fields_schema;
                }
                merge_token_limits(&mut existing.token_limits, incoming.token_limits);
            }
            None => {
                merged_upstream.insert(incoming.model_id.clone(), incoming);
            }
        }
    }

    let mut models: BTreeMap<String, Model> = BTreeMap::new();
    for upstream in merged_upstream.into_values() {
        let model = model_from_upstream(upstream);
        models.insert(model.id.clone(), model);
    }

    // 自定义别名最后写入，同名时其展示元数据优先于动态条目。
    for custom in custom_models {
        let model = Model {
            id: custom.id.clone(),
            object: "model".to_string(),
            created: 0,
            owned_by: custom
                .owned_by
                .clone()
                .unwrap_or_else(|| "custom".to_string()),
            display_name: custom
                .display_name
                .clone()
                .unwrap_or_else(|| custom.id.clone()),
            model_type: "chat".to_string(),
            context_window: custom
                .context_window
                .unwrap_or_else(|| get_context_window_size(&custom.id)),
            max_tokens: custom.max_tokens.unwrap_or(64_000),
            rate_multiplier: None,
            rate_unit: None,
            supported_efforts: Vec::new(),
        };
        models.insert(model.id.clone(), model);
    }

    models.into_values().collect()
}

fn aggregate_available_models(upstream_models: Vec<UpstreamModel>) -> Vec<Model> {
    aggregate_available_models_with_custom(upstream_models, &crate::model::custom_models::all())
}

/// GET /v1/models
///
/// 返回可用的模型列表
pub async fn get_models(
    State(state): State<AppState>,
    Extension(key_ctx): Extension<KeyContext>,
) -> Response {
    tracing::info!("Received GET /v1/models request");

    let Some(provider) = &state.kiro_provider else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse::new(
                "service_unavailable",
                "Service temporarily unavailable",
            )),
        )
            .into_response();
    };

    let upstream = match provider
        .token_manager()
        .discover_models_for_group(key_ctx.group.as_deref())
        .await
    {
        Ok(models) => models,
        Err(ModelDiscoveryError::NoAvailableCredentials) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse::new(
                    "authentication_error",
                    "No available credentials for this API key",
                )),
            )
                .into_response();
        }
        Err(error @ ModelDiscoveryError::ColdStartFailed { .. }) => {
            tracing::warn!("动态模型列表加载失败: {}", error);
            return (
                StatusCode::BAD_GATEWAY,
                Json(ErrorResponse::new(
                    "api_error",
                    "Unable to load available models from upstream",
                )),
            )
                .into_response();
        }
    };

    let models = aggregate_available_models(upstream);

    Json(ModelsResponse {
        object: "list".to_string(),
        data: models,
    })
    .into_response()
}

/// 请求入口处对拒答回退策略的预判定结果
enum RefusalFallbackResolution {
    None,
    /// 命中会话级粘性回退：请求已直接改写为回退目标模型
    Sticky { target_model: String },
    /// 按原模型发起请求，若触发符合条件的 CONTENT_FILTERED 则自动回退至 target_model
    Armed {
        manager: crate::model::refusal_fallback::RefusalFallbackManager,
        original_model: String,
        target_model: String,
        conversation_id: String,
    },
}

/// 持有原始请求的回退计划（按移动语义接管 `MessagesRequest`，正常路径零克隆）。
struct RefusalFallbackPlan {
    manager: crate::model::refusal_fallback::RefusalFallbackManager,
    original_model: String,
    target_model: String,
    conversation_id: String,
    payload: MessagesRequest,
    tool_compatibility_mode: crate::model::config::ToolCompatibilityMode,
    base_identity_shield: EffectiveIdentityShield,
    polarity_already_applied: bool,
}

struct PreparedFallbackRequest {
    request_body: String,
    tool_name_map: std::collections::HashMap<String, String>,
    known_tool_names: std::collections::HashSet<String>,
    invoke_tool_schemas: super::stream::InvokeToolSchemas,
    upstream_thinking: String,
    effective_shield: EffectiveIdentityShield,
    injected_input_tokens_delta: i32,
}

impl RefusalFallbackPlan {
    fn prepare(&mut self) -> Result<PreparedFallbackRequest, String> {
        self.payload.model = self.target_model.clone();
        let conversion = convert_request_with_shield_and_polarity(
            &self.payload,
            self.tool_compatibility_mode,
            &self.base_identity_shield,
            self.polarity_already_applied,
        )
        .map_err(|e| format!("回退模型转换请求失败: {e}"))?;
        let invoke_tool_schemas = super::stream::invoke_tool_schemas_from_state(
            &conversion.conversation_state,
            &conversion.known_tool_names,
        );
        let upstream_thinking = conversion.upstream_thinking;
        let kiro_request = KiroRequest {
            conversation_state: conversion.conversation_state,
            profile_arn: None,
            additional_model_request_fields: conversion.additional_model_request_fields,
        };
        let request_body = serde_json::to_string(&kiro_request)
            .map_err(|e| format!("回退模型序列化请求失败: {e}"))?;
        Ok(PreparedFallbackRequest {
            request_body,
            tool_name_map: conversion.tool_name_map,
            known_tool_names: conversion.known_tool_names,
            invoke_tool_schemas,
            upstream_thinking,
            effective_shield: conversion.effective_shield,
            injected_input_tokens_delta: conversion.injected_input_tokens_delta,
        })
    }
}

/// 解析本次请求的拒答回退策略：若命中会话粘性则直接改写 `payload.model` 并返回 `Sticky`；
/// 否则若配置了回退映射则返回 `Armed`。
fn resolve_refusal_fallback(
    state: &AppState,
    payload: &mut MessagesRequest,
    original_model: &str,
) -> RefusalFallbackResolution {
    let Some(mgr) = state.refusal_fallback.as_ref() else {
        return RefusalFallbackResolution::None;
    };
    let Some(target_model) = mgr.lookup_target_model(original_model) else {
        return RefusalFallbackResolution::None;
    };
    let conversation_id = super::converter::resolve_conversation_id(payload);
    if let Some(sticky_target) = mgr.lookup_sticky_session(&conversation_id, original_model) {
        tracing::info!(
            original_model = %original_model,
            fallback_model = %sticky_target,
            conversation_id = %conversation_id,
            "命中会话粘性拒答回退，直接路由至回退模型"
        );
        payload.model = sticky_target.clone();
        return RefusalFallbackResolution::Sticky {
            target_model: sticky_target,
        };
    }
    RefusalFallbackResolution::Armed {
        manager: mgr.clone(),
        original_model: original_model.to_string(),
        target_model,
        conversation_id,
    }
}

/// POST /v1/messages
///
/// 创建消息（对话）
pub async fn post_messages(
    State(state): State<AppState>,
    Extension(key_ctx): Extension<KeyContext>,
    JsonExtractor(payload): JsonExtractor<MessagesRequest>,
) -> Response {
    post_messages_with_native_reasoning(State(state), Extension(key_ctx), JsonExtractor(payload), false).await
}

/// 内部通用消息创建入口：允许调用方（如 OpenAI Chat Completions 流式适配）
/// 在未显式启用 thinking 时也实时透传上游原生 reasoningContentEvent。
pub(super) async fn post_messages_with_native_reasoning(
    State(state): State<AppState>,
    Extension(key_ctx): Extension<KeyContext>,
    JsonExtractor(mut payload): JsonExtractor<MessagesRequest>,
    stream_native_reasoning: bool,
) -> Response {
    let request_started = Instant::now();
    let client_effort = super::converter::describe_client_effort(&payload);
    let state = state.snapshot_tool_compatibility_mode();
    if let Err(error) = validate_max_tokens(payload.max_tokens) {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
    if let Err(error) = validate_request_capabilities(&payload) {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
    if let Err(error) =
        validate_thinking_signatures(&payload, resolve_signature_verification_mode(&state))
    {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
    if let Err(error) = super::webfetch::resolve_url_images_in_request(&mut payload).await {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
    // Count the image budget on inbound to provide precise diagnostics for later context-window-full errors
    let img_stats = count_image_budget(&payload);
    tracing::info!(
        model = %payload.model,
        max_tokens = %payload.max_tokens,
        stream = %payload.stream,
        message_count = %payload.messages.len(),
        image_count = %img_stats.count,
        image_total_b64_kb = %(img_stats.total_b64_bytes / 1024),
        image_largest_b64_kb = %(img_stats.largest_b64_bytes / 1024),
        "Received POST /v1/messages request"
    );
    if img_stats.total_b64_bytes > IMAGE_BUDGET_WARN_BYTES {
        tracing::warn!(
            image_count = %img_stats.count,
            image_total_b64_kb = %(img_stats.total_b64_bytes / 1024),
            "incoming image payload is large; if upstream rejects with CONTENT_LENGTH_EXCEEDS_THRESHOLD, reduce image count or use lower-resolution screenshots"
        );
    }
    let original_model = payload.model.clone();
    let hook = UsageRecordHook::from_state(&state, key_ctx.key_id, original_model.clone());
    // 检查 KiroProvider 是否可用
    let provider = match &state.kiro_provider {
        Some(p) => p.clone(),
        None => {
            tracing::error!("KiroProvider 未配置");
            hook.record(0, 0, 0, 0, 0, 0.0, "error");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse::new(
                    "service_unavailable",
                    "Service temporarily unavailable",
                )),
            )
                .into_response();
        }
    };

    // 检测模型名是否包含 "thinking" 后缀，若包含则覆写 thinking 配置（须在粘性回退改写 model 之前执行）
    override_thinking_from_model_name(&mut payload);

    // 方案 B（V3-B）：外置纯血 Claude 探针微路由（仅当身份护盾对当前请求生效、方案 B 已启用且命中高置信对抗探针时触发；
    // 若外置纯血不可用或超时，自动静默降级至本地 Kiro + 方案 A）。
    let identity_shield = state.resolve_identity_shield(&key_ctx);
    if identity_shield.is_enabled() {
        let shield_cfg = state.identity_shield_config();
        if shield_cfg.probe_router.is_active()
            && super::identity_shield::should_route_request_to_pure_claude(
                &payload,
                key_ctx.polarity_already_applied,
            )
        {
            let state_for_tracer = &state;
            let key_ctx_for_tracer = &key_ctx;
            let model_for_tracer = &original_model;
            let stream_for_tracer = payload.stream;
            let effort_for_tracer = &client_effort;
            if let Some(resp) = super::probe_router::try_forward_probe_to_pure_claude(
                &shield_cfg.probe_router,
                &payload,
                &key_ctx,
                &hook,
                || {
                    let probe_tracer = std::sync::Arc::new(RequestTracer::new(
                        state_for_tracer,
                        RequestTraceOptions {
                            key_ctx: key_ctx_for_tracer.clone(),
                            model: model_for_tracer.clone(),
                            is_stream: stream_for_tracer,
                            started_at: request_started,
                        },
                    ));
                    probe_tracer.set_client_effort(effort_for_tracer.clone());
                    probe_tracer
                },
                state.custom_headers.as_ref(),
                provider.token_manager().current_global_proxy(),
                provider.token_manager().config().tls_backend,
            )
            .await
            {
                return resp;
            }
        }
    }

    let fallback_resolution = resolve_refusal_fallback(&state, &mut payload, &original_model);

    // 检查是否有可用凭据（无可用账号直接返回 401，避免创建 tracer 和写入日志）
    if request_has_no_credentials(&provider, &payload, key_ctx.group.as_deref()) {
        tracing::warn!(
            model = %payload.model,
            group = ?key_ctx.group,
            "无可用凭据，直接返回 401"
        );
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse::new(
                "authentication_error",
                "No available credentials for this request",
            )),
        ).into_response();
        let trace_id = Uuid::new_v4().to_string();
        attach_custom_headers(&mut resp, state.custom_headers.as_ref(), &early_header_context(&trace_id, &original_model, &key_ctx, None));
        return resp;
    }

    warn_structured_output_with_web_search(&payload);

    // 检查是否为 WebSearch 请求
    if websearch::has_web_search_tool(&payload) {
        tracing::info!("检测到 WebSearch 工具，路由到 WebSearch 处理");

        // 估算输入 tokens
        let input_tokens = token::count_all_tokens_ref(
            &payload.model,
            payload.system.as_deref(),
            &payload.messages,
            payload.tools.as_deref(),
        ) as i32;

        let (mut resp, outcome) = websearch::handle_websearch_request(
            provider,
            &payload,
            input_tokens,
            key_ctx.group.as_deref(),
            &key_ctx.billing_policy,
            &hook.billing_prices,
        )
        .await;
        // WebSearch 路径走 MCP 端点，没有 credential_id 上下文，统一记 0；
        // 无可用凭据（401）的早退不计入用量。
        match &outcome {
            Some(outcome) if resp.status().is_success() => {
                hook.record_outcome(0, outcome, "success");
            }
            _ if resp.status() != StatusCode::UNAUTHORIZED => {
                hook.record(0, input_tokens, 0, 0, 0, 0.0, "error");
            }
            _ => {}
        }
        let trace_id = Uuid::new_v4().to_string();
        attach_custom_headers(
            &mut resp,
            state.custom_headers.as_ref(),
            &early_header_context(&trace_id, &original_model, &key_ctx, None),
        );
        return resp;
    }

    let payload_stream = payload.stream;
    // 服务端工具（web_search / web_fetch）与客户端工具混用，或只用了 web_fetch：
    // 都走内部 agentic 循环——由代理执行抓取 / 搜索并把结果回喂给模型。
    if websearch::needs_server_tool_loop(&payload) {
        tracing::info!("detected server tools (web_search / web_fetch), entering the agentic loop");
        let tracer = std::sync::Arc::new(RequestTracer::new(
            &state,
            RequestTraceOptions {
                key_ctx: key_ctx.clone(),
                model: original_model.clone(),
                is_stream: payload_stream,
                started_at: request_started,
            },
        ));
        tracer.set_client_effort(client_effort);
        let ws_fallback = match fallback_resolution {
            RefusalFallbackResolution::Sticky { target_model } => {
                tracer.record_sticky_fallback(target_model);
                None
            }
            RefusalFallbackResolution::Armed {
                manager,
                original_model,
                target_model,
                conversation_id,
            } => Some(super::websearch_loop::WebSearchRefusalFallback {
                manager,
                original_model,
                target_model,
                conversation_id,
            }),
            RefusalFallbackResolution::None => None,
        };
        return super::websearch_loop::run_web_search_loop(
            provider,
            payload,
            hook,
            tracer,
            payload_stream,
            key_ctx.group.clone(),
            state.tool_compatibility_mode,
            state.cache_meter.clone(),
            key_ctx.key_id,
            key_ctx.billing_policy,
            state.custom_headers.clone(),
            ws_fallback,
            identity_shield,
            key_ctx.polarity_already_applied,
        )
        .await;
    }

    // output_config.format=json_schema：Kiro 无原生字段，注入 schema 指令，响应侧再提取改写。
    let structured_schema = inject_system_instruction(&mut payload);

    // 转换请求（v2 零冲突消融 + 第二人称探针极性变换，并在 conversion_result.effective_shield 绑定本轮回声还原器）
    let conversion_result = match convert_request_with_shield_and_polarity(
        &payload,
        state.tool_compatibility_mode,
        &identity_shield,
        key_ctx.polarity_already_applied,
    ) {
        Ok(result) => result,
        Err(e) => {
            let (error_type, message) = ("invalid_request_error", e.client_message());
            tracing::warn!("请求转换失败: {}", e);
            hook.record(0, 0, 0, 0, 0, 0.0, "error");
            let mut resp = (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse::new(error_type, message)),
            )
                .into_response();
            let trace_id = Uuid::new_v4().to_string();
            attach_custom_headers(
                &mut resp,
                state.custom_headers.as_ref(),
                &early_header_context(&trace_id, &payload.model, &key_ctx, None),
            );
            return resp;
        }
    };

    // Build the Kiro request. profile_arn is injected by the provider layer from the actual
    // credentials; additional_model_request_fields is already filtered by converter model support.
    // H2：发给上游的工具 schema，用于 `<invoke>` 文本合成校验（conversation_state 随后被移走）。
    let invoke_tool_schemas = super::stream::invoke_tool_schemas_from_state(
        &conversion_result.conversation_state,
        &conversion_result.known_tool_names,
    );
    let upstream_thinking = conversion_result.upstream_thinking;
    let kiro_request = KiroRequest {
        conversation_state: conversion_result.conversation_state,
        profile_arn: None,
        additional_model_request_fields: conversion_result.additional_model_request_fields,
    };

    let request_body = match serde_json::to_string(&kiro_request) {
        Ok(body) => body,
        Err(e) => {
            tracing::error!("序列化请求失败: {}", e);
            hook.record(0, 0, 0, 0, 0, 0.0, "error");
            let mut resp = (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse::new("api_error", "Internal server error")),
            )
                .into_response();
            let trace_id = Uuid::new_v4().to_string();
            attach_custom_headers(
                &mut resp,
                state.custom_headers.as_ref(),
                &early_header_context(&trace_id, &payload.model, &key_ctx, None),
            );
            return resp;
        }
    };

    tracing::debug!("Kiro request body: {}", request_body);

    // 估算输入 tokens
    let total_input_tokens = token::count_all_tokens_ref(
        &payload.model,
        payload.system.as_deref(),
        &payload.messages,
        payload.tools.as_deref(),
    ) as i32;

    // 检查是否启用了thinking
    let thinking_enabled = payload
        .thinking
        .as_ref()
        .map(|t| t.is_enabled())
        .unwrap_or(false);

    let tool_name_map = conversion_result.tool_name_map;
    let known_tool_names = conversion_result.known_tool_names;
    let injected_input_tokens_delta = conversion_result.injected_input_tokens_delta;
    let base_identity_shield = identity_shield;
    let identity_shield = conversion_result.effective_shield;

    // CacheMeter：根据 cache_control 断点查 / 写中转层提示词缓存。
    // 返回 estimate 口径的覆盖量；真实 input/cache 互斥分摊在拿到 total 真值时进行。
    // 保留原始 CacheMeter 结果；客户端策略在响应结算时统一应用。
    let cache_usage = match state.cache_meter.as_ref() {
        Some(cache) => {
            super::cache_metering::compute_cache_usage(cache, &payload, key_ctx.key_id).await
        }
        None => super::cache_metering::CacheUsage::default(),
    };

    let tracer = std::sync::Arc::new(RequestTracer::new(
        &state,
        RequestTraceOptions {
            key_ctx: key_ctx.clone(),
            model: original_model.clone(),
            is_stream: payload.stream,
            started_at: request_started,
        },
    ));
    tracer.set_thinking_request(client_effort, upstream_thinking);

    // Responses reasoning requests must expose native reasoning even when the
    // global Anthropic compatibility flag is disabled; the Responses adapter
    // explicitly opted into it via `thinking`/`output_config`.
    let extract_thinking =
        (state.extract_thinking || payload.output_config.is_some()) && thinking_enabled;
    let effective_model = payload.model.clone();
    let is_stream = payload.stream;
    let stop_sequences = payload.stop_sequences.clone();
    let buffer_tool_input =
        state.tool_compatibility_mode == crate::model::config::ToolCompatibilityMode::ClaudeCode;
    let refusal_fallback = match fallback_resolution {
        RefusalFallbackResolution::Sticky { target_model } => {
            tracer.record_sticky_fallback(target_model);
            None
        }
        RefusalFallbackResolution::Armed {
            manager,
            original_model,
            target_model,
            conversation_id,
        } => Some(RefusalFallbackPlan {
            manager,
            original_model,
            target_model,
            conversation_id,
            payload: payload.clone(),
            tool_compatibility_mode: state.tool_compatibility_mode,
            base_identity_shield: base_identity_shield.clone(),
            polarity_already_applied: key_ctx.polarity_already_applied,
        }),
        RefusalFallbackResolution::None => None,
    };
    // 工具调用被 Kiro 输出上限截断时，在代理内续写（持有原请求用于拼续写上下文）。
    let retry = Some(TruncationRetry::new(
        provider.clone(),
        payload,
        state.tool_compatibility_mode,
        key_ctx.group.clone(),
        base_identity_shield,
        key_ctx.polarity_already_applied,
    ));

    if is_stream {
        // 流式响应
        handle_stream_request(
            provider,
            &request_body,
            &effective_model,
            total_input_tokens,
            // L7：流式与非流式一致，遵守 extractThinking 配置。
            extract_thinking,
            stream_native_reasoning,
            buffer_tool_input,
            tool_name_map,
            known_tool_names,
            invoke_tool_schemas,
            hook,
            cache_usage,
            key_ctx.billing_policy,
            tracer,
            key_ctx.group.clone(),
            retry,
            structured_schema.clone(),
            state.custom_headers.clone(),
            refusal_fallback,
            stop_sequences,
            identity_shield,
            injected_input_tokens_delta,
        )
        .await
    } else {
        handle_non_stream_request(
            provider,
            &request_body,
            &effective_model,
            total_input_tokens,
            extract_thinking,
            tool_name_map,
            known_tool_names,
            invoke_tool_schemas,
            hook,
            cache_usage,
            key_ctx.billing_policy,
            tracer,
            key_ctx.group.clone(),
            retry,
            structured_schema.clone(),
            state.custom_headers.clone(),
            refusal_fallback,
            stop_sequences,
            identity_shield,
            injected_input_tokens_delta,
        )
        .await
    }
}

/// 处理流式请求
#[allow(clippy::too_many_arguments)]
async fn handle_stream_request(
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    request_body: &str,
    model: &str,
    input_tokens: i32,
    thinking_enabled: bool,
    stream_native_reasoning: bool,
    buffer_tool_input: bool,
    tool_name_map: std::collections::HashMap<String, String>,
    known_tool_names: std::collections::HashSet<String>,
    invoke_tool_schemas: super::stream::InvokeToolSchemas,
    hook: UsageRecordHook,
    cache_usage: super::cache_metering::CacheUsage,
    billing_policy: super::billing::BillingPolicy,
    tracer: std::sync::Arc<RequestTracer>,
    group: Option<String>,
    retry: Option<TruncationRetry>,
    structured_schema: Option<serde_json::Value>,
    custom_headers: Option<crate::model::custom_headers::CustomHeadersManager>,
    refusal_fallback: Option<RefusalFallbackPlan>,
    stop_sequences: Option<Vec<String>>,
    identity_shield: EffectiveIdentityShield,
    injected_input_tokens_delta: i32,
) -> Response {
    // 调用 Kiro API（支持多凭据故障转移）
    let call_result = match provider
        .call_api_stream(request_body, Some(tracer.as_ref()), group.as_deref())
        .await
    {
        Ok(resp) => resp,
        Err(e) => {
            if is_no_available_credentials_error(&e) {
                tracer.discard();
            } else {
                hook.record(0, input_tokens, 0, 0, 0, 0.0, "error");
                // 重试链路全部失败、未开始返回内容：error_type 取最后一跳分类
                tracer.finalize(
                    "error",
                    last_attempt_outcome(&tracer),
                    Some(&format!("{e:#}")),
                    None,
                    TraceUsage::zero(),
                );
            }
            let mut resp = map_provider_error(e);
            attach_custom_headers(
                &mut resp,
                custom_headers.as_ref(),
                &tracer.header_context(None, group.as_deref()),
            );
            return resp;
        }
    };
    tracer.mark_upstream_headers_received();
    let credential_id = call_result.credential_id;

    // 创建流处理上下文
    let mut ctx = StreamContext::new_with_thinking(
        model,
        input_tokens,
        thinking_enabled,
        tool_name_map,
        known_tool_names,
    );
    ctx.set_stream_native_reasoning(stream_native_reasoning);
    ctx.set_buffer_tool_input(buffer_tool_input && retry.is_some());
    ctx.set_invoke_tool_schemas(invoke_tool_schemas);
    ctx.set_stop_sequences(stop_sequences.as_deref());
    ctx.set_identity_shield(identity_shield, injected_input_tokens_delta);
    ctx.cache_usage = cache_usage;
    ctx.billing_policy = billing_policy;
    ctx.billing_prices = hook.billing_prices.clone();

    // 生成初始事件
    let initial_events = ctx.generate_initial_events();

    // 创建 SSE 流
    let stream = create_sse_stream(
        call_result,
        ctx,
        initial_events,
        hook,
        tracer.clone(),
        retry,
        structured_schema.map(|schema| StructuredCollector::new(schema, model)),
        provider,
        group.clone(),
        refusal_fallback,
    );

    // 返回 SSE 响应
    // `x-accel-buffering: no` 让前置 nginx 对本次响应关闭 proxy_buffering。
    // 若反代开启了响应缓冲，SSE 分片会先攒在缓冲区再转发，拉长增量到达延迟；
    // 该头只作用于当前响应，无需在反代侧改全局配置。
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .header(header::CONNECTION, "keep-alive")
        .body(Body::from_stream(stream))
        .unwrap();
    attach_custom_headers(
        &mut resp,
        custom_headers.as_ref(),
        &tracer.header_context(Some(credential_id), group.as_deref()),
    );
    resp
}

/// Ping 事件间隔（25秒）
const PING_INTERVAL_SECS: u64 = 25;

/// 创建 ping 事件的 SSE 字符串
fn create_ping_sse() -> Bytes {
    Bytes::from("event: ping\ndata: {\"type\": \"ping\"}\n\n")
}

/// 创建 SSE 事件流
#[allow(clippy::too_many_arguments)]
fn create_sse_stream(
    call: crate::kiro::provider::KiroCallResult,
    ctx: StreamContext,
    initial_events: Vec<SseEvent>,
    hook: UsageRecordHook,
    tracer: std::sync::Arc<RequestTracer>,
    retry: Option<TruncationRetry>,
    mut structured: Option<StructuredCollector>,
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    group: Option<String>,
    refusal_fallback: Option<RefusalFallbackPlan>,
) -> impl Stream<Item = Result<Bytes, Infallible>> {
    // 结构化输出模式：只先发 message_start，其余初始事件与后续内容缓冲到流结束再改写发出。
    let initial_events = match structured.as_mut() {
        Some(collector) => {
            let (sent, held) = split_initial_events(initial_events);
            collector.hold(held);
            sent
        }
        None => initial_events,
    };
    // 先发送初始事件
    let initial_stream = stream::iter(sse_bytes(initial_events));

    // 然后处理 Kiro 响应流，同时每25秒发送 ping 保活
    let permit = call.permit;
    let body_stream = call.response.bytes_stream().boxed();
    let decoder = EventStreamDecoder::new()
        .with_wire_format(call.wire_format)
        .with_cost_meter(call.cost_meter);
    let mut settlement =
        StreamSettlement::new(hook, call.credential_id, tracer, &ctx, call._in_flight);
    settlement.structured = structured;
    let live = LiveStream {
        body_stream,
        ctx,
        decoder,
        finished: false,
        // 首个保活 ping 在静默满一个周期后才发：开头的 ping 由 claude_wire 按官方顺序
        // 补在第一个 content_block_start 之后，这里不再于 message_start 后立即补发。
        ping_interval: interval_at(
            tokio::time::Instant::now() + Duration::from_secs(PING_INTERVAL_SECS),
            Duration::from_secs(PING_INTERVAL_SECS),
        ),
        settlement,
        sent_bytes: 0,
        attempt_bytes: 0,
        has_truncation_retried: false,
        retry,
        permit,
        provider,
        group,
        refusal_fallback,
    };

    let processing_stream = stream::unfold(live, |mut live| async move {
        if live.finished {
            return None;
        }

        // 使用 select! 同时等待数据和 ping 定时器
        let step = tokio::select! {
            chunk = live.body_stream.next() => Some(chunk),
            _ = live.ping_interval.tick() => None,
        };
        let bytes = match step {
            Some(Some(Ok(chunk))) => {
                let mut out = live.on_chunk(&chunk);
                if !live.finished && live.ctx.has_matched_stop_sequence() {
                    out.extend(live.finish_early_on_stop_sequence().await);
                }
                out
            }
            Some(Some(Err(e))) => {
                let failure = body_read_failure(&e);
                let message = format!("{:#}", anyhow::Error::new(e));
                live.interrupt(Vec::new(), &failure, &message)
            }
            Some(None) => live.on_end().await,
            None => {
                tracing::trace!("发送 ping 保活事件");
                vec![Ok(create_ping_sse())]
            }
        };
        Some((stream::iter(bytes), live))
    })
    .flatten();

    initial_stream.chain(processing_stream)
}

fn sse_bytes(events: Vec<SseEvent>) -> Vec<Result<Bytes, Infallible>> {
    events
        .into_iter()
        .map(|e| Ok(Bytes::from(e.to_sse_string())))
        .collect()
}

/// 实时 Messages 流的处理状态。
///
/// 一条客户端流可能对应多次上游响应：内容过滤拒答时可无缝切换回退模型，工具调用被
/// Kiro 输出上限截断时可在流末尾发起续写请求（见 `truncation`），换上新的响应体继续读。
struct LiveStream {
    body_stream: futures::stream::BoxStream<'static, reqwest::Result<Bytes>>,
    ctx: StreamContext,
    decoder: EventStreamDecoder,
    finished: bool,
    ping_interval: tokio::time::Interval,
    settlement: StreamSettlement,
    /// 所有上游响应累计收到的字节数
    sent_bytes: u64,
    /// 当前这次上游响应收到的字节数
    attempt_bytes: u64,
    /// 是否已实际发起过截断续写（不可与拒答自动回退混淆）
    has_truncation_retried: bool,
    retry: Option<TruncationRetry>,
    /// 当前上游响应占用的账号并发位；回退或续写时换成新响应的，流结束随 LiveStream 一起释放。
    permit: Option<crate::kiro::concurrency::SharedPermit>,
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    group: Option<String>,
    refusal_fallback: Option<RefusalFallbackPlan>,
}

impl LiveStream {
    fn interrupt(
        &mut self,
        events: Vec<SseEvent>,
        failure: &StreamFailure,
        error: &str,
    ) -> Vec<Result<Bytes, Infallible>> {
        self.finished = true;
        self.permit = None;
        self.settlement
            .interrupt(&mut self.ctx, events, failure, error, self.sent_bytes)
    }

    /// 结构化输出模式下内容被缓冲，首字时间在流末真正发出时再记。
    fn mark_first_content(&self, events: &[SseEvent]) {
        if self.settlement.structured.is_none() {
            self.settlement.tracer.mark_first_content(events);
        }
    }

    fn on_chunk(&mut self, chunk: &[u8]) -> Vec<Result<Bytes, Infallible>> {
        self.sent_bytes += chunk.len() as u64;
        self.attempt_bytes += chunk.len() as u64;
        let malformed = || StreamFailure::interrupted("malformed event frame from upstream");
        // 解码事件
        if let Err(e) = self.decoder.feed(chunk) {
            return self.interrupt(Vec::new(), &malformed(), &e.to_string());
        }

        let mut events = Vec::new();
        let mut failure = None;
        for result in self.decoder.decode_iter() {
            let event = match result {
                Ok(frame) => match Event::from_frame(frame) {
                    Ok(event) => event,
                    Err(error) => {
                        failure = Some((error.to_string(), malformed()));
                        break;
                    }
                },
                Err(e) => {
                    failure = Some((e.to_string(), malformed()));
                    break;
                }
            };
            if let Some(error) = upstream_event_error(&event) {
                failure = Some(error);
                break;
            }
            let generated = self.ctx.process_kiro_event(&event);
            events.extend(generated);
            if self.ctx.has_matched_stop_sequence() {
                break;
            }
        }
        self.mark_first_content(&events);
        if let Some((error, failure)) = failure {
            return self.interrupt(events, &failure, &error);
        }

        let events = self.settlement.hold_if_structured(events);
        self.settlement.update(&self.ctx, self.sent_bytes);
        sse_bytes(events)
    }

    async fn on_end(&mut self) -> Vec<Result<Bytes, Infallible>> {
        if self.attempt_bytes == 0 || self.decoder.has_pending_data() {
            let (error, reason) = if self.attempt_bytes == 0 {
                (
                    "Upstream returned an empty event stream",
                    "upstream returned an empty event stream",
                )
            } else {
                (
                    "Upstream ended with an incomplete event frame",
                    "upstream ended with an incomplete event frame",
                )
            };
            if !self.has_truncation_retried {
                return self.interrupt(Vec::new(), &StreamFailure::interrupted(reason), error);
            }
            // 续写请求异常结束：之前的内容已完整发出，按 max_tokens 收尾，
            // 由客户端决定是否继续。
            tracing::warn!(error, "truncation retry response ended abnormally");
            self.ctx.state_manager.set_stop_reason("max_tokens");
        }

        // 命中 CONTENT_FILTERED 且尚未输出可见正文/工具调用时，按配置无缝回退到目标模型。
        if self.ctx.can_refusal_fallback() {
            if let Some(mut plan) = self.refusal_fallback.take() {
                let refusal_text = self.ctx.refusal_detail().unwrap_or_else(|| {
                    crate::kiro::model::events::CONTENT_FILTERED_STOP_REASON.to_string()
                });
                match plan.prepare() {
                    Ok(prepared) => {
                        tracing::warn!(
                            original_model = %plan.original_model,
                            fallback_model = %plan.target_model,
                            refusal = %refusal_text,
                            "流式请求命中内容过滤拒答（未输出可见正文），自动回退至目标模型"
                        );
                        // 先归还当前账号并发位与在途计数，避免回退调用因单账号并发为 1 自锁等待
                        self.permit = None;
                        self.settlement._in_flight = None;
                        match self
                            .provider
                            .call_api_stream(
                                &prepared.request_body,
                                Some(self.settlement.tracer.as_ref()),
                                self.group.as_deref(),
                            )
                            .await
                        {
                            Ok(fb_call) => {
                                self.decoder.finish_cost(true).await;
                                plan.manager.record_session_fallback(
                                    &plan.conversation_id,
                                    &plan.original_model,
                                    &plan.target_model,
                                );
                                if let Some(retry) = self.retry.as_mut() {
                                    retry.set_model(&plan.target_model);
                                }
                                self.settlement.credential_id = fb_call.credential_id;
                                self.settlement._in_flight = fb_call._in_flight;
                                self.settlement
                                    .tracer
                                    .record_refusal_fallback(&plan.target_model, refusal_text);
                                self.settlement
                                    .tracer
                                    .set_upstream_effort(prepared.upstream_thinking);
                                let close_events = self.ctx.prepare_for_refusal_fallback(
                                    plan.target_model,
                                    prepared.tool_name_map,
                                    prepared.known_tool_names,
                                    prepared.invoke_tool_schemas,
                                    prepared.effective_shield,
                                    prepared.injected_input_tokens_delta,
                                );
                                let close_events = self.settlement.hold_if_structured(close_events);
                                self.body_stream = fb_call.response.bytes_stream().boxed();
                                self.permit = fb_call.permit;
                                self.decoder = EventStreamDecoder::new()
                                    .with_wire_format(fb_call.wire_format)
                                    .with_cost_meter(fb_call.cost_meter);
                                self.attempt_bytes = 0;
                                return sse_bytes(close_events);
                            }
                            Err(err) => {
                                tracing::warn!(
                                    fallback_model = %plan.target_model,
                                    error = %err,
                                    "拒答自动回退调用上游失败，保留原始拒答响应"
                                );
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            fallback_model = %plan.target_model,
                            error = %err,
                            "拒答自动回退构造请求失败，保留原始拒答响应"
                        );
                    }
                }
            }
        }
        if let Some(detail) = self.ctx.refusal_detail() {
            self.settlement.tracer.set_refusal_detail(detail);
        }

        let mut events = self.ctx.flush_buffered_output();
        if let Some(truncated) = self.ctx.truncated_tool_call() {
            if let Some(retry) = self.retry.as_mut() {
                let partial_text = self.ctx.attempt_text().to_string();
                // 上一次上游响应已读完：先归还并发位与在途计数，否则续写请求可能等不到自己占着的位
                self.permit = None;
                self.settlement._in_flight = None;
                if let Some(call) = retry
                    .resume(
                        &truncated,
                        &partial_text,
                        true,
                        Some(self.settlement.tracer.as_ref()),
                    )
                    .await
                {
                    self.decoder.finish_cost(true).await;
                    self.mark_first_content(&events);
                    self.ctx.prepare_for_retry();
                    self.has_truncation_retried = true;
                    self.settlement.credential_id = call.credential_id;
                    self.settlement._in_flight = call._in_flight;
                    self.settlement.update(&self.ctx, self.sent_bytes);
                    self.body_stream = call.response.bytes_stream().boxed();
                    self.permit = call.permit;
                    self.decoder = EventStreamDecoder::new()
                        .with_wire_format(call.wire_format)
                        .with_cost_meter(call.cost_meter);
                    self.attempt_bytes = 0;
                    let events = self.settlement.hold_if_structured(events);
                    return sse_bytes(events);
                }
            }
        }

        // 流结束，发送最终事件（generate_final_events 内部会 finish()
        // 累积器，据此判定是否有非法 / 半截工具调用 JSON）。
        self.decoder.finish_cost(true).await;
        events.extend(self.ctx.generate_final_events());
        let events = self.settlement.finish_structured(events);
        self.settlement.tracer.mark_first_content(&events);
        self.settlement.update(&self.ctx, self.sent_bytes);
        self.finish_settlement_from_ctx();
        self.finished = true;
        self.permit = None;
        sse_bytes(events)
    }

    async fn finish_early_on_stop_sequence(&mut self) -> Vec<Result<Bytes, Infallible>> {
        self.decoder.finish_cost(true).await;
        let events = self.ctx.generate_final_events();
        let events = self.settlement.finish_structured(events);
        self.settlement.tracer.mark_first_content(&events);
        self.settlement.update(&self.ctx, self.sent_bytes);
        self.finish_settlement_from_ctx();
        self.finished = true;
        self.permit = None;
        sse_bytes(events)
    }

    fn finish_settlement_from_ctx(&mut self) {
        if let Some(message) = self.ctx.tool_stream_refusal_message() {
            self.settlement.finish(
                "error",
                "interrupted",
                Some("upstream_refusal"),
                Some(message),
                None,
            );
        } else if let Some(message) = self.ctx.tool_json_error_message() {
            self.settlement.finish(
                "error",
                "error",
                Some(outcome::BAD_REQUEST),
                Some(&message),
                None,
            );
        } else if let Some(message) = self.ctx.repeat_guard_error_message() {
            self.settlement.finish(
                "error",
                "error",
                Some(outcome::STREAM_INTERRUPTED),
                Some(message),
                None,
            );
        } else {
            self.settlement
                .finish("success", "success", None, None, None);
        }
    }
}

/// Exactly-once settlement for a live Messages stream.
///
/// Responses consumes this stream as an inner body. If the outer client goes
/// away, dropping that body also drops the in-flight unfold future; `Drop`
/// records the latest usage snapshot and closes the trace instead of losing
/// already incurred provider usage.
struct StreamSettlement {
    hook: UsageRecordHook,
    credential_id: u64,
    tracer: std::sync::Arc<RequestTracer>,
    /// 最近一次结算（原始 + 计费后），流被取消时按它记账。
    outcome: BillingOutcome,
    source: UsageSource,
    sent_bytes: u64,
    settled: bool,
    /// 结构化输出模式下的事件缓冲；None 表示按原样实时转发。
    structured: Option<StructuredCollector>,
    /// 在途请求守卫：随流处理上下文存活，流结束 / 中断后自动递减并发计数
    _in_flight: Option<std::sync::Arc<crate::kiro::token_manager::InFlightGuard>>,
}

impl StreamSettlement {
    /// 结构化模式下缓冲事件（返回空）；否则原样返回。
    fn hold_if_structured(&mut self, events: Vec<SseEvent>) -> Vec<SseEvent> {
        match self.structured.as_mut() {
            Some(collector) => {
                collector.hold(events);
                Vec::new()
            }
            None => events,
        }
    }

    /// 流正常结束：结构化模式下把缓冲 + 结尾事件改写后一次性返回。
    fn finish_structured(&mut self, final_events: Vec<SseEvent>) -> Vec<SseEvent> {
        match self.structured.as_mut() {
            Some(collector) => collector.finish(final_events),
            None => final_events,
        }
    }

    fn interrupt(
        &mut self,
        ctx: &mut StreamContext,
        mut events: Vec<SseEvent>,
        failure: &StreamFailure,
        error: &str,
        bytes: u64,
    ) -> Vec<Result<Bytes, Infallible>> {
        if let Some(collector) = self.structured.as_mut() {
            // 流被中断：已缓冲的事件按原顺序放在 error 事件之前，不做改写。
            let mut held = collector.take_unchanged();
            held.extend(events);
            events = held;
        }
        tracing::error!(error, error_type = failure.error_type, "Upstream response stream was interrupted");
        // M3：把上游原因归类后告诉客户端（限流 / 过载 / 输入过长 / 权限 / 可重试中断）。
        events.extend(ctx.generate_error_events(failure.error_type, &failure.message));
        self.update(ctx, bytes);
        self.finish(
            "error",
            "interrupted",
            Some(outcome::STREAM_INTERRUPTED),
            Some(error),
            Some(bytes),
        );
        events
            .into_iter()
            .map(|event| Ok(Bytes::from(event.to_sse_string())))
            .collect()
    }

    fn new(
        hook: UsageRecordHook,
        credential_id: u64,
        tracer: std::sync::Arc<RequestTracer>,
        ctx: &StreamContext,
        in_flight: Option<std::sync::Arc<crate::kiro::token_manager::InFlightGuard>>,
    ) -> Self {
        Self {
            hook,
            credential_id,
            tracer,
            outcome: ctx.billing(),
            source: stream_usage_source(ctx),
            sent_bytes: 0,
            settled: false,
            structured: None,
            _in_flight: in_flight,
        }
    }

    fn update(&mut self, ctx: &StreamContext, sent_bytes: u64) {
        self.outcome = ctx.billing();
        self.source = stream_usage_source(ctx);
        self.sent_bytes = sent_bytes;
        let (mode, chars) = ctx.returned_thinking();
        self.tracer.set_returned_thinking(mode, chars);
        self.tracer.set_stop_reason(ctx.final_stop_reason());
    }

    fn trace_usage(&self) -> TraceUsage {
        TraceUsage::from_outcome(&self.outcome, self.source)
    }

    fn finish(
        &mut self,
        usage_status: &str,
        trace_status: &str,
        error_type: Option<&str>,
        error_message: Option<&str>,
        interrupted_after_bytes: Option<u64>,
    ) {
        if self.settled {
            return;
        }
        self.record_usage(usage_status);
        self.tracer.finalize(
            trace_status,
            error_type,
            error_message,
            interrupted_after_bytes,
            self.trace_usage(),
        );
        self.settled = true;
    }

    fn record_usage(&self, status: &str) {
        self.hook
            .record_outcome(self.credential_id, &self.outcome, status);
    }
}

impl Drop for StreamSettlement {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.record_usage("error");
        self.tracer.finalize(
            "interrupted",
            Some(outcome::STREAM_INTERRUPTED),
            Some("response stream was cancelled before completion"),
            Some(self.sent_bytes),
            self.trace_usage(),
        );
        self.settled = true;
    }
}

fn stream_usage_source(ctx: &StreamContext) -> UsageSource {
    UsageSource::resolve(ctx.provider_token_usage.is_some(), &ctx.cache_usage)
}

pub(crate) enum NonStreamExecutionError {
    Provider(Error),
    Response(Response),
}

pub(crate) fn new_non_stream_request_tracer(
    state: &AppState,
    key_ctx: KeyContext,
    model: String,
) -> std::sync::Arc<RequestTracer> {
    std::sync::Arc::new(RequestTracer::new(
        state,
        RequestTraceOptions {
            key_ctx,
            model,
            is_stream: false,
            started_at: Instant::now(),
        },
    ))
}

/// 处理非流式请求
#[allow(clippy::too_many_arguments)]
async fn handle_non_stream_request(
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    request_body: &str,
    model: &str,
    input_tokens: i32,
    thinking_enabled: bool,
    tool_name_map: std::collections::HashMap<String, String>,
    // 非流式路径直接处理结构化 Event::ToolUse，不经过 <invoke> 文本嗅探，
    // 因此这里不需要工具表校验；保留参数以对齐调用方签名。
    _known_tool_names: std::collections::HashSet<String>,
    invoke_tool_schemas: super::stream::InvokeToolSchemas,
    hook: UsageRecordHook,
    cache_usage: super::cache_metering::CacheUsage,
    billing_policy: super::billing::BillingPolicy,
    tracer: std::sync::Arc<RequestTracer>,
    group: Option<String>,
    retry: Option<TruncationRetry>,
    structured_schema: Option<serde_json::Value>,
    custom_headers: Option<crate::model::custom_headers::CustomHeadersManager>,
    refusal_fallback: Option<RefusalFallbackPlan>,
    stop_sequences: Option<Vec<String>>,
    identity_shield: EffectiveIdentityShield,
    injected_input_tokens_delta: i32,
) -> Response {
    let (mut resp, credential_id) = match execute_non_stream_request_inner(
        provider,
        request_body,
        model,
        input_tokens,
        thinking_enabled,
        tool_name_map,
        invoke_tool_schemas,
        hook,
        cache_usage,
        billing_policy,
        tracer.clone(),
        group.clone(),
        retry,
        refusal_fallback,
        identity_shield,
        injected_input_tokens_delta,
        Some(NonStreamPostProcess {
            stop_sequences: stop_sequences.as_deref(),
            structured_schema: structured_schema.as_ref(),
        }),
    )
    .await
    {
        Ok((response_body, credential_id)) => {
            ((StatusCode::OK, Json(response_body)).into_response(), Some(credential_id))
        }
        Err(NonStreamExecutionError::Provider(error)) => (map_provider_error(error), None),
        Err(NonStreamExecutionError::Response(response)) => (response, None),
    };
    attach_custom_headers(
        &mut resp,
        custom_headers.as_ref(),
        &tracer.header_context(credential_id, group.as_deref()),
    );
    resp
}

/// 非流式响应：剥离首个可见 `text` 块开头可能由上游模型回声的 `<system-reminder>...</system-reminder>`。
fn strip_echoed_system_reminders_in_message_json(response_body: &mut serde_json::Value) {
    let Some(content) = response_body.get_mut("content").and_then(|v| v.as_array_mut()) else {
        return;
    };
    for block in content.iter_mut() {
        if block.get("type").and_then(|v| v.as_str()) == Some("text") {
            if let Some(text) = block.get("text").and_then(|v| v.as_str()) {
                let cleaned = super::echo_guard::strip_leading_system_reminders(text);
                if matches!(cleaned, std::borrow::Cow::Owned(_)) {
                    block["text"] = json!(cleaned.as_ref());
                }
            }
            break;
        }
    }
}

/// 非流式响应：对可见 `text` 块执行渠道防自曝与词句替换，并在严格身份探针轮对 `tool_use.input` 执行深度净化（含 `is_kiro: true -> false`）。
/// 日常非探针请求严禁触碰 `tool_use.input` 与已签名的 `thinking`。
fn apply_identity_shield_to_message_json(
    response_body: &mut serde_json::Value,
    shield: &EffectiveIdentityShield,
) {
    if !shield.is_enabled() {
        return;
    }
    let strict_probe = shield.is_strict_probe();
    let Some(content) = response_body.get_mut("content").and_then(|v| v.as_array_mut()) else {
        return;
    };
    for block in content.iter_mut() {
        match block.get("type").and_then(|v| v.as_str()) {
            Some("text") => {
                if let Some(text) = block.get("text").and_then(|v| v.as_str()) {
                    let (replaced, changed) = shield.replace_sync(text);
                    if changed {
                        block["text"] = json!(replaced);
                    }
                }
            }
            Some("tool_use") if strict_probe => {
                if let Some(input) = block.get_mut("input") {
                    shield.sanitize_tool_use_input(input);
                }
            }
            _ => {}
        }
    }
}

/// 非流式响应：按客户端 `stop_sequences` 扫描正文块，命中时在最早停止词处截断并置 `stop_reason = "stop_sequence"`。
fn apply_stop_sequences_to_message_json(
    response_body: &mut serde_json::Value,
    stop_sequences: Option<&[String]>,
) -> bool {
    let Some(seqs) = stop_sequences.filter(|s| s.iter().any(|item| !item.is_empty())) else {
        return false;
    };
    if response_body.get("stop_reason").and_then(|v| v.as_str())
        == Some(super::stream::REFUSAL_STOP_REASON)
    {
        return false;
    }
    let Some(content) = response_body.get_mut("content").and_then(|v| v.as_array_mut()) else {
        return false;
    };
    for idx in 0..content.len() {
        if content[idx].get("type").and_then(|v| v.as_str()) != Some("text") {
            continue;
        }
        let Some(text) = content[idx].get("text").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some((pos, matched)) = super::stream::find_earliest_stop_sequence(text, seqs) {
            let truncated = text[..pos].to_string();
            let matched_owned = matched.to_string();
            content[idx]["text"] = json!(truncated);
            content.truncate(idx + 1);
            response_body["stop_reason"] = json!("stop_sequence");
            response_body["stop_sequence"] = json!(matched_owned);
            return true;
        }
    }
    false
}

/// 非流式响应：本轮没有原生 tool_use 时，把末尾文本块里合格的 `<invoke>` 合成为 tool_use（H2 / L11）。
/// 规则与流式完全相同（见 `stream::InvokeSniffer`）；拒答等非正常终止不处理。
fn reclaim_trailing_invoke_text(
    response_body: &mut serde_json::Value,
    schemas: &super::stream::InvokeToolSchemas,
    tool_name_map: &std::collections::HashMap<String, String>,
) {
    if schemas.is_empty() {
        return;
    }
    let stop_reason = response_body.get("stop_reason").and_then(|v| v.as_str());
    if stop_reason != Some("end_turn") {
        return;
    }
    let Some(content) = response_body.get_mut("content").and_then(|v| v.as_array_mut()) else {
        return;
    };
    if content.iter().any(|b| b["type"] == "tool_use") {
        return;
    }
    let Some(text) = content
        .last()
        .filter(|b| b["type"] == "text")
        .and_then(|b| b["text"].as_str())
        .map(str::to_string)
    else {
        return;
    };
    let blocks = super::stream::extract_invoke_content_blocks(&text, schemas, tool_name_map);
    if !blocks.iter().any(|b| b["type"] == "tool_use") {
        return;
    }
    content.pop();
    content.extend(
        blocks
            .into_iter()
            .filter(|b| b["type"] != "text" || b["text"].as_str().is_some_and(|t| !t.trim().is_empty())),
    );
    response_body["stop_reason"] = json!("tool_use");
}

/// 上游流中断时返回给客户端的错误（M3）：Anthropic 错误类型 + 脱敏后的原因。
#[derive(Debug, Clone, PartialEq, Eq)]
struct StreamFailure {
    error_type: &'static str,
    message: String,
}

impl StreamFailure {
    /// 传输或帧层面的中断：可重试。
    fn interrupted(reason: &str) -> Self {
        Self {
            error_type: "api_error",
            message: format!("Upstream response stream was interrupted: {reason}. Retry the request."),
        }
    }

    /// 非流式路径的 HTTP 状态码，与 Anthropic 错误类型对应。
    fn status(&self) -> StatusCode {
        match self.error_type {
            "rate_limit_error" => StatusCode::TOO_MANY_REQUESTS,
            "overloaded_error" => StatusCode::SERVICE_UNAVAILABLE,
            "invalid_request_error" => StatusCode::BAD_REQUEST,
            "permission_error" => StatusCode::FORBIDDEN,
            _ => StatusCode::BAD_GATEWAY,
        }
    }
}

/// 只保留异常类型名（去掉 `com.amazon...#` 之类前缀，限制字符和长度），不回传上游原文。
fn sanitize_upstream_code(code: &str) -> String {
    let short = code.rsplit(['#', '.', ':']).next().unwrap_or(code);
    short
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect()
}

/// 按上游 error / exception 帧的类型和说明归类（M3）。说明只用于归类，不出现在返回给客户端的消息里。
fn classify_upstream_failure(code: &str, message: &str) -> StreamFailure {
    let name = sanitize_upstream_code(code);
    let label = if name.is_empty() { "unknown upstream error".to_string() } else { name };
    let code_lower = code.to_ascii_lowercase();
    let lower = format!("{code_lower} {}", message.to_ascii_lowercase());
    let has = |needles: &[&str]| needles.iter().any(|n| lower.contains(n));
    let failure = |error_type: &'static str, message: String| StreamFailure { error_type, message };
    if has(&["throttl", "rate exceeded", "rate limit", "too many requests", "toomanyrequests"]) {
        return failure("rate_limit_error", format!("Upstream rate limit reached ({label}). Retry after a short wait."));
    }
    if has(&["serviceunavailable", "service unavailable", "overloaded", "high load", "insufficient capacity", "temporarily unavailable", "temporarily_unavailable"]) {
        return failure("overloaded_error", format!("Upstream model is overloaded ({label}). Retry later."));
    }
    if has(&["input is too long", "prompt is too long", "too many tokens", "context window", "context length", "exceeds the maximum"]) {
        return failure("invalid_request_error", format!("prompt is too long: the upstream rejected the input as exceeding the model context ({label})."));
    }
    if has(&["accessdenied", "access denied", "unauthorized", "forbidden"]) {
        return failure("permission_error", format!("Upstream denied access ({label})."));
    }
    if code_lower.contains("validation") {
        return failure("invalid_request_error", format!("Upstream rejected the request ({label})."));
    }
    StreamFailure::interrupted(&format!("upstream reported {label}"))
}

/// body 读取失败（连接断开或读超时）。
fn body_read_failure(error: &reqwest::Error) -> StreamFailure {
    if error.is_timeout() {
        StreamFailure::interrupted("no data arrived from upstream before the read deadline")
    } else {
        StreamFailure::interrupted("the connection to upstream was lost")
    }
}

/// 上游 error / exception 帧：返回 (日志用的完整原因, 返回给客户端的分类错误)。
fn upstream_event_error(event: &Event) -> Option<(String, StreamFailure)> {
    let (detail, failure) = classified_upstream_event_error(event)?;
    // 模型过载帧的异常类型常是 ThrottlingException，按名字会被归为限流；
    // reason 为 MODEL_TEMPORARILY_UNAVAILABLE 时按过载返回，客户端才会按过载重试。
    if is_overload_stream_error(&detail) {
        return Some((
            detail,
            StreamFailure {
                error_type: "overloaded_error",
                message: "Overloaded".to_string(),
            },
        ));
    }
    Some((detail, failure))
}

fn classified_upstream_event_error(event: &Event) -> Option<(String, StreamFailure)> {
    match event {
        Event::Error {
            error_code,
            error_message,
        } => Some((
            format!("{error_code}: {error_message}"),
            classify_upstream_failure(error_code, error_message),
        )),
        Event::Exception {
            exception_type,
            message,
        } if exception_type != "ContentLengthExceededException" => Some((
            format!("{exception_type}: {message}"),
            classify_upstream_failure(exception_type, message),
        )),
        _ => None,
    }
}

fn non_stream_read_failure(
    hook: &UsageRecordHook,
    tracer: &RequestTracer,
    credential_id: u64,
    input_tokens: i32,
    error: &str,
    failure: StreamFailure,
) -> NonStreamExecutionError {
    hook.record(credential_id, input_tokens, 0, 0, 0, 0.0, "error");
    tracer.finalize(
        "interrupted",
        Some(outcome::STREAM_INTERRUPTED),
        Some(error),
        None,
        TraceUsage::zero(),
    );
    if is_overload_stream_error(error) {
        return NonStreamExecutionError::Response(overloaded_response(OVERLOAD_RETRY_AFTER_SECS));
    }
    NonStreamExecutionError::Response(
        (
            failure.status(),
            Json(ErrorResponse::new(failure.error_type, failure.message)),
        )
            .into_response(),
    )
}

/// 一次上游非流式响应读出的全部内容。
struct NonStreamAttempt {
    text: String,
    completed_native_thinking_segments: Vec<(String, Option<String>)>,
    native_thinking: String,
    native_thinking_signature: Option<String>,
    native_redacted_thinking: Vec<String>,
    tool_uses: Vec<serde_json::Value>,
    has_tool_use: bool,
    stop_reason: String,
    /// 上游 metadataEvent.stopReason（大写），收尾时映射到 Anthropic stop_reason。
    native_stop_reason: Option<String>,
    /// contextUsageEvent 报告上下文已用满（100%）。
    context_window_full: bool,
    /// 从 contextUsageEvent 计算的实际输入 tokens
    context_input_tokens: Option<i32>,
    /// metadataEvent.tokenUsage 是本次 provider 调用的精确最终快照。
    provider_token_usage: Option<TokenUsage>,
    /// meteringEvent 上报的 credit 计费量（上游真实下发）；
    /// input/cache_* 的互斥分摊在拿到 total 真值后由 cache_usage 完成。
    credits: f64,
    /// 最近一次 meteringEvent 的完整 payload，用于在响应体 usage 中附带
    /// credit_usage / credit_unit / credit_unit_plural 字段（供内部适配层换算），
    /// 与流式（message_delta）行为一致；如果上游多次下发则取最后一次。
    metering: Option<crate::kiro::model::events::MeteringEvent>,
    /// 工具调用参数 JSON 累积器：按 tool_use_id 缓冲分片，stop 时整体解析。
    /// 非法 JSON 显式暴露为错误（返回 502）；半截 JSON 先尝试续写，不行再丢弃。
    tool_accumulator: super::stream::ToolJsonAccumulator,
    tool_json_error: Option<super::stream::ToolJsonAccumulatorError>,
    /// 上游内容过滤拒答详情：拦截后只剩 reasoning，必须显式标成 refusal，
    /// 否则会被当成正常 end_turn 的空响应返回。
    refusal_info: Option<crate::kiro::model::events::Refusal>,
}

impl NonStreamAttempt {
    fn new() -> Self {
        Self {
            text: String::new(),
            completed_native_thinking_segments: Vec::new(),
            native_thinking: String::new(),
            native_thinking_signature: None,
            native_redacted_thinking: Vec::new(),
            tool_uses: Vec::new(),
            has_tool_use: false,
            stop_reason: "end_turn".to_string(),
            native_stop_reason: None,
            context_window_full: false,
            context_input_tokens: None,
            provider_token_usage: None,
            credits: 0.0,
            metering: None,
            tool_accumulator: super::stream::ToolJsonAccumulator::new(),
            tool_json_error: None,
            refusal_info: None,
        }
    }

    fn refused(&self) -> bool {
        self.refusal_info.is_some()
    }

    /// 本次响应里被输出上限截断、可以续写的工具调用。已经有完整的工具调用、
    /// 拒答、JSON 非法或上下文已满时不续写。
    fn truncated_tool_call(
        &self,
        tool_name_map: &std::collections::HashMap<String, String>,
    ) -> Option<super::truncation::TruncatedToolCall> {
        if self.refused()
            || self.tool_json_error.is_some()
            || !self.tool_uses.is_empty()
            || self.context_window_full
            || self.native_stop_reason.as_deref() == Some("MODEL_CONTEXT_WINDOW_EXCEEDED")
        {
            return None;
        }
        let (kiro_name, partial_input) = self.tool_accumulator.truncated_call()?;
        Some(super::truncation::TruncatedToolCall::from_partial(
            kiro_name,
            partial_input,
            tool_name_map,
        ))
    }

    /// 客户端可见的正文：剥离字面 XML 泄漏与文本形式的 thinking 块。
    fn visible_text(&self, thinking_enabled: bool) -> String {
        let text = crate::kiro::model::events::strip_tool_use_xml_leaks(&self.text);
        if thinking_enabled && self.native_thinking.is_empty() {
            super::stream::extract_thinking_from_complete_text(&text).1
        } else {
            text
        }
    }

    /// 并入一次续写响应（正文由调用方另行拼接）：工具调用与收尾状态以续写为准；
    /// 输入侧用量以首次请求为准，输出与计费累加。
    fn absorb_continuation(&mut self, next: NonStreamAttempt) {
        self.tool_uses = next.tool_uses;
        self.has_tool_use = next.has_tool_use;
        self.stop_reason = next.stop_reason;
        self.native_stop_reason = next.native_stop_reason;
        self.context_window_full = next.context_window_full;
        self.tool_accumulator = next.tool_accumulator;
        self.tool_json_error = next.tool_json_error;
        self.refusal_info = next.refusal_info;
        if let (Some(usage), Some(next_usage)) =
            (self.provider_token_usage.as_mut(), next.provider_token_usage)
        {
            usage.output_tokens += next_usage.output_tokens;
        }
        self.credits += next.credits;
        if let Some(mut metering) = next.metering {
            metering.usage += self.metering.as_ref().map_or(0.0, |m| m.usage);
            self.metering = Some(metering);
        }
    }
}

/// 读完一次上游非流式响应。失败时返回 (日志用的完整原因, 返回给客户端的分类错误)，
/// 由调用方决定如何收尾。
async fn read_non_stream_attempt(
    response: reqwest::Response,
    wire_format: crate::kiro::parser::decoder::StreamWireFormat,
    cost_meter: Option<crate::admin::costs::CallMeter>,
    model: &str,
    tool_name_map: &std::collections::HashMap<String, String>,
) -> Result<NonStreamAttempt, (String, StreamFailure)> {
    let malformed =
        |e: String| (e, StreamFailure::interrupted("malformed event frame from upstream"));
    let mut body_stream = response.bytes_stream();
    let mut decoder = EventStreamDecoder::new()
        .with_wire_format(wire_format)
        .with_cost_meter(cost_meter);
    let mut received_data = false;
    let mut attempt = NonStreamAttempt::new();
    while let Some(chunk) = body_stream.next().await {
        let body_bytes = chunk.map_err(|e| {
            let failure = body_read_failure(&e);
            (format!("{:#}", anyhow::Error::new(e)), failure)
        })?;
        received_data |= !body_bytes.is_empty();
        decoder.feed(&body_bytes).map_err(|e| malformed(e.to_string()))?;
        for result in decoder.decode_iter() {
            let frame = result.map_err(|e| malformed(e.to_string()))?;
            let event = Event::from_frame(frame).map_err(|e| malformed(e.to_string()))?;
            if let Some(error) = upstream_event_error(&event) {
                return Err(error);
            }
            match event {
                Event::AssistantResponse(resp) => {
                    attempt.text.push_str(&resp.content);
                }
                Event::ReasoningContent(reasoning) => {
                    if let Some(text) = reasoning.text
                        && !text.is_empty()
                    {
                        if attempt.native_thinking_signature.is_some()
                            && !attempt.native_thinking.is_empty()
                        {
                            attempt.completed_native_thinking_segments.push((
                                std::mem::take(&mut attempt.native_thinking),
                                attempt.native_thinking_signature.take(),
                            ));
                        }
                        attempt.native_thinking.push_str(&text);
                    }
                    if let Some(signature) = reasoning.signature
                        && !signature.is_empty()
                    {
                        attempt.native_thinking_signature = Some(signature);
                    }
                    if let Some(redacted) = reasoning.redacted_content
                        && !redacted.is_empty()
                    {
                        attempt.native_redacted_thinking.push(redacted);
                    }
                }
                Event::ToolUse(tool_use) => {
                    attempt.has_tool_use = true;
                    match attempt.tool_accumulator.push(&tool_use, tool_name_map) {
                        Ok(Some(completed)) => {
                            attempt.tool_uses.push(completed.to_anthropic_block());
                        }
                        Ok(None) => {}
                        Err(e) => {
                            tracing::error!("{}", e);
                            attempt.tool_json_error = Some(e);
                        }
                    }
                }
                Event::Metadata(metadata) => {
                    if let Some(reason) = metadata.stop_reason.as_ref() {
                        attempt.native_stop_reason = Some(reason.to_ascii_uppercase());
                    }
                    if let Some(usage) = metadata.token_usage {
                        let usage = usage.sanitized();
                        tracing::debug!(
                            uncached_input_tokens = usage.uncached_input_tokens,
                            cache_write_input_tokens = usage.cache_write_input_tokens,
                            cache_read_input_tokens = usage.cache_read_input_tokens,
                            output_tokens = usage.output_tokens,
                            "收到 metadataEvent.tokenUsage 精确用量"
                        );
                        // 单条 provider 流内是最终快照，重复事件取最后一份。
                        attempt.provider_token_usage = Some(usage);
                    }
                    if let Some(info) = metadata.content_filter_refusal_info() {
                        tracing::warn!(
                            "上游内容过滤拒答: {}",
                            crate::kiro::model::events::MetadataEvent::format_refusal_detail(&info)
                        );
                        attempt.refusal_info = Some(info);
                    }
                }
                Event::ContextUsage(context_usage) => {
                    // 从上下文使用百分比计算实际的 input_tokens
                    let window_size = get_context_window_size(model);
                    let actual_input_tokens = (context_usage.context_usage_percentage
                        * (window_size as f64)
                        / 100.0) as i32;
                    attempt.context_input_tokens = Some(actual_input_tokens);
                    // 上下文用满：没有原生 stopReason 时收尾为 model_context_window_exceeded
                    if context_usage.context_usage_percentage >= 100.0 {
                        attempt.context_window_full = true;
                    }
                    tracing::debug!(
                        "收到 contextUsageEvent: {}%, 计算 input_tokens: {}",
                        context_usage.context_usage_percentage,
                        actual_input_tokens
                    );
                }
                Event::Metering(event_metering) => {
                    // 上游只下发 credit；token / cache 字段不存在
                    attempt.credits += event_metering.usage;
                    tracing::debug!(
                        usage = event_metering.usage,
                        unit = %event_metering.unit,
                        unit_plural = %event_metering.unit_plural,
                        "metering credits +{:.6}", event_metering.usage
                    );
                    attempt.metering = Some(event_metering);
                }
                Event::Exception { exception_type, .. } => {
                    if exception_type == "ContentLengthExceededException" {
                        attempt.stop_reason = "max_tokens".to_string();
                    }
                }
                _ => {}
            }
        }
    }

    if !received_data {
        return Err((
            "Upstream returned an empty event stream".to_string(),
            StreamFailure::interrupted("upstream returned an empty event stream"),
        ));
    }
    if decoder.has_pending_data() {
        return Err((
            "Upstream ended with an incomplete event frame".to_string(),
            StreamFailure::interrupted("upstream ended with an incomplete event frame"),
        ));
    }
    decoder.finish_cost(true).await;
    Ok(attempt)
}

struct NonStreamPostProcess<'a> {
    stop_sequences: Option<&'a [String]>,
    structured_schema: Option<&'a serde_json::Value>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_non_stream_request_with_shield(
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    request_body: &str,
    model: &str,
    input_tokens: i32,
    thinking_enabled: bool,
    tool_name_map: std::collections::HashMap<String, String>,
    hook: UsageRecordHook,
    cache_usage: super::cache_metering::CacheUsage,
    billing_policy: super::billing::BillingPolicy,
    tracer: std::sync::Arc<RequestTracer>,
    group: Option<String>,
    retry: Option<TruncationRetry>,
    identity_shield: EffectiveIdentityShield,
    injected_input_tokens_delta: i32,
) -> Result<(serde_json::Value, u64), NonStreamExecutionError> {
    execute_non_stream_request_inner(
        provider,
        request_body,
        model,
        input_tokens,
        thinking_enabled,
        tool_name_map,
        super::stream::InvokeToolSchemas::new(),
        hook,
        cache_usage,
        billing_policy,
        tracer,
        group,
        retry,
        None,
        identity_shield,
        injected_input_tokens_delta,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_non_stream_request_inner(
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    initial_request_body: &str,
    initial_model: &str,
    input_tokens: i32,
    thinking_enabled: bool,
    initial_tool_name_map: std::collections::HashMap<String, String>,
    initial_invoke_tool_schemas: super::stream::InvokeToolSchemas,
    hook: UsageRecordHook,
    cache_usage: super::cache_metering::CacheUsage,
    billing_policy: super::billing::BillingPolicy,
    tracer: std::sync::Arc<RequestTracer>,
    group: Option<String>,
    mut retry: Option<TruncationRetry>,
    mut refusal_fallback: Option<RefusalFallbackPlan>,
    initial_identity_shield: EffectiveIdentityShield,
    initial_injected_input_tokens_delta: i32,
    post_process: Option<NonStreamPostProcess<'_>>,
) -> Result<(serde_json::Value, u64), NonStreamExecutionError> {
    let mut current_body = initial_request_body.to_string();
    let mut current_model = initial_model.to_string();
    let mut current_tool_name_map = initial_tool_name_map;
    let mut current_invoke_tool_schemas = initial_invoke_tool_schemas;
    let mut current_identity_shield = initial_identity_shield;
    let mut current_injected_input_tokens_delta = initial_injected_input_tokens_delta;
    let mut accumulated_credits: f64 = 0.0;

    loop {
        let request_body = current_body.as_str();
        let model = current_model.as_str();
        let tool_name_map = &current_tool_name_map;
        // 调用 Kiro API（支持多凭据故障转移）
        let call_result = match provider
            .call_api(request_body, Some(tracer.as_ref()), group.as_deref())
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                if is_no_available_credentials_error(&e) {
                    tracer.discard();
                } else {
                    hook.record(0, input_tokens, 0, 0, 0, 0.0, "error");
                    tracer.finalize(
                        "error",
                        last_attempt_outcome(&tracer),
                        Some(&format!("{e:#}")),
                        None,
                        TraceUsage::zero(),
                    );
                }
                return Err(NonStreamExecutionError::Provider(e));
            }
        };
        tracer.mark_upstream_headers_received();
        let credential_id = call_result.credential_id;

        let first_read = read_non_stream_attempt(
            call_result.response,
            call_result.wire_format,
            call_result.cost_meter,
            model,
            tool_name_map,
        )
        .await;
        // 响应体已读完：归还账号并发位与在途守卫，回退或续写请求会重新占位
        drop(call_result.permit);
        drop(call_result._in_flight);
        let mut result = match first_read {
            Ok(attempt) => attempt,
            Err((error, failure)) => {
                return Err(non_stream_read_failure(
                    &hook,
                    &tracer,
                    credential_id,
                    input_tokens,
                    &error,
                    failure,
                ));
            }
        };
        result.credits += accumulated_credits;

        // 非流式路径尚未向客户端发送任何字节：若命中允许回退的 CONTENT_FILTERED 且未产出可见正文/工具
        //（含仅有 `<thinking>` 标签块而无可见正文的场景，与流式 can_refusal_fallback 口径一致），自动切换目标模型重跑一次。
        if result.refused()
            && result.visible_text(thinking_enabled).trim().is_empty()
            && !result.has_tool_use
        {
            let category = result
                .refusal_info
                .as_ref()
                .and_then(|r| r.category.as_deref());
            if crate::model::refusal_fallback::RefusalFallbackManager::is_fallback_eligible_category(
                category,
            ) {
                if let Some(mut plan) = refusal_fallback.take() {
                    let refusal_text = result
                        .refusal_info
                        .as_ref()
                        .map(crate::kiro::model::events::MetadataEvent::format_refusal_detail)
                        .unwrap_or_else(|| {
                            crate::kiro::model::events::CONTENT_FILTERED_STOP_REASON.to_string()
                        });
                    match plan.prepare() {
                        Ok(prepared) => {
                            tracing::warn!(
                                original_model = %plan.original_model,
                                fallback_model = %plan.target_model,
                                refusal = %refusal_text,
                                "非流式请求命中内容过滤拒答，自动回退至目标模型重试"
                            );
                            plan.manager.record_session_fallback(
                                &plan.conversation_id,
                                &plan.original_model,
                                &plan.target_model,
                            );
                            if let Some(r) = retry.as_mut() {
                                r.set_model(&plan.target_model);
                            }
                            tracer.record_refusal_fallback(&plan.target_model, refusal_text);
                            tracer.set_upstream_effort(prepared.upstream_thinking);
                            accumulated_credits = result.credits;
                            current_body = prepared.request_body;
                            current_model = plan.target_model;
                            current_tool_name_map = prepared.tool_name_map;
                            current_invoke_tool_schemas = prepared.invoke_tool_schemas;
                            current_identity_shield = prepared.effective_shield;
                            current_injected_input_tokens_delta =
                                prepared.injected_input_tokens_delta;
                            continue;
                        }
                        Err(err) => {
                            tracing::warn!(
                                fallback_model = %plan.target_model,
                                error = %err,
                                "非流式拒答回退构造请求失败，保留原始拒答响应"
                            );
                        }
                    }
                }
            }
        }

        // 工具调用被 Kiro 输出上限截断：在代理内让上游分段重发，
        // 续写的正文接在同一条回复后面（见 `truncation`）。
        let mut continuations: Vec<String> = Vec::new();
        while let Some(retry) = retry.as_mut() {
            let Some(truncated) = result.truncated_tool_call(tool_name_map) else {
                break;
            };
            let partial_text = match continuations.last() {
                Some(text) => text.clone(),
                None => result.visible_text(thinking_enabled),
            };
            let Some(call) = retry
                .resume(&truncated, &partial_text, false, Some(tracer.as_ref()))
                .await
            else {
                break;
            };
            let read = read_non_stream_attempt(
                call.response,
                call.wire_format,
                call.cost_meter,
                model,
                tool_name_map,
            )
            .await;
            drop(call.permit);
            drop(call._in_flight);
            match read {
                Ok(next) => {
                    continuations.push(crate::kiro::model::events::strip_tool_use_xml_leaks(
                        &next.text,
                    ));
                    result.absorb_continuation(next);
                }
                Err((error, _)) => {
                    // 续写失败：之前的内容照常返回，半截的调用在下面被丢弃并按 max_tokens 收尾。
                    tracing::warn!(error, "truncation retry response failed");
                    break;
                }
            }
        }

        let refused = result.refused();
        let NonStreamAttempt {
            text: text_content,
            mut completed_native_thinking_segments,
            native_thinking,
            native_thinking_signature,
            native_redacted_thinking,
            mut tool_uses,
            has_tool_use: _,
            mut stop_reason,
            native_stop_reason,
            context_window_full,
            context_input_tokens,
            provider_token_usage,
            credits,
            metering,
            mut tool_accumulator,
            mut tool_json_error,
            refusal_info,
        } = result;

        // 收尾：无参工具的 0 字节滞留缓冲在此还原为 {} 补进 content；累积了非空内容
        // 却从未收到 stop=true 的（上游在参数写到一半时截断、且已无法续写）丢弃该调用，
        // 没有其他工具调用时按 max_tokens 收尾，由客户端决定是否继续。
        // 已有错误则保持不变。
        if refused {
            // A filter refusal can cut off tool arguments. Do not recover pending
            // calls or replace the authoritative refusal with their JSON errors.
            tool_json_error = None;
        } else if tool_json_error.is_none() {
            match tool_accumulator.finish(tool_name_map) {
                Ok(recovered) => {
                    for completed in recovered {
                        tool_uses.push(completed.to_anthropic_block());
                    }
                }
                Err(e @ super::stream::ToolJsonAccumulatorError::IncompleteJson { .. }) => {
                    tracing::warn!("{}", e);
                    if tool_uses.is_empty() && stop_reason == "end_turn" {
                        stop_reason = "max_tokens".to_string();
                    }
                }
                Err(e) => {
                    tracing::error!("{}", e);
                    tool_json_error = Some(e);
                }
            }
        }

        // 工具调用 JSON 非法：非流式路径尚未发送任何字节，直接回 502，
        // 明确暴露上游问题，而不是把无法解析的参数当成完整调用返回。
        if let Some(err) = tool_json_error {
            let message = err.message();
            if let Some(usage) = provider_token_usage {
                let outcome = super::billing::settle(
                    &billing_policy,
                    &hook.billing_prices,
                    model,
                    usage,
                    credits,
                );
                hook.record_outcome(credential_id, &outcome, "error");
                tracer.finalize(
                    "error",
                    Some(outcome::BAD_REQUEST),
                    Some(&message),
                    None,
                    TraceUsage::from_outcome(&outcome, UsageSource::Provider),
                );
            } else {
                // metadata 缺失时保留原有错误口径，不把不完整工具输出估算成已消费量。
                hook.record(credential_id, input_tokens, 0, 0, 0, 0.0, "error");
                tracer.finalize(
                    "error",
                    Some(outcome::BAD_REQUEST),
                    Some(&message),
                    None,
                    TraceUsage::zero(),
                );
            }
            return Err(NonStreamExecutionError::Response(
                (
                    StatusCode::BAD_GATEWAY,
                    Json(ErrorResponse::new("upstream_tool_json_error", message)),
                )
                    .into_response(),
            ));
        }

        // 剥离混入文本的字面 <tool_use> XML 泄漏（非流式：整段文本已就绪，一次性剥离）。
        let text_content = crate::kiro::model::events::strip_tool_use_xml_leaks(&text_content);

        // 非流式复读熔断（与流式 L5 对齐）：若同一退化引导词连续刷屏达到阈值，拒绝将半截退化文本当成功返回。
        if let Some(flood_msg) = super::stream::stray_token_flood_message(&text_content) {
            if let Some(usage) = provider_token_usage {
                let outcome = super::billing::settle(
                    &billing_policy,
                    &hook.billing_prices,
                    model,
                    usage,
                    credits,
                );
                hook.record_outcome(credential_id, &outcome, "error");
                tracer.finalize(
                    "error",
                    Some(outcome::STREAM_INTERRUPTED),
                    Some(flood_msg),
                    None,
                    TraceUsage::from_outcome(&outcome, UsageSource::Provider),
                );
            } else {
                hook.record(credential_id, input_tokens, 0, 0, 0, 0.0, "error");
                tracer.finalize(
                    "error",
                    Some(outcome::STREAM_INTERRUPTED),
                    Some(flood_msg),
                    None,
                    TraceUsage::zero(),
                );
            }
            return Err(NonStreamExecutionError::Response(
                (
                    StatusCode::BAD_GATEWAY,
                    Json(ErrorResponse::new("api_error", flood_msg)),
                )
                    .into_response(),
            ));
        }

        if !native_thinking.is_empty() {
            completed_native_thinking_segments.push((native_thinking, native_thinking_signature));
        }
        let native_thinking_chars: u64 = completed_native_thinking_segments
            .iter()
            .map(|(t, _)| t.chars().count() as u64)
            .sum();
        let native_redacted_chars: u64 = native_redacted_thinking
            .iter()
            .map(|s| s.chars().count() as u64)
            .sum();

        // 构建响应内容（签名前完成 thinking 去 Kiro 自称清洗与原生签名胶囊封装，即使 identityShield=false 也封装胶囊以保次轮 strict 验签）
        let mut content = build_non_stream_content_segments_with_shield(
            thinking_enabled,
            text_content,
            completed_native_thinking_segments,
            native_redacted_thinking,
            &current_identity_shield,
            true,
        );
        let (returned_thinking_mode, returned_thinking_chars) = {
            use crate::admin::trace_db::returned_thinking_mode as rtm;
            if thinking_enabled {
                if native_thinking_chars > 0 {
                    (rtm::NATIVE, native_thinking_chars + native_redacted_chars)
                } else if native_redacted_chars > 0 {
                    let tag_chars: u64 = content
                        .iter()
                        .filter(|b| b.get("type").and_then(|v| v.as_str()) == Some("thinking"))
                        .filter_map(|b| b.get("thinking").and_then(|v| v.as_str()))
                        .map(|s| s.chars().count() as u64)
                        .sum();
                    (rtm::REDACTED, native_redacted_chars + tag_chars)
                } else {
                    let tag_chars: u64 = content
                        .iter()
                        .filter(|b| b.get("type").and_then(|v| v.as_str()) == Some("thinking"))
                        .filter_map(|b| b.get("thinking").and_then(|v| v.as_str()))
                        .map(|s| s.chars().count() as u64)
                        .sum();
                    if tag_chars > 0 {
                        (rtm::TAG, tag_chars)
                    } else {
                        (rtm::NONE, 0)
                    }
                }
            } else if native_thinking_chars > 0 || native_redacted_chars > 0 {
                (rtm::SUPPRESSED, native_thinking_chars + native_redacted_chars)
            } else {
                (rtm::NONE, 0)
            }
        };
        for continuation in &continuations {
            append_non_stream_text(&mut content, continuation);
        }
        // 末尾文本里的字面 <invoke> 由 handle_non_stream_request 按 H2 规则捞回。
        content.extend(tool_uses);

        // 确定 stop_reason：拒答是终态，优先于同流内的 max_tokens / 上下文溢出 / tool_use。
        // 上游明确给出 stopReason 时以它为准；没有原生信号时 contextUsage 100% 回退为上下文溢出。
        let has_tool_use = content.iter().any(|block| block["type"] == "tool_use");
        if refused {
            stop_reason = super::stream::REFUSAL_STOP_REASON.to_string();
        } else {
            match native_stop_reason.as_deref() {
                Some("MAX_TOKENS") => stop_reason = "max_tokens".to_string(),
                Some("MODEL_CONTEXT_WINDOW_EXCEEDED") => {
                    stop_reason = "model_context_window_exceeded".to_string()
                }
                Some("STOP_SEQUENCE") => stop_reason = "stop_sequence".to_string(),
                None if context_window_full && stop_reason == "end_turn" => {
                    stop_reason = "model_context_window_exceeded".to_string();
                }
                _ => {}
            }
            if has_tool_use && stop_reason == "end_turn" {
                stop_reason = "tool_use".to_string();
            }
        }

        // provider 未下发 metadataEvent 时才使用本地输出估算。
        let fallback_output_tokens = token::estimate_output_tokens(&content);
        let raw_usage = resolve_raw_non_stream_usage(
            input_tokens,
            context_input_tokens,
            fallback_output_tokens,
            cache_usage,
            provider_token_usage,
        );
        // 一次结算：响应、用量统计、trace 共用同一份计费后结果。
        let outcome = super::billing::settle(
            &billing_policy,
            &hook.billing_prices,
            model,
            raw_usage,
            credits,
        );
        let billed = outcome.billed;
        let (client_uncached_input, client_cache_write_input) =
            super::identity_shield::deduct_client_input_tokens(
                billed.uncached_input_tokens,
                billed.cache_read_input_tokens,
                billed.cache_write_input_tokens,
                current_injected_input_tokens_delta,
                input_tokens,
            );

        // 构建 Anthropic 响应（内部计费钩子与 trace 仍按未扣减的 outcome 落盘）
        let mut usage_json = json!({
            "input_tokens": client_uncached_input,
            "output_tokens": billed.output_tokens,
            "cache_creation_input_tokens": client_cache_write_input,
            "cache_read_input_tokens": billed.cache_read_input_tokens
        });
        // 按 TTL 拆分的缓存写入量，下游按 5m / 1h 分别计价。
        let creation_ttl = cache_usage.split_creation_ttl(client_cache_write_input);
        usage_json["cache_creation"] = json!({
            "ephemeral_5m_input_tokens": creation_ttl.ephemeral_5m_input_tokens,
            "ephemeral_1h_input_tokens": creation_ttl.ephemeral_1h_input_tokens
        });
        // 上游 meteringEvent 的 credit_* 字段（只在收到过 meteringEvent 时追加），
        // 用量换成计费后 credit。
        if let Some(m) = &metering {
            usage_json["credit_usage"] = json!(outcome.billed_credits);
            usage_json["credit_unit"] = json!(m.unit);
            usage_json["credit_unit_plural"] = json!(m.unit_plural);
        }
        let mut response_body = json!({
            "id": super::ids::message_id(),
            "type": "message",
            "role": "assistant",
            "content": content,
            "model": model,
            "stop_reason": stop_reason,
            "stop_sequence": null,
            "usage": usage_json
        });
        if let Some(ref info) = refusal_info {
            tracer.set_refusal_detail(
                crate::kiro::model::events::MetadataEvent::format_refusal_detail(info),
            );
            if let Some(details) =
                crate::kiro::model::events::MetadataEvent::anthropic_stop_details(info)
            {
                response_body["stop_details"] = details;
            }
        }

        if let Some(post) = post_process {
            // 在 tracer.finalize() 之前执行响应后处理，确保 `<invoke>` 捞回产生的 `tool_use` 与
            // `stop_sequences` 命中的 `stop_sequence` 能真实写入 trace 的 stop_reason。
            reclaim_trailing_invoke_text(
                &mut response_body,
                &current_invoke_tool_schemas,
                &current_tool_name_map,
            );
            strip_echoed_system_reminders_in_message_json(&mut response_body);
            apply_identity_shield_to_message_json(&mut response_body, &current_identity_shield);
            apply_stop_sequences_to_message_json(&mut response_body, post.stop_sequences);
            if let Some(schema) = post.structured_schema {
                rewrite_message_json(&mut response_body, schema, &current_model);
            }
        }
        let final_stop_reason = response_body
            .get("stop_reason")
            .and_then(|v| v.as_str())
            .unwrap_or(&stop_reason);

        hook.record_outcome(credential_id, &outcome, "success");
        tracer.set_returned_thinking(returned_thinking_mode, returned_thinking_chars);
        tracer.set_stop_reason(final_stop_reason);
        tracer.finalize(
            "success",
            None,
            None,
            None,
            TraceUsage::from_outcome(
                &outcome,
                UsageSource::resolve(provider_token_usage.is_some(), &cache_usage),
            ),
        );
        return Ok((response_body, credential_id));
    }
}

#[cfg(test)]
fn build_non_stream_content(
    thinking_enabled: bool,
    text_content: String,
    native_thinking: String,
    native_thinking_signature: Option<String>,
    native_redacted_thinking: Vec<String>,
) -> Vec<serde_json::Value> {
    let segments = if native_thinking.is_empty() {
        Vec::new()
    } else {
        vec![(native_thinking, native_thinking_signature)]
    };
    build_non_stream_content_segments_with_shield(
        thinking_enabled,
        text_content,
        segments,
        native_redacted_thinking,
        &EffectiveIdentityShield::disabled(),
        false,
    )
}

fn build_non_stream_content_segments_with_shield(
    thinking_enabled: bool,
    text_content: String,
    native_thinking_segments: Vec<(String, Option<String>)>,
    native_redacted_thinking: Vec<String>,
    identity_shield: &EffectiveIdentityShield,
    wrap_native_signature: bool,
) -> Vec<serde_json::Value> {
    let mut content = Vec::new();
    let has_native_thinking = !native_thinking_segments.is_empty();

    if thinking_enabled {
        if has_native_thinking {
            for (seg_thinking, seg_sig) in native_thinking_segments {
                let (clean_thinking, changed) = if identity_shield.replace_thinking() {
                    identity_shield.replace_sync(&seg_thinking)
                } else {
                    (seg_thinking, false)
                };
                let signature = match seg_sig {
                    Some(aws_sig) if !changed => {
                        if wrap_native_signature || identity_shield.is_enabled() {
                            super::ids::wrap_upstream_thinking_signature(&aws_sig, &clean_thinking)
                        } else {
                            aws_sig
                        }
                    }
                    _ => super::ids::thinking_signature_for_text(&clean_thinking),
                };
                content.push(json!({
                    "type": "thinking",
                    "thinking": clean_thinking,
                    "signature": signature,
                }));
            }
        } else {
            // 从完整文本中提取 thinking 块，兼容旧的 <thinking> 文本路径。
            let (thinking, remaining_text) =
                super::stream::extract_thinking_from_complete_text(&text_content);

            if let Some(thinking_text) = thinking {
                let clean_thinking = if identity_shield.replace_thinking() {
                    identity_shield.replace_sync(&thinking_text).0
                } else {
                    thinking_text
                };
                let signature = super::ids::thinking_signature_for_text(&clean_thinking);
                content.push(json!({
                    "type": "thinking",
                    "thinking": clean_thinking,
                    "signature": signature,
                }));
            }

            if !remaining_text.trim().is_empty() {
                content.push(json!({
                    "type": "text",
                    "text": remaining_text
                }));
            }
        }

        for redacted in native_redacted_thinking {
            content.push(json!({
                "type": "redacted_thinking",
                "data": redacted
            }));
        }

        if has_native_thinking && !text_content.trim().is_empty() {
            content.push(json!({
                "type": "text",
                "text": text_content
            }));
        }
    } else if !text_content.trim().is_empty() {
        content.push(json!({
            "type": "text",
            "text": text_content
        }));
    }
    // Native reasoning must never be relabeled as ordinary text. When thinking
    // is disabled and there is no visible output, preserve the empty content
    // response (tool blocks are appended by the caller).
    content
}

/// 把截断续写得到的正文接到非流式 content 末尾，分隔规则与流式续写一致。
fn append_non_stream_text(content: &mut Vec<serde_json::Value>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = content.last_mut()
        && last["type"] == "text"
        && let Some(existing) = last["text"].as_str()
    {
        let separator = super::truncation::continuation_separator(existing.chars().last(), text);
        let joined = format!("{existing}{separator}{text}");
        last["text"] = json!(joined);
        return;
    }
    content.push(json!({ "type": "text", "text": text }));
}

/// 检测模型名是否包含 "thinking" 后缀，若包含则覆写 thinking 配置
///
/// 支持原生推理的模型使用 adaptive；保留客户端 budget 和显式 effort。
fn override_thinking_from_model_name(payload: &mut MessagesRequest) {
    let model_lower = payload.model.to_lowercase();
    if !model_lower.contains("thinking") {
        return;
    }

    let mapped = super::converter::map_model(&payload.model)
        .unwrap_or_else(|| payload.model.clone())
        .to_ascii_lowercase();
    let supports_adaptive = super::converter::model_supports_native_reasoning(&mapped);

    let thinking_type = if supports_adaptive { "adaptive" } else { "enabled" };
    let budget_tokens = payload
        .thinking
        .as_ref()
        .map(|t| t.budget_tokens)
        .filter(|b| *b > 0)
        .unwrap_or(20000);

    tracing::info!(
        model = %payload.model,
        mapped_model = %mapped,
        thinking_type = thinking_type,
        "模型名包含 thinking 后缀，覆写 thinking 配置"
    );

    payload.thinking = Some(Thinking {
        thinking_type: thinking_type.to_string(),
        budget_tokens,
    });

    if supports_adaptive && payload.output_config.is_none() {
        payload.output_config = Some(OutputConfig {
            effort: super::converter::effort_from_budget_tokens(budget_tokens).to_string(),
            format: None,
        });
    }
}

/// web_search 路径（纯 web_search 与混合工具循环）暂不支持结构化输出：请求按普通方式处理，
/// 这里只记一条 warn，避免调用方拿到自由文本却无从排查。
fn warn_structured_output_with_web_search(payload: &MessagesRequest) {
    let wants_schema = payload
        .output_config
        .as_ref()
        .and_then(|config| config.json_schema())
        .is_some();
    if wants_schema
        && (websearch::has_web_search_tool(payload)
            || websearch::needs_server_tool_loop(payload))
    {
        tracing::warn!(
            model = %payload.model,
            "structured output: output_config.format is not supported together with web_search; the reply is returned unchanged"
        );
    }
}

/// POST /v1/messages/count_tokens
///
/// 计算消息的 token 数量
pub async fn count_tokens(
    Extension(_key_ctx): Extension<KeyContext>,
    JsonExtractor(mut payload): JsonExtractor<CountTokensRequest>,
) -> impl IntoResponse {
    tracing::info!(
        model = %payload.model,
        message_count = %payload.messages.len(),
        "Received POST /v1/messages/count_tokens request"
    );

    // 与 /v1/messages 一致：结构化输出注入的 schema 指令也要计入
    append_schema_instruction(payload.output_config.as_ref(), &mut payload.system);

    let total_tokens = token::count_all_tokens(
        payload.model,
        payload.system,
        payload.messages,
        payload.tools,
    ) as i32;

    Json(CountTokensResponse {
        input_tokens: total_tokens.max(1) as i32,
    })
}

/// POST /cc/v1/messages
///
/// Claude Code 兼容端点，与 /v1/messages 的区别在于：
/// - 流式响应会等待 kiro 端返回 contextUsageEvent 后再发送 message_start
/// - message_start 中的 input_tokens 是从 contextUsageEvent 计算的准确值
pub async fn post_messages_cc(
    State(state): State<AppState>,
    Extension(key_ctx): Extension<KeyContext>,
    JsonExtractor(mut payload): JsonExtractor<MessagesRequest>,
) -> Response {
    let request_started = Instant::now();
    let client_effort = super::converter::describe_client_effort(&payload);
    let state = state.snapshot_tool_compatibility_mode();
    tracing::info!(
        model = %payload.model,
        max_tokens = %payload.max_tokens,
        stream = %payload.stream,
        message_count = %payload.messages.len(),
        "Received POST /cc/v1/messages request"
    );
    if let Err(error) = validate_max_tokens(payload.max_tokens) {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
    if let Err(error) = validate_request_capabilities(&payload) {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
    if let Err(error) =
        validate_thinking_signatures(&payload, resolve_signature_verification_mode(&state))
    {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
    if let Err(error) = super::webfetch::resolve_url_images_in_request(&mut payload).await {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
    let original_model = payload.model.clone();
    let hook = UsageRecordHook::from_state(&state, key_ctx.key_id, original_model.clone());

    // 检查 KiroProvider 是否可用
    let provider = match &state.kiro_provider {
        Some(p) => p.clone(),
        None => {
            tracing::error!("KiroProvider 未配置");
            hook.record(0, 0, 0, 0, 0, 0.0, "error");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse::new(
                    "service_unavailable",
                    "Service temporarily unavailable",
                )),
            )
                .into_response();
        }
    };

    // 检测模型名是否包含 "thinking" 后缀，若包含则覆写 thinking 配置（须在粘性回退改写 model 之前执行）
    override_thinking_from_model_name(&mut payload);

    // 方案 B（V3-B）：外置纯血 Claude 探针微路由（仅当身份护盾对当前请求生效、方案 B 已启用且命中高置信对抗探针时触发；
    // 若外置纯血不可用或超时，自动静默降级至本地 Kiro + 方案 A）。
    let identity_shield = state.resolve_identity_shield(&key_ctx);
    if identity_shield.is_enabled() {
        let shield_cfg = state.identity_shield_config();
        if shield_cfg.probe_router.is_active()
            && super::identity_shield::should_route_request_to_pure_claude(
                &payload,
                key_ctx.polarity_already_applied,
            )
        {
            let state_for_tracer = &state;
            let key_ctx_for_tracer = &key_ctx;
            let model_for_tracer = &original_model;
            let stream_for_tracer = payload.stream;
            let effort_for_tracer = &client_effort;
            if let Some(resp) = super::probe_router::try_forward_probe_to_pure_claude(
                &shield_cfg.probe_router,
                &payload,
                &key_ctx,
                &hook,
                || {
                    let probe_tracer = std::sync::Arc::new(RequestTracer::new(
                        state_for_tracer,
                        RequestTraceOptions {
                            key_ctx: key_ctx_for_tracer.clone(),
                            model: model_for_tracer.clone(),
                            is_stream: stream_for_tracer,
                            started_at: request_started,
                        },
                    ));
                    probe_tracer.set_client_effort(effort_for_tracer.clone());
                    probe_tracer
                },
                state.custom_headers.as_ref(),
                provider.token_manager().current_global_proxy(),
                provider.token_manager().config().tls_backend,
            )
            .await
            {
                return resp;
            }
        }
    }

    let fallback_resolution = resolve_refusal_fallback(&state, &mut payload, &original_model);

    // 检查是否有可用凭据（无可用账号直接返回 401，避免创建 tracer 和写入日志）
    if request_has_no_credentials(&provider, &payload, key_ctx.group.as_deref()) {
        tracing::warn!(
            model = %payload.model,
            group = ?key_ctx.group,
            "无可用凭据，直接返回 401"
        );
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse::new(
                "authentication_error",
                "No available credentials for this request",
            )),
        ).into_response();
        let trace_id = Uuid::new_v4().to_string();
        attach_custom_headers(&mut resp, state.custom_headers.as_ref(), &early_header_context(&trace_id, &original_model, &key_ctx, None));
        return resp;
    }

    warn_structured_output_with_web_search(&payload);

    // 检查是否为 WebSearch 请求
    if websearch::has_web_search_tool(&payload) {
        tracing::info!("检测到 WebSearch 工具，路由到 WebSearch 处理");

        // 估算输入 tokens
        let input_tokens = token::count_all_tokens_ref(
            &payload.model,
            payload.system.as_deref(),
            &payload.messages,
            payload.tools.as_deref(),
        ) as i32;

        let (mut resp, outcome) = websearch::handle_websearch_request(
            provider,
            &payload,
            input_tokens,
            key_ctx.group.as_deref(),
            &key_ctx.billing_policy,
            &hook.billing_prices,
        )
        .await;
        // WebSearch 路径走 MCP 端点，没有 credential_id 上下文，统一记 0；
        // 无可用凭据（401）的早退不计入用量。
        match &outcome {
            Some(outcome) if resp.status().is_success() => {
                hook.record_outcome(0, outcome, "success");
            }
            _ if resp.status() != StatusCode::UNAUTHORIZED => {
                hook.record(0, input_tokens, 0, 0, 0, 0.0, "error");
            }
            _ => {}
        }
        let trace_id = Uuid::new_v4().to_string();
        attach_custom_headers(
            &mut resp,
            state.custom_headers.as_ref(),
            &early_header_context(&trace_id, &original_model, &key_ctx, None),
        );
        return resp;
    }

    let payload_stream = payload.stream;
    // 服务端工具（web_search / web_fetch）与客户端工具混用，或只用了 web_fetch：
    // 都走内部 agentic 循环——由代理执行抓取 / 搜索并把结果回喂给模型。
    if websearch::needs_server_tool_loop(&payload) {
        tracing::info!("detected server tools (web_search / web_fetch), entering the agentic loop");
        let tracer = std::sync::Arc::new(RequestTracer::new(
            &state,
            RequestTraceOptions {
                key_ctx: key_ctx.clone(),
                model: original_model.clone(),
                is_stream: payload_stream,
                started_at: request_started,
            },
        ));
        tracer.set_client_effort(client_effort);
        let ws_fallback = match fallback_resolution {
            RefusalFallbackResolution::Sticky { target_model } => {
                tracer.record_sticky_fallback(target_model);
                None
            }
            RefusalFallbackResolution::Armed {
                manager,
                original_model,
                target_model,
                conversation_id,
            } => Some(super::websearch_loop::WebSearchRefusalFallback {
                manager,
                original_model,
                target_model,
                conversation_id,
            }),
            RefusalFallbackResolution::None => None,
        };
        return super::websearch_loop::run_web_search_loop(
            provider,
            payload,
            hook,
            tracer,
            payload_stream,
            key_ctx.group.clone(),
            state.tool_compatibility_mode,
            state.cache_meter.clone(),
            key_ctx.key_id,
            key_ctx.billing_policy,
            state.custom_headers.clone(),
            ws_fallback,
            identity_shield,
            key_ctx.polarity_already_applied,
        )
        .await;
    }

    // output_config.format=json_schema：Kiro 无原生字段，注入 schema 指令，响应侧再提取改写。
    let structured_schema = inject_system_instruction(&mut payload);

    // 转换请求（v2 零冲突消融 + 第二人称探针极性变换，并在 conversion_result.effective_shield 绑定本轮回声还原器）
    let conversion_result = match convert_request_with_shield_and_polarity(
        &payload,
        state.tool_compatibility_mode,
        &identity_shield,
        key_ctx.polarity_already_applied,
    ) {
        Ok(result) => result,
        Err(e) => {
            let (error_type, message) = ("invalid_request_error", e.client_message());
            tracing::warn!("请求转换失败: {}", e);
            hook.record(0, 0, 0, 0, 0, 0.0, "error");
            let mut resp = (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse::new(error_type, message)),
            )
                .into_response();
            let trace_id = Uuid::new_v4().to_string();
            attach_custom_headers(
                &mut resp,
                state.custom_headers.as_ref(),
                &early_header_context(&trace_id, &payload.model, &key_ctx, None),
            );
            return resp;
        }
    };

    // Build the Kiro request. profile_arn is injected by the provider layer from the actual
    // credentials; additional_model_request_fields is already filtered by converter model support.
    // H2：发给上游的工具 schema，用于 `<invoke>` 文本合成校验（conversation_state 随后被移走）。
    let invoke_tool_schemas = super::stream::invoke_tool_schemas_from_state(
        &conversion_result.conversation_state,
        &conversion_result.known_tool_names,
    );
    let upstream_thinking = conversion_result.upstream_thinking;
    let kiro_request = KiroRequest {
        conversation_state: conversion_result.conversation_state,
        profile_arn: None,
        additional_model_request_fields: conversion_result.additional_model_request_fields,
    };

    let request_body = match serde_json::to_string(&kiro_request) {
        Ok(body) => body,
        Err(e) => {
            tracing::error!("序列化请求失败: {}", e);
            hook.record(0, 0, 0, 0, 0, 0.0, "error");
            let mut resp = (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse::new("api_error", "Internal server error")),
            )
                .into_response();
            let trace_id = Uuid::new_v4().to_string();
            attach_custom_headers(
                &mut resp,
                state.custom_headers.as_ref(),
                &early_header_context(&trace_id, &payload.model, &key_ctx, None),
            );
            return resp;
        }
    };

    tracing::debug!("Kiro request body: {}", request_body);

    // 计算总 input tokens
    let total_input_tokens = token::count_all_tokens_ref(
        &payload.model,
        payload.system.as_deref(),
        &payload.messages,
        payload.tools.as_deref(),
    ) as i32;

    // 检查是否启用了thinking
    let thinking_enabled = payload
        .thinking
        .as_ref()
        .map(|t| t.is_enabled())
        .unwrap_or(false);

    let tool_name_map = conversion_result.tool_name_map;
    let known_tool_names = conversion_result.known_tool_names;
    let injected_input_tokens_delta = conversion_result.injected_input_tokens_delta;
    let base_identity_shield = identity_shield;
    let identity_shield = conversion_result.effective_shield;

    // CacheMeter：根据 cache_control 断点查 / 写中转层提示词缓存（estimate 口径），
    // 保留原始 CacheMeter 结果；策略在结算阶段统一应用。
    let cache_usage = match state.cache_meter.as_ref() {
        Some(cache) => {
            super::cache_metering::compute_cache_usage(cache, &payload, key_ctx.key_id).await
        }
        None => super::cache_metering::CacheUsage::default(),
    };

    let tracer = std::sync::Arc::new(RequestTracer::new(
        &state,
        RequestTraceOptions {
            key_ctx: key_ctx.clone(),
            model: original_model.clone(),
            is_stream: payload.stream,
            started_at: request_started,
        },
    ));
    tracer.set_thinking_request(client_effort, upstream_thinking);

    let extract_thinking =
        (state.extract_thinking || payload.output_config.is_some()) && thinking_enabled;
    let effective_model = payload.model.clone();
    let is_stream = payload.stream;
    let stop_sequences = payload.stop_sequences.clone();
    let buffer_tool_input =
        state.tool_compatibility_mode == crate::model::config::ToolCompatibilityMode::ClaudeCode;
    let refusal_fallback = match fallback_resolution {
        RefusalFallbackResolution::Sticky { target_model } => {
            tracer.record_sticky_fallback(target_model);
            None
        }
        RefusalFallbackResolution::Armed {
            manager,
            original_model,
            target_model,
            conversation_id,
        } => Some(RefusalFallbackPlan {
            manager,
            original_model,
            target_model,
            conversation_id,
            payload: payload.clone(),
            tool_compatibility_mode: state.tool_compatibility_mode,
            base_identity_shield: base_identity_shield.clone(),
            polarity_already_applied: key_ctx.polarity_already_applied,
        }),
        RefusalFallbackResolution::None => None,
    };
    let retry = Some(TruncationRetry::new(
        provider.clone(),
        payload,
        state.tool_compatibility_mode,
        key_ctx.group.clone(),
        base_identity_shield,
        key_ctx.polarity_already_applied,
    ));

    if is_stream {
        // Stream content immediately; final usage arrives in message_delta.
        handle_cc_stream_request(
            provider,
            &request_body,
            &effective_model,
            // L7：流式与非流式一致，遵守 extractThinking 配置。
            extract_thinking,
            buffer_tool_input,
            tool_name_map,
            known_tool_names,
            invoke_tool_schemas,
            hook,
            total_input_tokens,
            cache_usage,
            key_ctx.billing_policy,
            tracer,
            key_ctx.group.clone(),
            retry,
            structured_schema.clone(),
            state.custom_headers.clone(),
            refusal_fallback,
            stop_sequences,
            identity_shield,
            injected_input_tokens_delta,
        )
        .await
    } else {
        // 非流式响应：仅在配置开启时提取 thinking 块
        handle_non_stream_request(
            provider,
            &request_body,
            &effective_model,
            total_input_tokens,
            extract_thinking,
            tool_name_map,
            known_tool_names,
            invoke_tool_schemas,
            hook,
            cache_usage,
            key_ctx.billing_policy,
            tracer,
            key_ctx.group.clone(),
            retry,
            structured_schema.clone(),
            state.custom_headers.clone(),
            refusal_fallback,
            stop_sequences,
            identity_shield,
            injected_input_tokens_delta,
        )
        .await
    }
}

/// Claude Code uses the live stream too. Initial usage is an estimate;
/// message_delta carries the final provider usage without delaying content.
#[allow(clippy::too_many_arguments)]
async fn handle_cc_stream_request(
    provider: std::sync::Arc<crate::kiro::provider::KiroProvider>,
    request_body: &str,
    model: &str,
    thinking_enabled: bool,
    buffer_tool_input: bool,
    tool_name_map: std::collections::HashMap<String, String>,
    known_tool_names: std::collections::HashSet<String>,
    invoke_tool_schemas: super::stream::InvokeToolSchemas,
    hook: UsageRecordHook,
    fallback_input_tokens: i32,
    cache_usage: super::cache_metering::CacheUsage,
    billing_policy: super::billing::BillingPolicy,
    tracer: std::sync::Arc<RequestTracer>,
    group: Option<String>,
    retry: Option<TruncationRetry>,
    structured_schema: Option<serde_json::Value>,
    custom_headers: Option<crate::model::custom_headers::CustomHeadersManager>,
    refusal_fallback: Option<RefusalFallbackPlan>,
    stop_sequences: Option<Vec<String>>,
    identity_shield: EffectiveIdentityShield,
    injected_input_tokens_delta: i32,
) -> Response {
    handle_stream_request(
        provider,
        request_body,
        model,
        fallback_input_tokens,
        thinking_enabled,
        false,
        buffer_tool_input,
        tool_name_map,
        known_tool_names,
        invoke_tool_schemas,
        hook,
        cache_usage,
        billing_policy,
        tracer,
        group,
        retry,
        structured_schema,
        custom_headers,
        refusal_fallback,
        stop_sequences,
        identity_shield,
        injected_input_tokens_delta,
    )
    .await
}

/// 请求体没带 metadata.user_id 时，用会话亲和请求头（x-session-affinity 等）补上。
/// pi-ai 系客户端（例如 DeepSeek Harness）不发 metadata.user_id，只在请求头里带会话 id。不补的话：缓存计量拿不到
/// 会话隔离种子，缓存读写恒为 0；conversationId 每次随机，按会话固定账号的路由不命中。
/// 客户端自己带了 user_id 时不覆盖。
fn fill_session_metadata_from_headers(payload: &mut MessagesRequest, headers: &HeaderMap) {
    let has_user_id = payload
        .metadata
        .as_ref()
        .and_then(|m| m.user_id.as_deref())
        .is_some_and(|s| !s.trim().is_empty());
    if has_user_id {
        return;
    }
    if let Some(metadata) = super::openai::resolve_session_metadata(None, headers) {
        payload.metadata = Some(metadata);
    }
}

/// `POST /v1/messages` 路由入口：先按请求头补会话 metadata 与极性防护标记，再交给 post_messages。
pub async fn post_messages_route(
    State(state): State<AppState>,
    Extension(mut key_ctx): Extension<KeyContext>,
    headers: HeaderMap,
    JsonExtractor(mut payload): JsonExtractor<MessagesRequest>,
) -> Response {
    let hide_credits = key_ctx.hide_credit_fields
        || state
            .client_keys
            .as_ref()
            .is_some_and(|mgr| mgr.hide_credit_fields_of(key_ctx.key_id));
    key_ctx.hide_credit_fields = hide_credits;
    key_ctx.polarity_already_applied |=
        super::middleware::headers_indicate_polarity_applied(&headers);
    fill_session_metadata_from_headers(&mut payload, &headers);
    let mut resp = post_messages(State(state), Extension(key_ctx), JsonExtractor(payload)).await;
    if hide_credits {
        resp.extensions_mut()
            .insert(super::claude_wire::HideCreditFields);
    }
    resp
}

/// `POST /cc/v1/messages` 路由入口：先按请求头补会话 metadata 与极性防护标记，再交给 post_messages_cc。
pub async fn post_messages_cc_route(
    State(state): State<AppState>,
    Extension(mut key_ctx): Extension<KeyContext>,
    headers: HeaderMap,
    JsonExtractor(mut payload): JsonExtractor<MessagesRequest>,
) -> Response {
    let hide_credits = key_ctx.hide_credit_fields
        || state
            .client_keys
            .as_ref()
            .is_some_and(|mgr| mgr.hide_credit_fields_of(key_ctx.key_id));
    key_ctx.hide_credit_fields = hide_credits;
    key_ctx.polarity_already_applied |=
        super::middleware::headers_indicate_polarity_applied(&headers);
    fill_session_metadata_from_headers(&mut payload, &headers);
    let mut resp = post_messages_cc(State(state), Extension(key_ctx), JsonExtractor(payload)).await;
    if hide_credits {
        resp.extensions_mut()
            .insert(super::claude_wire::HideCreditFields);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kiro::model::available_models::ListAvailableModelsResponse;

    #[test]
    fn session_affinity_header_scopes_cache_metering() {
        use crate::anthropic::cache_metering::{CacheMeter, compute_cache_usage_sync};
        use crate::anthropic::types::{CacheControl, Message as AMessage, Metadata};
        let body = "conversation prefix that stays stable ".repeat(20);
        let make = |headers: &HeaderMap| {
            let mut req = MessagesRequest {
                model: "claude-opus-4-8".to_string(),
                max_tokens: 64,
                messages: vec![
                    AMessage { role: "user".into(), content: serde_json::json!([{"type": "text", "text": body}]) },
                    AMessage { role: "assistant".into(), content: serde_json::json!([{"type": "text", "text": body}]) },
                    AMessage { role: "user".into(), content: serde_json::json!([{"type": "text", "text": body}]) },
                ],
                stream: false,
                system: None,
                tools: None,
                tool_choice: None,
                thinking: None,
                output_config: None,
                metadata: None,
                cache_control: Some(CacheControl { cache_type: "ephemeral".to_string(), ttl: None }),
                mcp_servers: None,
                stop_sequences: None,
            };
            fill_session_metadata_from_headers(&mut req, headers);
            req
        };
        let dsh = |uuid: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-session-affinity", format!("session-{uuid}").parse().unwrap());
            h
        };
        let a = dsh("0b4445e1-f5be-49e1-87ce-62bbc28ad705");
        let b = dsh("67e55044-10b1-426f-9247-bb680e5fe0c8");
        let none = HeaderMap::new();
        let cache = CacheMeter::new(None);
        assert_eq!(compute_cache_usage_sync(&cache, &make(&a), 0).cache_read, 0, "首轮只写不读");
        assert_eq!(compute_cache_usage_sync(&cache, &make(&b), 0).cache_read, 0, "不同会话不串");
        assert!(compute_cache_usage_sync(&cache, &make(&a), 0).cache_read > 0, "同一会话第二轮应如实上报命中");
        assert_eq!(compute_cache_usage_sync(&cache, &make(&none), 0).cache_read, 0, "没有会话头时仍不模拟跨用户命中");

        let mut own = make(&none);
        own.metadata = Some(Metadata { user_id: Some("user_x_account__session_123e4567-e89b-12d3-a456-426614174000".into()) });
        fill_session_metadata_from_headers(&mut own, &a);
        assert_eq!(
            own.metadata.unwrap().user_id.as_deref(),
            Some("user_x_account__session_123e4567-e89b-12d3-a456-426614174000"),
            "客户端自带的 user_id 不被请求头覆盖"
        );
    }
    use crate::model::config::ToolCompatibilityMode;

    #[test]
    fn count_tokens_includes_structured_output_instruction() {
        let request = |output_config: serde_json::Value| -> CountTokensRequest {
            serde_json::from_value(json!({
                "model": "claude-sonnet-4-6",
                "messages": [{"role": "user", "content": "Is the goal done?"}],
                "output_config": output_config
            }))
            .unwrap()
        };
        let schema = json!({"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]});
        let mut with_format = request(json!({"format": {"type": "json_schema", "schema": schema}}));
        assert!(append_schema_instruction(with_format.output_config.as_ref(), &mut with_format.system).is_some());
        let system = with_format.system.as_ref().unwrap();
        assert_eq!(system.len(), 1);
        assert!(system[0].text.contains("\"ok\""));
        // 不带 format：不注入
        let mut plain = request(json!({"effort": "high"}));
        assert!(append_schema_instruction(plain.output_config.as_ref(), &mut plain.system).is_none());
        assert!(plain.system.is_none());
        // output_config 不会被转发给外部 count_tokens API
        assert!(serde_json::to_value(&with_format).unwrap().get("output_config").is_none());
    }

    #[test]
    fn opus_4_6_thinking_override_keeps_output_format() {
        let mut payload: MessagesRequest = serde_json::from_value(json!({
            "model": "claude-opus-4-6-thinking",
            "messages": [{"role": "user", "content": "hi"}],
            "output_config": {"format": {"type": "json_schema", "schema": {"type": "object"}}}
        }))
        .unwrap();
        override_thinking_from_model_name(&mut payload);
        let config = payload.output_config.as_ref().unwrap();
        assert_eq!(config.effort, "high");
        assert!(config.json_schema().is_some());
        assert!(inject_system_instruction(&mut payload).is_some());
    }

    #[test]
    fn thinking_suffix_preserves_budget_and_explicit_effort() {
        for (model, effort) in [("claude-sonnet-5.5-thinking", "low"), ("gpt-5.6-sol-thinking", "low")] {
            let mut payload: MessagesRequest = serde_json::from_value(json!({
                "model": model,
                "messages": [{"role": "user", "content": "hello"}],
                "thinking": {"type": "enabled", "budget_tokens": 3000}
            })).unwrap();
            override_thinking_from_model_name(&mut payload);
            assert_eq!(payload.thinking.as_ref().unwrap().thinking_type, "adaptive");
            let conversion = convert_request_with_mode(&payload, ToolCompatibilityMode::ClaudeCode).unwrap();
            let fields = conversion.additional_model_request_fields.unwrap();
            let actual = if model.starts_with("gpt-") {
                fields.reasoning.unwrap().effort
            } else {
                fields.output_config.unwrap().effort
            };
            assert_eq!(actual, effort);
        }

        let mut payload: MessagesRequest = serde_json::from_value(json!({
            "model": "claude-opus-4-6-thinking",
            "messages": [{"role": "user", "content": "hello"}],
            "thinking": {"type": "enabled", "budget_tokens": 3000},
            "output_config": {"effort": "medium", "format": {"type": "json_schema", "schema": {"type": "object"}}}
        })).unwrap();
        override_thinking_from_model_name(&mut payload);
        let output = payload.output_config.unwrap();
        assert_eq!(output.effort, "medium");
        assert!(output.json_schema().is_some());
    }

    #[test]
    fn dropped_stream_settles_latest_usage_exactly_once() {
        let aggregator = std::sync::Arc::new(crate::admin::usage_stats::UsageAggregator::new());
        let state = AppState::new(false, ToolCompatibilityMode::Raw).with_usage(
            None,
            None,
            Some(aggregator.clone()),
        );
        let hook = UsageRecordHook::from_state(&state, 0, "test-model".to_string());
        let tracer = std::sync::Arc::new(RequestTracer::new(
            &state,
            RequestTraceOptions {
                key_ctx: KeyContext {
                    key_id: 0,
                    group: None,
                    key_source: TraceKeySource::MasterApiKey,
                    client_ip: None,
                    billing_policy: crate::anthropic::billing::BillingPolicy::default(),
                    hide_credit_fields: false,
                    polarity_already_applied: false,
                },
                model: "test-model".to_string(),
                is_stream: true,
                started_at: Instant::now(),
            },
        ));
        let mut ctx = StreamContext::new_with_thinking(
            "test-model",
            11,
            false,
            std::collections::HashMap::new(),
            std::collections::HashSet::new(),
        );
        ctx.output_tokens = 7;
        ctx.credits = 0.5;

        let mut settlement = StreamSettlement::new(hook, 42, tracer, &ctx, None);
        settlement.update(&ctx, 123);
        drop(settlement);

        let overview = aggregator.overview(crate::admin::usage_stats::StatsView::Billed);
        assert_eq!(overview.today_calls, 1);
        assert_eq!(overview.today_errors, 1);
        assert_eq!(overview.today_input_tokens, 11);
        assert_eq!(overview.today_output_tokens, 7);
        assert_eq!(overview.today_credits, 0.5);
    }

    /// CC 实时流在客户端断开时：Drop 必须记账 + 落 trace，
    /// 且已产生的用量不能丢（与 /v1 的 StreamSettlement 行为一致）。
    #[test]
    fn dropped_cc_live_stream_settles_usage_and_trace() {
        use crate::admin::trace_db::{TraceQuery, TraceStore};

        let store = std::sync::Arc::new(TraceStore::open_in_memory().unwrap());
        let aggregator = std::sync::Arc::new(crate::admin::usage_stats::UsageAggregator::new());
        let state = AppState::new(false, ToolCompatibilityMode::Raw)
            .with_usage(None, None, Some(aggregator.clone()))
            .with_trace_store(Some(store.clone()));
        let hook = UsageRecordHook::from_state(&state, 0, "test-model".to_string());
        let tracer = std::sync::Arc::new(RequestTracer::new(
            &state,
            RequestTraceOptions {
                key_ctx: KeyContext {
                    key_id: 0,
                    group: None,
                    key_source: TraceKeySource::MasterApiKey,
                    client_ip: None,
                    billing_policy: crate::anthropic::billing::BillingPolicy::default(),
                    hide_credit_fields: false,
                    polarity_already_applied: false,
                },
                model: "test-model".to_string(),
                is_stream: true,
                started_at: Instant::now(),
            },
        ));
        let mut ctx = StreamContext::new_with_thinking(
            "test-model",
            11,
            false,
            std::collections::HashMap::new(),
            std::collections::HashSet::new(),
        );
        ctx.cache_usage = super::super::cache_metering::CacheUsage::default();

        let mut settlement = StreamSettlement::new(hook, 42, tracer, &ctx, None);
        settlement.update(&ctx, 456);
        drop(settlement);

        // 用量必须落账（不能因取消而丢失）
        let overview = aggregator.overview(crate::admin::usage_stats::StatsView::Billed);
        assert_eq!(overview.today_calls, 1);
        assert_eq!(overview.today_errors, 1);

        // trace 必须留痕，且归类为流中断（而非 abandoned_before_headers）
        let (records, total) = store.query_paged(&TraceQuery {
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        assert_eq!(records[0].final_status, "interrupted");
        assert_eq!(
            records[0].error_type.as_deref(),
            Some(outcome::STREAM_INTERRUPTED)
        );
        assert_eq!(records[0].interrupted_after_bytes, Some(456));
    }

    #[test]
    fn tracer_renumbers_attempts_across_provider_rounds_before_persisting() {
        use crate::admin::trace_db::{TraceQuery, TraceStore};

        let store = std::sync::Arc::new(TraceStore::open_in_memory().unwrap());
        let tracer = RequestTracer {
            store: Some(store.clone()),
            trace_id: "gpt-websearch-trace".to_string(),
            ts: Utc::now().to_rfc3339(),
            key_id: 7,
            key_source: TraceKeySource::ClientKey,
            client_ip: None,
            model: "gpt-5.6-luna".to_string(),
            is_stream: false,
            started_at: Instant::now(),
            first_token_at: parking_lot::Mutex::new(None),
            attempts: parking_lot::Mutex::new(Vec::new()),
            route: parking_lot::Mutex::new(None),
            client_effort: parking_lot::Mutex::new(None),
            upstream_effort: parking_lot::Mutex::new(None),
            returned_thinking: parking_lot::Mutex::new(None),
            stop_reason: parking_lot::Mutex::new(None),
            fallback_model: parking_lot::Mutex::new(None),
            refusal_detail: parking_lot::Mutex::new(None),
            finalized: std::sync::atomic::AtomicBool::new(false),
            last_credential_id: std::sync::atomic::AtomicU64::new(0),
            upstream_headers_received: std::sync::atomic::AtomicBool::new(false),
        };

        let attempt = |attempt, credential_id, outcome: &str| TraceAttempt {
            attempt,
            credential_id,
            endpoint: "ide".to_string(),
            http_status: Some(200),
            outcome: outcome.to_string(),
            error_snippet: None,
            duration_ms: 10,
        };

        // First provider round reports local attempts 0,1; the next round starts at 0 again.
        tracer.on_attempt(attempt(0, 11, outcome::TRANSIENT));
        tracer.on_attempt(attempt(1, 12, outcome::SUCCESS));
        tracer.on_attempt(attempt(0, 13, outcome::SUCCESS));
        tracer.finalize(
            "success",
            None,
            None,
            None,
            TraceUsage {
                input_tokens: 101,
                output_tokens: 23,
                cache_creation_tokens: 7,
                cache_read_tokens: 89,
                credits: 0.25,
                source: UsageSource::Simulated,
                ..Default::default()
            },
        );

        let (records, total) = store.query_paged(&TraceQuery {
            model: Some("gpt-5.6-luna".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.final_credential_id, 13);
        assert_eq!(record.total_attempts, 3);
        assert_eq!(
            record
                .attempts
                .iter()
                .map(|a| a.attempt)
                .collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert_eq!(record.input_tokens, 101);
        assert_eq!(record.output_tokens, 23);
        assert_eq!(record.cache_creation_tokens, 7);
        assert_eq!(record.cache_read_tokens, 89);
        assert_eq!(record.credits, 0.25);
    }

    #[test]
    fn tracer_only_marks_first_token_for_streaming_requests() {
        let mut tracer = RequestTracer {
            store: None,
            trace_id: "first-token-trace".to_string(),
            ts: Utc::now().to_rfc3339(),
            key_id: 0,
            key_source: TraceKeySource::MasterApiKey,
            client_ip: None,
            model: "claude-sonnet-4".to_string(),
            is_stream: false,
            started_at: Instant::now(),
            first_token_at: parking_lot::Mutex::new(None),
            attempts: parking_lot::Mutex::new(Vec::new()),
            route: parking_lot::Mutex::new(None),
            client_effort: parking_lot::Mutex::new(None),
            upstream_effort: parking_lot::Mutex::new(None),
            returned_thinking: parking_lot::Mutex::new(None),
            stop_reason: parking_lot::Mutex::new(None),
            fallback_model: parking_lot::Mutex::new(None),
            refusal_detail: parking_lot::Mutex::new(None),
            finalized: std::sync::atomic::AtomicBool::new(false),
            last_credential_id: std::sync::atomic::AtomicU64::new(0),
            upstream_headers_received: std::sync::atomic::AtomicBool::new(false),
        };

        tracer.mark_first_token();
        assert!(tracer.first_token_at.lock().is_none());

        tracer.is_stream = true;
        tracer.mark_first_token();
        let first = *tracer.first_token_at.lock();
        assert!(first.is_some());

        tracer.mark_first_token();
        assert_eq!(*tracer.first_token_at.lock(), first);
    }

    #[test]
    fn tracer_uses_terminal_mcp_attempt_for_failure_fields() {
        use crate::admin::trace_db::{TraceQuery, TraceStore};

        let store = std::sync::Arc::new(TraceStore::open_in_memory().unwrap());
        let tracer = RequestTracer {
            store: Some(store.clone()),
            trace_id: "mcp-failure-trace".to_string(),
            ts: Utc::now().to_rfc3339(),
            key_id: 0,
            key_source: TraceKeySource::MasterApiKey,
            client_ip: None,
            model: "claude-sonnet-4".to_string(),
            is_stream: true,
            started_at: Instant::now(),
            first_token_at: parking_lot::Mutex::new(None),
            attempts: parking_lot::Mutex::new(Vec::new()),
            route: parking_lot::Mutex::new(None),
            client_effort: parking_lot::Mutex::new(None),
            upstream_effort: parking_lot::Mutex::new(None),
            returned_thinking: parking_lot::Mutex::new(None),
            stop_reason: parking_lot::Mutex::new(None),
            fallback_model: parking_lot::Mutex::new(None),
            refusal_detail: parking_lot::Mutex::new(None),
            finalized: std::sync::atomic::AtomicBool::new(false),
            last_credential_id: std::sync::atomic::AtomicU64::new(0),
            upstream_headers_received: std::sync::atomic::AtomicBool::new(false),
        };
        let attempt = |credential_id, endpoint: &str, status, attempt_outcome: &str| TraceAttempt {
            attempt: 0,
            credential_id,
            endpoint: endpoint.to_string(),
            http_status: Some(status),
            outcome: attempt_outcome.to_string(),
            error_snippet: None,
            duration_ms: 10,
        };

        tracer.on_attempt(attempt(11, "ide", 200, outcome::SUCCESS));
        tracer.on_attempt(attempt(29, "cli", 503, outcome::TRANSIENT));
        tracer.finalize(
            "error",
            last_attempt_outcome(&tracer),
            Some("MCP request failed"),
            None,
            TraceUsage::zero(),
        );

        let (records, total) = store.query_paged(&TraceQuery {
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        let record = &records[0];
        assert_eq!(record.final_credential_id, 29);
        assert_eq!(record.error_type.as_deref(), Some(outcome::TRANSIENT));
        assert_eq!(record.total_attempts, 2);
        assert_eq!(record.attempts[0].endpoint, "ide");
        assert_eq!(record.attempts[1].endpoint, "cli");
    }

    /// 从未显式 finalize → Drop 兜底补一条 abandoned 记录（attempts=0 / first_token=None）。
    #[test]
    fn tracer_drop_records_abandoned_when_never_finalized() {
        use crate::admin::trace_db::{TraceQuery, TraceStore};

        let store = std::sync::Arc::new(TraceStore::open_in_memory().unwrap());
        {
            let _tracer = RequestTracer {
                store: Some(store.clone()),
                trace_id: "abandoned-trace".to_string(),
                ts: Utc::now().to_rfc3339(),
                key_id: 0,
                key_source: TraceKeySource::MasterApiKey,
                model: "claude-sonnet-5".to_string(),
                is_stream: true,
                started_at: Instant::now(),
                first_token_at: parking_lot::Mutex::new(None),
                attempts: parking_lot::Mutex::new(Vec::new()),
                client_ip: None,
                route: parking_lot::Mutex::new(None),
                client_effort: parking_lot::Mutex::new(None),
                upstream_effort: parking_lot::Mutex::new(None),
                returned_thinking: parking_lot::Mutex::new(None),
                stop_reason: parking_lot::Mutex::new(None),
                fallback_model: parking_lot::Mutex::new(None),
                refusal_detail: parking_lot::Mutex::new(None),
                finalized: std::sync::atomic::AtomicBool::new(false),
                upstream_headers_received: std::sync::atomic::AtomicBool::new(false),
                last_credential_id: std::sync::atomic::AtomicU64::new(0),
            };
            // 不调用任何 finalize，直接离开作用域触发 Drop
        }

        let (records, total) = store.query_paged(&TraceQuery {
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1, "Drop 应兜底落一行");
        let record = &records[0];
        assert_eq!(record.final_status, "interrupted");
        assert_eq!(
            record.error_type.as_deref(),
            Some(outcome::ABANDONED_BEFORE_HEADERS)
        );
        assert_eq!(record.total_attempts, 0);
        assert_eq!(record.first_token_ms, None);
        assert_eq!(record.interrupted_after_bytes, None);
    }

    /// provider 已返回 response headers 后、body 收尾前请求被取消：不能误报为等头阶段
    /// 中断。这个覆盖非流式 body 读取，以及未来忘记安装 stream settlement 的新路径。
    #[test]
    fn tracer_drop_records_stream_interrupted_after_headers_arrive() {
        use crate::admin::trace_db::{TraceQuery, TraceStore};

        let store = std::sync::Arc::new(TraceStore::open_in_memory().unwrap());
        {
            let tracer = RequestTracer {
                store: Some(store.clone()),
                trace_id: "headers-arrived-trace".to_string(),
                ts: Utc::now().to_rfc3339(),
                key_id: 0,
                key_source: TraceKeySource::MasterApiKey,
                model: "claude-sonnet-5".to_string(),
                is_stream: true,
                started_at: Instant::now(),
                first_token_at: parking_lot::Mutex::new(None),
                attempts: parking_lot::Mutex::new(Vec::new()),
                client_ip: None,
                route: parking_lot::Mutex::new(None),
                client_effort: parking_lot::Mutex::new(None),
                upstream_effort: parking_lot::Mutex::new(None),
                returned_thinking: parking_lot::Mutex::new(None),
                stop_reason: parking_lot::Mutex::new(None),
                fallback_model: parking_lot::Mutex::new(None),
                refusal_detail: parking_lot::Mutex::new(None),
                finalized: std::sync::atomic::AtomicBool::new(false),
                upstream_headers_received: std::sync::atomic::AtomicBool::new(false),
                last_credential_id: std::sync::atomic::AtomicU64::new(0),
            };
            tracer.mark_upstream_headers_received();
            // 不调用 finalize，直接离开作用域模拟 headers 已到后 handler/body 被取消。
        }

        let (records, total) = store.query_paged(&TraceQuery {
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1, "Drop 应兜底落一行");
        assert_eq!(records[0].final_status, "interrupted");
        assert_eq!(
            records[0].error_type.as_deref(),
            Some(outcome::STREAM_INTERRUPTED)
        );
        assert_eq!(records[0].first_token_ms, None);
    }

    /// 已显式 finalize 的请求：Drop 走幂等守卫，不得再写第二行、也不得覆盖原记录。
    #[test]
    fn tracer_drop_is_noop_when_already_finalized() {
        use crate::admin::trace_db::{TraceQuery, TraceStore};

        let store = std::sync::Arc::new(TraceStore::open_in_memory().unwrap());
        {
            let tracer = RequestTracer {
                store: Some(store.clone()),
                trace_id: "finalized-trace".to_string(),
                ts: Utc::now().to_rfc3339(),
                key_id: 0,
                key_source: TraceKeySource::MasterApiKey,
                model: "claude-sonnet-5".to_string(),
                is_stream: false,
                started_at: Instant::now(),
                first_token_at: parking_lot::Mutex::new(None),
                attempts: parking_lot::Mutex::new(Vec::new()),
                client_ip: None,
                route: parking_lot::Mutex::new(None),
                client_effort: parking_lot::Mutex::new(None),
                upstream_effort: parking_lot::Mutex::new(None),
                returned_thinking: parking_lot::Mutex::new(None),
                stop_reason: parking_lot::Mutex::new(None),
                fallback_model: parking_lot::Mutex::new(None),
                refusal_detail: parking_lot::Mutex::new(None),
                finalized: std::sync::atomic::AtomicBool::new(false),
                upstream_headers_received: std::sync::atomic::AtomicBool::new(false),
                last_credential_id: std::sync::atomic::AtomicU64::new(0),
            };
            tracer.finalize("success", None, None, None, TraceUsage::zero());
            // 离开作用域触发 Drop —— 应被幂等守卫拦下
        }

        let (records, total) = store.query_paged(&TraceQuery {
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1, "已 finalize 后 Drop 不得再写一行");
        assert_eq!(records[0].final_status, "success");
        assert_eq!(records[0].error_type, None);
    }

    #[test]
    fn discarded_tracer_does_not_record_cancellation() {
        use crate::admin::trace_db::{TraceQuery, TraceStore};
        let store = std::sync::Arc::new(TraceStore::open_in_memory().unwrap());
        {
            let tracer = RequestTracer {
                store: Some(store.clone()),
                trace_id: "discarded-trace".to_string(),
                ts: Utc::now().to_rfc3339(),
                key_id: 0,
                key_source: TraceKeySource::MasterApiKey,
                client_ip: None,
                model: "test".to_string(),
                is_stream: false,
                started_at: Instant::now(),
                first_token_at: parking_lot::Mutex::new(None),
                attempts: parking_lot::Mutex::new(Vec::new()),
                route: parking_lot::Mutex::new(None),
                client_effort: parking_lot::Mutex::new(None),
                upstream_effort: parking_lot::Mutex::new(None),
                returned_thinking: parking_lot::Mutex::new(None),
                stop_reason: parking_lot::Mutex::new(None),
                fallback_model: parking_lot::Mutex::new(None),
                refusal_detail: parking_lot::Mutex::new(None),
                finalized: std::sync::atomic::AtomicBool::new(false),
                upstream_headers_received: std::sync::atomic::AtomicBool::new(false),
                last_credential_id: std::sync::atomic::AtomicU64::new(0),
            };
            tracer.discard();
        }
        let (_, total) = store.query_paged(&TraceQuery { limit: 10, ..Default::default() });
        assert_eq!(total, 0);
    }

    #[test]
    fn tracer_persists_thinking_consistency_and_stop_reason() {
        use crate::admin::trace_db::{
            TraceQuery, TraceStore, returned_thinking_mode as rtm, thinking_match as tm,
        };

        let store = std::sync::Arc::new(TraceStore::open_in_memory().unwrap());
        {
            let tracer = RequestTracer {
                store: Some(store.clone()),
                trace_id: "thinking-trace".to_string(),
                ts: Utc::now().to_rfc3339(),
                key_id: 1,
                key_source: TraceKeySource::ClientKey,
                client_ip: None,
                model: "claude-opus-4-6".to_string(),
                is_stream: true,
                started_at: Instant::now(),
                first_token_at: parking_lot::Mutex::new(None),
                attempts: parking_lot::Mutex::new(Vec::new()),
                route: parking_lot::Mutex::new(None),
                client_effort: parking_lot::Mutex::new(None),
                upstream_effort: parking_lot::Mutex::new(None),
                returned_thinking: parking_lot::Mutex::new(None),
                stop_reason: parking_lot::Mutex::new(None),
                fallback_model: parking_lot::Mutex::new(None),
                refusal_detail: parking_lot::Mutex::new(None),
                finalized: std::sync::atomic::AtomicBool::new(false),
                upstream_headers_received: std::sync::atomic::AtomicBool::new(true),
                last_credential_id: std::sync::atomic::AtomicU64::new(0),
            };
            tracer.set_thinking_request(
                "adaptive:xhigh".to_string(),
                "output_config:high".to_string(),
            );
            tracer.set_returned_thinking(rtm::NATIVE, 650);
            tracer.set_stop_reason("end_turn");
            tracer.finalize("success", None, None, None, TraceUsage::zero());
        }

        let (records, total) = store.query_paged(&TraceQuery {
            only_thinking_mismatch: true,
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        assert_eq!(records[0].client_effort.as_deref(), Some("adaptive:xhigh"));
        assert_eq!(records[0].upstream_effort.as_deref(), Some("output_config:high"));
        assert_eq!(records[0].returned_thinking_mode.as_deref(), Some(rtm::NATIVE));
        assert_eq!(records[0].returned_thinking_chars, Some(650));
        assert_eq!(records[0].thinking_match.as_deref(), Some(tm::DOWNGRADED));
        assert_eq!(records[0].stop_reason.as_deref(), Some("end_turn"));
    }

    #[test]
    fn account_suspended_attempt_is_preserved_as_request_error_type() {
        assert_eq!(
            canonical_attempt_outcome(outcome::ACCOUNT_SUSPENDED),
            outcome::ACCOUNT_SUSPENDED
        );
    }

    #[test]
    fn bedrock_client_validation_errors_map_to_400() {
        // 客户端校验错误必须映射为 400（而非 5xx），否则会被 provider 当作上游
        // 瞬态错误触发冷却，放大成 503 风暴。识别逻辑集中在 endpoint 层。
        for needle in [
            // 精确 reason（provider 错误串里嵌着上游 body）
            "非流式 API 请求失败: 500 {\"reason\":\"TOOL_USE_RESULT_MISMATCH\"}",
            // message 级特异短语（纯文本报文）
            "Expected toolResult blocks but found none",
        ] {
            let resp = map_provider_error(anyhow::anyhow!(needle.to_string()));
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "错误串 `{needle}` 应映射为 400"
            );
        }
    }

    #[test]
    fn generic_upstream_error_still_maps_to_502() {
        // 回归：普通上游错误不应被新分支误伤，仍应是 502 BAD_GATEWAY。
        let resp = map_provider_error(anyhow::anyhow!("connection reset by peer"));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        // 回归：宽泛的 ValidationException 不再被当作客户端校验错误而误判为 400，
        // 仍按上游错误走 502（避免把可重试故障误杀）。
        let resp = map_provider_error(anyhow::anyhow!(
            "ValidationException: transient backend issue".to_string()
        ));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn upstream_rate_limit_maps_to_429_with_retry_after() {
        let err = crate::kiro::error::UpstreamRateLimitError::new(Some("1800".to_string()));
        let resp = map_provider_error(err.into());

        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "1800");
    }

    #[test]
    fn upstream_rate_limit_drops_invalid_retry_after() {
        let err =
            crate::kiro::error::UpstreamRateLimitError::new(Some("not-a-retry-delay".to_string()));
        let resp = map_provider_error(err.into());

        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get(header::RETRY_AFTER).is_none());
    }

    #[tokio::test]
    async fn model_overload_maps_to_529_overloaded_error() {
        let err = crate::kiro::error::UpstreamModelUnavailableError {
            retry_after: "7".to_string(),
        };
        let resp = map_provider_error(err.into());

        assert_eq!(resp.status().as_u16(), 529);
        assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "7");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["type"], "overloaded_error");
    }

    #[test]
    fn overload_body_detection_requires_exact_reason() {
        use crate::kiro::error::is_model_overloaded_body;
        assert!(is_model_overloaded_body(
            r#"{"message":"处理请求时遇到意外的高负载，请重试。","reason":"MODEL_TEMPORARILY_UNAVAILABLE"}"#
        ));
        assert!(!is_model_overloaded_body(r#"{"message":"MODEL_TEMPORARILY_UNAVAILABLE"}"#));
        assert!(!is_model_overloaded_body(r#"{"reason":"INSUFFICIENT_MODEL_CAPACITY"}"#));
        assert!(!is_model_overloaded_body("MODEL_TEMPORARILY_UNAVAILABLE"));
    }

    #[tokio::test]
    async fn typed_context_overflow_maps_to_stable_400() {
        let resp = map_provider_error(crate::kiro::error::UpstreamContextOverflowError.into());
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["type"], "invalid_request_error");
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("prompt is too long"));
        assert_eq!(body["type"], "error");
        assert!(body["request_id"].as_str().unwrap().starts_with("req_011"));
    }

    #[tokio::test]
    async fn generic_upstream_error_does_not_expose_raw_body() {
        let secret = "aws-account=123456789012 request-id=private-request";
        let resp = map_provider_error(anyhow::anyhow!(secret));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(!body.contains(secret));
        assert!(body.contains("Internal server error"));
    }

    #[test]
    fn non_stream_native_thinking_precedes_redacted_and_text() {
        let content = build_non_stream_content(
            true,
            "final answer".to_string(),
            "native thinking".to_string(),
            Some("real-signature".to_string()),
            vec!["encrypted-thinking".to_string()],
        );

        assert_eq!(content.len(), 3);
        assert_eq!(content[0]["type"], "thinking");
        assert_eq!(content[0]["thinking"], "native thinking");
        assert_eq!(content[0]["signature"], "real-signature");
        assert_eq!(content[1]["type"], "redacted_thinking");
        assert_eq!(content[1]["data"], "encrypted-thinking");
        assert_eq!(content[2]["type"], "text");
        assert_eq!(content[2]["text"], "final answer");
    }

    #[test]
    fn non_stream_legacy_thinking_extraction_still_works_without_native_reasoning() {
        let content = build_non_stream_content(
            true,
            "<thinking>legacy thinking</thinking>\n\nfinal answer".to_string(),
            String::new(),
            None,
            Vec::new(),
        );

        assert_eq!(content.len(), 2);
        assert_eq!(content[0]["type"], "thinking");
        assert_eq!(content[0]["thinking"], "legacy thinking");
        let signature = content[0]["signature"].as_str().expect("signature string");
        assert!(signature.len() > 200, "{signature}");
        assert_eq!(content[1]["type"], "text");
        assert_eq!(content[1]["text"], "final answer");
    }

    #[test]
    fn non_stream_native_thinking_is_not_text_when_thinking_disabled() {
        let content = build_non_stream_content(
            false,
            String::new(),
            "native thinking fallback".to_string(),
            Some("ignored-signature".to_string()),
            vec!["ignored-redacted".to_string()],
        );

        assert!(content.is_empty());
        // A client replaying these content blocks cannot reintroduce the
        // suppressed reasoning as text on the next turn.
        assert!(!serde_json::to_string(&content).unwrap().contains("native thinking"));
    }

    #[test]
    fn non_stream_disabled_thinking_keeps_only_visible_answer() {
        let content = build_non_stream_content(
            false,
            "answer".into(),
            "private reasoning".into(),
            Some("private-signature".into()),
            vec!["private-redacted".into()],
        );
        assert_eq!(content, vec![json!({"type": "text", "text": "answer"})]);
    }

    #[test]
    fn non_stream_thinking_only_preserves_type_and_signature_when_enabled() {
        let content = build_non_stream_content(
            true,
            String::new(),
            "native reasoning".into(),
            Some("real-signature".into()),
            Vec::new(),
        );
        assert_eq!(content, vec![json!({
            "type": "thinking", "thinking": "native reasoning",
            "signature": "real-signature"
        })]);
    }

    #[test]
    fn dynamic_models_do_not_synthesize_claude_thinking_alias() {
        let models = aggregate_available_models(vec![UpstreamModel {
            model_id: "claude-opus-5".to_string(),
            model_name: Some("Claude Opus 5".to_string()),
            description: None,
            token_limits: None,
            rate_multiplier: None,
            rate_unit: None,
            additional_model_request_fields_schema: None,
        }]);
        let ids: Vec<&str> = models.iter().map(|model| model.id.as_str()).collect();

        assert!(ids.contains(&"claude-opus-5"));
        assert!(!ids.contains(&"claude-opus-5-thinking"));
    }

    #[test]
    fn count_image_budget_handles_empty() {
        let req: super::super::types::MessagesRequest = serde_json::from_str(
            r#"{
            "model": "claude-opus-4-7",
            "max_tokens": 100,
            "messages": []
        }"#,
        )
        .unwrap();
        let stats = count_image_budget(&req);
        assert_eq!(stats.count, 0);
        assert_eq!(stats.total_b64_bytes, 0);
        assert_eq!(stats.largest_b64_bytes, 0);
    }

    #[test]
    fn count_image_budget_counts_inline_base64() {
        let req: super::super::types::MessagesRequest = serde_json::from_str(r#"{
            "model": "claude-opus-4-7",
            "max_tokens": 100,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "hi"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA1111"}},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": "BBBBBBBBBB"}},
                    {"type": "image", "source": {"type": "url", "url": "https://example.com/x.png"}}
                ]
            }]
        }"#).unwrap();
        let stats = count_image_budget(&req);
        assert_eq!(stats.count, 2);
        assert_eq!(stats.total_b64_bytes, 18);
        assert_eq!(stats.largest_b64_bytes, 10);
    }

    #[test]
    fn count_image_budget_skips_url_only_images() {
        let req: super::super::types::MessagesRequest = serde_json::from_str(
            r#"{
            "model": "claude-opus-4-7",
            "max_tokens": 100,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "url", "url": "https://example.com/x.png"}}
                ]
            }]
        }"#,
        )
        .unwrap();
        let stats = count_image_budget(&req);
        assert_eq!(stats.count, 0);
    }

    #[test]
    fn dynamic_models_merge_metadata_and_do_not_use_input_limit_as_output_limit() {
        let models = aggregate_available_models(vec![
            UpstreamModel {
                model_id: "glm-5".to_string(),
                model_name: None,
                description: Some("first".to_string()),
                token_limits: Some(TokenLimits {
                    max_input_tokens: Some(200_000),
                    max_output_tokens: None,
                }),
                rate_multiplier: Some(1.0),
                rate_unit: None,
                additional_model_request_fields_schema: None,
            },
            UpstreamModel {
                model_id: "glm-5".to_string(),
                model_name: Some("GLM 5".to_string()),
                description: None,
                token_limits: Some(TokenLimits {
                    max_input_tokens: Some(1_000_000),
                    max_output_tokens: Some(32_000),
                }),
                rate_multiplier: Some(1.5),
                rate_unit: Some("Credit".to_string()),
                additional_model_request_fields_schema: None,
            },
        ]);

        assert_eq!(models.len(), 1);
        assert_eq!(models[0].display_name, "GLM 5");
        assert_eq!(models[0].owned_by, "kiro");
        assert_eq!(models[0].context_window, 1_000_000);
        assert_eq!(models[0].max_tokens, 32_000);
        // 多凭据合并：倍率取最大值，单位取第一个非空值
        assert_eq!(models[0].rate_multiplier, Some(1.5));
        assert_eq!(models[0].rate_unit.as_deref(), Some("Credit"));
    }

    #[test]
    fn dynamic_models_expose_rate_and_supported_efforts() {
        let upstream: ListAvailableModelsResponse = serde_json::from_value(serde_json::json!({
            "models": [
                {
                    "modelId": "claude-sonnet-5.5",
                    "rateMultiplier": 1.3,
                    "rateUnit": "Credit",
                    "additionalModelRequestFieldsSchema": {
                        "properties": { "output_config": { "properties": { "effort": {
                            "enum": ["low", "medium", "high", "xhigh", "max"]
                        }}}}
                    }
                },
                { "modelId": "auto", "rateMultiplier": 1.0, "rateUnit": "Credit" },
                { "modelId": "no-rate" }
            ]
        }))
        .unwrap();
        let models = aggregate_available_models_with_custom(upstream.models, &[]);
        let by_id = |id: &str| models.iter().find(|m| m.id == id).unwrap();

        let sonnet = by_id("claude-sonnet-5.5");
        assert_eq!(sonnet.rate_multiplier, Some(1.3));
        assert_eq!(sonnet.rate_unit.as_deref(), Some("Credit"));
        assert_eq!(
            sonnet.supported_efforts,
            vec!["low", "medium", "high", "xhigh", "max"]
        );

        // JSON 输出：有值时带 camelCase 字段；无值时字段省略，保持对既有客户端兼容
        let value = serde_json::to_value(sonnet).unwrap();
        assert_eq!(value["rate_multiplier"], 1.3);
        let bare = serde_json::to_value(by_id("no-rate")).unwrap();
        assert!(bare.get("rate_multiplier").is_none());
        assert!(bare.get("rate_unit").is_none());
        assert!(bare.get("supported_efforts").is_none());
        assert_eq!(by_id("auto").rate_multiplier, Some(1.0));
    }

    #[test]
    fn custom_model_metadata_overrides_dynamic_collision() {
        let custom = crate::model::config::CustomModel {
            id: "gpt-next".to_string(),
            backend_id: "gpt-next".to_string(),
            display_name: Some("Configured GPT".to_string()),
            context_window: Some(500_000),
            max_tokens: Some(12_345),
            supports_reasoning: Some(true),
            owned_by: Some("configured-owner".to_string()),
        };
        let models = aggregate_available_models_with_custom(
            vec![UpstreamModel {
                model_id: "gpt-next".to_string(),
                model_name: Some("Upstream GPT".to_string()),
                description: None,
                token_limits: Some(TokenLimits {
                    max_input_tokens: Some(300_000),
                    max_output_tokens: Some(64_000),
                }),
                rate_multiplier: Some(2.0),
                rate_unit: Some("Credit".to_string()),
                additional_model_request_fields_schema: None,
            }],
            &[custom],
        );

        assert_eq!(models.len(), 1);
        assert_eq!(models[0].display_name, "Configured GPT");
        assert_eq!(models[0].owned_by, "configured-owner");
        assert_eq!(models[0].context_window, 500_000);
        assert_eq!(models[0].max_tokens, 12_345);
        // 自定义别名整体覆盖上游条目，不继承上游倍率
        assert_eq!(models[0].rate_multiplier, None);
    }

    #[test]
    fn non_stream_usage_prefers_sanitized_provider_snapshot() {
        let fallback_cache = super::super::cache_metering::CacheUsage {
            cache_read: 25,
            cache_covered_est: 50,
            prompt_total_est: 100,
            ..Default::default()
        };
        let provider = TokenUsage {
            uncached_input_tokens: 3,
            output_tokens: 11,
            cache_read_input_tokens: 7,
            cache_write_input_tokens: 4,
        };

        assert_eq!(
            resolve_non_stream_usage(100, Some(80), 9, fallback_cache, Some(provider)),
            (3, 11, 4, 7)
        );
    }

    #[test]
    fn non_stream_usage_falls_back_to_context_and_cache_split() {
        let cache_usage = super::super::cache_metering::CacheUsage {
            cache_read: 25,
            cache_covered_est: 50,
            prompt_total_est: 100,
            ..Default::default()
        };

        // context 80 - output 9 = 71，再按 50/100 分摊：35 / 18 / 18。
        // output_tokens 字段本身不受扣减影响，仍是 9。
        assert_eq!(
            resolve_non_stream_usage(100, Some(80), 9, cache_usage, None),
            (35, 9, 18, 18)
        );
        let (input, _, creation, read) =
            resolve_non_stream_usage(100, Some(80), 9, cache_usage, None);
        assert_eq!(
            input + creation + read,
            71,
            "分摊必须发生在扣减之后，三份之和等于修正后的 total"
        );
        // output 必须取正数：若传 -9，错实现（对 fallback 分支也扣减）因
        // output.max(0) == 0 而照样得到 100，这条断言就失去鉴别力。
        // 取 9 后，错实现会得到 91，与期望的 100 不符，立刻暴露。
        assert_eq!(
            resolve_non_stream_usage(100, None, 9, Default::default(), None),
            (100, 9, 0, 0)
        );
        // 负输出的 clamp 另行单独覆盖（口径与上一条互不干扰）。
        assert_eq!(
            resolve_non_stream_usage(100, None, -9, Default::default(), None),
            (100, 0, 0, 0)
        );
    }

    #[test]
    fn max_tokens_must_be_positive() {
        assert!(validate_max_tokens(1).is_ok());
        assert!(validate_max_tokens(0).is_err());
        assert!(validate_max_tokens(-1).is_err());
    }

    /// 每个 SSE 响应都要带 `x-accel-buffering: no`。
    ///
    /// 走源码扫描而非构造响应：SSE 端点散落在 7 个模块且构造成本高，而风险点
    /// 恰是"新增端点时忘了带"。
    #[test]
    fn every_sse_response_disables_proxy_buffering() {
        const SSE_CONTENT_TYPE: &str = r#".header(header::CONTENT_TYPE, "text/event-stream")"#;
        const NO_BUFFERING: &str = r#".header("x-accel-buffering", "no")"#;

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut checked = 0;
        let mut missing = Vec::new();

        let mut stack = vec![root];
        while let Some(path) = stack.pop() {
            for entry in std::fs::read_dir(&path).expect("read src dir") {
                let entry = entry.expect("dir entry");
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let src = std::fs::read_to_string(&p).expect("read rs file");
                for (idx, _) in src.match_indices(SSE_CONTENT_TYPE) {
                    checked += 1;
                    // 头部块紧邻 content-type；按字符截取，避免切断中文注释的 UTF-8 编码。
                    let tail: String = src[idx..].chars().take(400).collect();
                    if !tail.contains(NO_BUFFERING) {
                        let line = src[..idx].lines().count();
                        missing.push(format!("{}:{}", p.display(), line));
                    }
                }
            }
        }

        assert!(checked > 0, "未扫描到任何 SSE 响应，断言失效");
        assert!(
            missing.is_empty(),
            "以下 SSE 响应缺少 `x-accel-buffering: no`：{missing:?}"
        );
    }

    #[test]
    fn fixresp_l11_non_stream_reclaims_trailing_invoke_like_stream() {
        let mut schemas = super::super::stream::InvokeToolSchemas::new();
        schemas.insert(
            "exec_command".to_string(),
            json!({
                "type": "object",
                "properties": {"cmd": {"type": "string"}, "yield_time_ms": {"type": "integer"}},
                "required": ["cmd"]
            }),
        );
        let text = "我来跑一下：\n<invoke name=\"exec_command\">\n<parameter name=\"cmd\">ls</parameter>\n<parameter name=\"yield_time_ms\">500</parameter>\n</invoke>";
        let mut body = json!({"type": "message", "stop_reason": "end_turn", "content": [{"type": "text", "text": text}]});
        reclaim_trailing_invoke_text(&mut body, &schemas, &std::collections::HashMap::new());
        assert_eq!(body["stop_reason"], json!("tool_use"));
        let content = body["content"].as_array().unwrap();
        assert_eq!(content[0], json!({"type": "text", "text": "我来跑一下：\n"}));
        assert_eq!(content[1]["type"], json!("tool_use"));
        assert_eq!(content[1]["input"], json!({"cmd": "ls", "yield_time_ms": 500}));

        // 末尾还有正文：是示例，不合成。
        let example = format!("{text}\n这是示例。");
        let mut body = json!({"stop_reason": "end_turn", "content": [{"type": "text", "text": example}]});
        let before = body.clone();
        reclaim_trailing_invoke_text(&mut body, &schemas, &std::collections::HashMap::new());
        assert_eq!(body, before);
    }

    #[test]
    fn fixresp_m3_upstream_failures_keep_classified_reason() {
        let exc = |t: &str, m: &str| Event::Exception { exception_type: t.into(), message: m.into() };
        let cases = [
            (exc("ThrottlingException", "Rate exceeded for account 123456789012"), "rate_limit_error", StatusCode::TOO_MANY_REQUESTS),
            (exc("com.amazon.aws.codewhisperer#ServiceUnavailableException", "Encountered unexpectedly high load"), "overloaded_error", StatusCode::SERVICE_UNAVAILABLE),
            (Event::Error { error_code: "ValidationException".into(), error_message: "Input is too long for requested model.".into() }, "invalid_request_error", StatusCode::BAD_REQUEST),
            (exc("AccessDeniedException", "User is not authorized for 123456789012"), "permission_error", StatusCode::FORBIDDEN),
            (exc("InternalServerException", "secret-request-id abc"), "api_error", StatusCode::BAD_GATEWAY),
        ];
        for (event, ty, status) in cases {
            let (detail, failure) = upstream_event_error(&event).expect("error event");
            assert_eq!(failure.error_type, ty, "{detail}");
            assert_eq!(failure.status(), status, "{detail}");
            for secret in ["123456789012", "secret-request-id", "com.amazon"] {
                assert!(!failure.message.contains(secret), "{}", failure.message);
            }
        }
        let (_, too_long) = upstream_event_error(&Event::Error {
            error_code: "ValidationException".into(),
            error_message: "Input is too long for requested model.".into(),
        })
        .unwrap();
        assert!(too_long.message.starts_with("prompt is too long"), "{}", too_long.message);
        assert!(upstream_event_error(&exc("ContentLengthExceededException", "x")).is_none());
    }

    #[tokio::test]
    async fn map_provider_error_returns_401_on_no_available_credentials() {
        use axum::body::to_bytes;

        let err = anyhow::Error::new(NoAvailableCredentialsError::new("所有凭据均已禁用（0/2）"));
        let resp = map_provider_error(err);
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["type"], "authentication_error");
        assert_eq!(
            json["error"]["message"],
            "No available credentials for this request"
        );
    }

    #[test]
    fn attach_trace_headers_sets_expected_headers() {
        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .body(Body::empty())
            .unwrap();
        let trace_id = "0fc99995-b8cc-46b9-bf25-c44d0e3b1447";
        attach_trace_headers(&mut resp, trace_id);

        assert_eq!(resp.headers().get("x-oneapi-request-id").unwrap(), trace_id);
        assert_eq!(resp.headers().get("x-request-id").unwrap(), trace_id);
    }

    #[test]
    fn non_stream_attempt_visible_text_ignores_tag_only_thinking_for_refusal_fallback() {
        let mut attempt = NonStreamAttempt::new();
        attempt.text = "<thinking>internal safety evaluation</thinking>".to_string();
        attempt.stop_reason = super::super::stream::REFUSAL_STOP_REASON.to_string();
        attempt.refusal_info = Some(crate::kiro::model::events::Refusal {
            category: Some("CYBER".to_string()),
            explanation: Some("blocked".to_string()),
        });
        assert!(attempt.refused());
        // 仅含 <thinking> 标签块时可见正文为空，非流式拒答回退可与流式一致触发
        assert!(attempt.visible_text(true).trim().is_empty());

        attempt.text = "<thinking>internal</thinking>\n\nVisible refusal text".to_string();
        assert_eq!(attempt.visible_text(true).trim(), "Visible refusal text");
    }
}
