//! 客户端 API Key 管理
//!
//! 管理中转站下发的客户端 Key。生成值以 `sk-` 开头；鉴权不校验前缀，只按完整值匹配。
//!
//! 与上游 Kiro 凭据（`KiroCredentials`，`ksk_*`）相互独立：
//! - 上游凭据池：服务对接 Kiro 的"出口"
//! - 客户端 Key：中转站对外的"入口"
//!
//! 持久化为 `client_api_keys.json`（与 `credentials.json` 同目录）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// 生产环境默认对高频 `record_usage` 采用 2 秒尾部防抖合批落盘；
/// 测试环境默认立即落盘以保持既有同步/网关持久化测试的即时可读契约，
/// 同时暴露 `with_usage_flush_interval` / `set_usage_flush_interval` 供显式配置与单测验证。
#[cfg(not(test))]
const DEFAULT_USAGE_FLUSH_INTERVAL: Duration = Duration::from_secs(2);
#[cfg(test)]
const DEFAULT_USAGE_FLUSH_INTERVAL: Duration = Duration::ZERO;

use super::usage_stats::UsageRecord;
use crate::anthropic::billing::{
    BillingMode as PolicyBillingMode, BillingPolicy, Composition, LegacyMultipliers,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BillingMode {
    #[default]
    Credits,
    Calls,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientKeyWire {
    pub id: u64,
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    pub created_at: String,
    #[serde(default)]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub total_calls: u64,
    #[serde(default)]
    pub total_successful_calls: u64,
    #[serde(default)]
    pub billing_mode: Option<String>,
    #[serde(default)]
    pub policy_mode: Option<PolicyBillingMode>,
    #[serde(default)]
    pub max_calls: Option<u64>,
    #[serde(default)]
    pub total_input_tokens: u64,
    #[serde(default)]
    pub total_output_tokens: u64,
    #[serde(default)]
    pub total_cache_creation_tokens: u64,
    #[serde(default)]
    pub total_cache_read_tokens: u64,
    #[serde(default)]
    pub total_credits: f64,
    #[serde(default)]
    pub max_credits: Option<f64>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub cache_ratio: Option<f64>,
    #[serde(default)]
    pub input_multiplier: Option<f64>,
    #[serde(default)]
    pub cache_creation_multiplier: Option<f64>,
    #[serde(default)]
    pub cache_read_multiplier: Option<f64>,
    #[serde(default)]
    pub target_effective_hit_rate: Option<f64>,
    #[serde(default)]
    pub creation_share: Option<f64>,
    #[serde(default)]
    pub input_scale: Option<f64>,
    #[serde(default)]
    pub output_scale: Option<f64>,
    #[serde(default = "default_one_f64")]
    pub sell_multiplier: f64,
    #[serde(default)]
    pub hide_credit_fields: bool,
    #[serde(default)]
    pub identity_shield: Option<bool>,
    #[serde(default)]
    pub is_system: bool,
}

impl TryFrom<ClientKeyWire> for ClientKey {
    type Error = String;

    fn try_from(wire: ClientKeyWire) -> Result<Self, Self::Error> {
        let mut billing_mode = BillingMode::Credits;
        let mut legacy_policy_mode = None;
        if let Some(raw_mode) = wire.billing_mode.as_deref() {
            match raw_mode {
                "credits" => billing_mode = BillingMode::Credits,
                "calls" => billing_mode = BillingMode::Calls,
                "raw" => legacy_policy_mode = Some(PolicyBillingMode::Raw),
                "redistribute" => legacy_policy_mode = Some(PolicyBillingMode::Redistribute),
                "inflate" => legacy_policy_mode = Some(PolicyBillingMode::Inflate),
                "legacy_multipliers" | "legacyMultipliers" => {
                    legacy_policy_mode = Some(PolicyBillingMode::LegacyMultipliers)
                }
                other => return Err(format!("unknown ClientKey billingMode: {other}")),
            }
        }
        Ok(Self {
            id: wire.id,
            key: wire.key,
            name: wire.name,
            description: wire.description,
            disabled: wire.disabled,
            created_at: wire.created_at,
            last_used_at: wire.last_used_at,
            total_calls: wire.total_calls,
            total_successful_calls: wire.total_successful_calls,
            billing_mode,
            max_calls: wire.max_calls,
            total_input_tokens: wire.total_input_tokens,
            total_output_tokens: wire.total_output_tokens,
            total_cache_creation_tokens: wire.total_cache_creation_tokens,
            total_cache_read_tokens: wire.total_cache_read_tokens,
            total_credits: wire.total_credits,
            max_credits: wire.max_credits,
            group: wire.group,
            policy_mode: wire.policy_mode.or(legacy_policy_mode),
            cache_ratio: wire.cache_ratio,
            input_multiplier: wire.input_multiplier,
            cache_creation_multiplier: wire.cache_creation_multiplier,
            cache_read_multiplier: wire.cache_read_multiplier,
            target_effective_hit_rate: wire.target_effective_hit_rate,
            creation_share: wire.creation_share,
            input_scale: wire.input_scale,
            output_scale: wire.output_scale,
            sell_multiplier: wire.sell_multiplier,
            hide_credit_fields: wire.hide_credit_fields,
            identity_shield: wire.identity_shield,
            is_system: wire.is_system,
        })
    }
}

/// 单条客户端 Key
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "ClientKeyWire")]
pub struct ClientKey {
    pub id: u64,
    /// 明文 Key（中转站场景，校验需原值，不做 hash）
    pub key: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub total_calls: u64,
    #[serde(default)]
    pub total_successful_calls: u64,
    #[serde(default)]
    pub billing_mode: BillingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls: Option<u64>,
    #[serde(default)]
    pub total_input_tokens: u64,
    #[serde(default)]
    pub total_output_tokens: u64,
    #[serde(default)]
    pub total_cache_creation_tokens: u64,
    #[serde(default)]
    pub total_cache_read_tokens: u64,
    /// 累计 credit 计费量（meteringEvent.usage 累加）
    #[serde(default)]
    pub total_credits: f64,
    /// 累计积分（credit）使用上限。None 表示不限制。
    ///
    /// 达到上限后该 Key 的后续请求会被鉴权层拒绝（HTTP 429）。上限基于累计
    /// `total_credits`，通过「重置统计」清零后可重新计费。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_credits: Option<f64>,
    /// 绑定的账号分组名（可选）
    ///
    /// 设置后，用该 Key 发起的请求只会调度到 groups 包含此分组名的上游账号（严格隔离）。
    /// None 表示不绑定分组，可使用全部账号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// 下游 Token 计费策略模式。None 表示旧配置，按下面的旧字段推导（见 [`ClientKey::billing_policy`]）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_mode: Option<PolicyBillingMode>,
    /// 构成规则「缓存缩放系数」（0~1）。旧版 `cacheRatio` 沿用同一个字段。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ratio: Option<f64>,
    /// 旧版分类倍率，仅 `LegacyMultipliers` 模式使用；新配置不再写入。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_multiplier: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_creation_multiplier: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_multiplier: Option<f64>,
    /// 构成规则「目标命中率」（0~1）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_effective_hit_rate: Option<f64>,
    /// 非命中部分里缓存创建的占比（0~1）；None 沿用原始比例。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_share: Option<f64>,
    /// 加量模式的输入总量倍率。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_scale: Option<f64>,
    /// 加量模式的 output 倍率。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_scale: Option<f64>,
    /// 下游卖出倍率；只用于内部销售统计，不改变请求响应。
    #[serde(default, skip_serializing_if = "is_one_f64")]
    pub sell_multiplier: f64,
    /// 是否在出站 Claude `/v1/messages` 与 `/cc/v1/messages` 响应中隐藏 `usage.credit_*` 扩展字段。
    /// 默认 false（保留供下游网关计费）；直连客户或防探针 Key 开启后剥离。
    #[serde(default, skip_serializing_if = "is_false")]
    pub hide_credit_fields: bool,
    /// 客户端 Key 级身份防自曝开关覆盖（None 表示跟随分组/全局；true 强制开启，false 强制关闭）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_shield: Option<bool>,
    /// 系统 Key（由 config.json apiKey 同步，不可删除、可轮换）。
    /// 老数据无此字段，默认 false。
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_system: bool,
}

/// 0~1 之间的有限值才算有效的比例配置。
fn valid_fraction(value: Option<f64>) -> Option<f64> {
    value.filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
}

impl ClientKey {
    /// 本 Key 的下游计费策略。
    ///
    /// 显式设置过 `billingMode` 的按新字段组装；旧配置按旧版优先级推导，保证升级后
    /// 计费结果不变：目标命中率 > 分类倍率 > 缓存系数 > 原始。
    pub fn billing_policy(&self) -> BillingPolicy {
        let composition = if let Some(rate) = valid_fraction(self.target_effective_hit_rate) {
            Composition::TargetHitRate(rate)
        } else if let Some(ratio) = valid_fraction(self.cache_ratio) {
            Composition::ScaleCache(ratio)
        } else {
            Composition::Keep
        };
        let legacy = LegacyMultipliers {
            input: self.input_multiplier.unwrap_or(1.0),
            creation: self.cache_creation_multiplier.unwrap_or(1.0),
            read: self.cache_read_multiplier.unwrap_or(1.0),
        };
        let mode = self.policy_mode.unwrap_or_else(|| {
            let has_multiplier = self.input_multiplier.is_some()
                || self.cache_creation_multiplier.is_some()
                || self.cache_read_multiplier.is_some();
            match composition {
                Composition::TargetHitRate(_) => PolicyBillingMode::Redistribute,
                _ if has_multiplier => PolicyBillingMode::LegacyMultipliers,
                Composition::ScaleCache(_) => PolicyBillingMode::Redistribute,
                Composition::Keep => PolicyBillingMode::Raw,
            }
        });
        // 旧配置里分类倍率与缓存系数同时存在时，旧版只认倍率。
        let composition = if mode == PolicyBillingMode::LegacyMultipliers {
            Composition::Keep
        } else {
            composition
        };
        BillingPolicy {
            mode,
            composition,
            creation_share: valid_fraction(self.creation_share),
            input_scale: self.input_scale.unwrap_or(1.0),
            output_scale: self.output_scale.unwrap_or(1.0),
            legacy,
        }
    }

    /// 写入新的计费策略。旧版分类倍率一并清除（新配置不可再选该模式）。
    fn store_billing_policy(&mut self, policy: &BillingPolicy) {
        self.policy_mode = Some(policy.mode);
        self.input_multiplier = None;
        self.cache_creation_multiplier = None;
        self.cache_read_multiplier = None;
        self.target_effective_hit_rate = None;
        self.cache_ratio = None;
        self.creation_share = None;
        self.input_scale = None;
        self.output_scale = None;
        if policy.mode == PolicyBillingMode::Raw {
            return;
        }
        match policy.composition {
            Composition::Keep => {}
            Composition::TargetHitRate(rate) => self.target_effective_hit_rate = Some(rate),
            Composition::ScaleCache(ratio) => self.cache_ratio = Some(ratio),
        }
        self.creation_share = policy.creation_share;
        if policy.mode == PolicyBillingMode::Inflate {
            self.input_scale = Some(policy.input_scale);
            self.output_scale = Some(policy.output_scale);
        }
    }
}

/// 鉴权结果：区分「命中」「超额」「未命中」，供中间件返回不同 HTTP 状态。
#[derive(Debug, Clone, PartialEq)]
pub enum KeyAuth {
    /// 命中且未超额，携带 Key id
    Ok(u64),
    /// 命中但已达积分上限
    OverLimit { id: u64, used: f64, limit: f64 },
    CallsOverLimit { id: u64, used: u64, limit: u64 },
    /// 未匹配到任何启用的 Key
    NotFound,
}

/// 创建客户端 Key 时的完整可选属性（用于单次加锁与单次原子落盘）。
#[derive(Debug, Default)]
pub struct CreateClientKeyOptions<'a> {
    pub billing_mode: BillingMode,
    pub max_calls: Option<u64>,
    pub max_credits: Option<f64>,
    pub billing_policy: Option<&'a BillingPolicy>,
    pub sell_multiplier: Option<f64>,
    pub hide_credit_fields: Option<bool>,
    pub identity_shield: Option<bool>,
}

/// 更新客户端 Key 时的完整可选补丁（用于单次加锁与单次原子落盘）。
#[derive(Debug, Default)]
pub struct UpdateClientKeyPatch<'a> {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub group: Option<Option<String>>,
    pub billing: Option<(BillingMode, Option<u64>)>,
    pub billing_policy: Option<&'a BillingPolicy>,
    pub sell_multiplier: Option<Option<f64>>,
    pub hide_credit_fields: Option<bool>,
    pub identity_shield: Option<Option<bool>>,
}

/// `by_key` 仅用于判重；鉴权扫描 `entries` 并做常量时间比较。
pub struct ClientKeyManager {
    store: Arc<ClientKeyStore>,
}

struct ClientKeyStore {
    inner: RwLock<Inner>,
    /// 串行化 JSON 序列化与原子落盘，避免写磁盘期间长期占用 `inner` 锁阻塞鉴权与读路径。
    /// 锁顺序约定：始终先获取 `write_lock`，再短暂获取 `persist_state` 或 `inner.read()`。
    write_lock: Mutex<()>,
    persist_state: Mutex<PersistState>,
    path: Option<PathBuf>,
}

struct PersistState {
    flushed_version: u64,
    flush_scheduled: bool,
    usage_flush_interval: Duration,
}

struct Inner {
    entries: HashMap<u64, ClientKey>,
    by_key: HashMap<String, u64>,
    next_id: u64,
    version: u64,
}

impl Drop for ClientKeyManager {
    fn drop(&mut self) {
        self.store.flush_pending();
    }
}

impl ClientKeyStore {
    fn new(inner: Inner, path: Option<PathBuf>) -> Self {
        Self {
            inner: RwLock::new(inner),
            write_lock: Mutex::new(()),
            persist_state: Mutex::new(PersistState {
                flushed_version: 0,
                flush_scheduled: false,
                usage_flush_interval: DEFAULT_USAGE_FLUSH_INTERVAL,
            }),
            path,
        }
    }

    /// 同步将尚未落盘的最新内存快照写入磁盘；仅在短暂读锁内拍快照，序列化与磁盘 I/O 完全脱离 `inner` 锁。
    fn flush_pending(&self) {
        let Some(path) = &self.path else {
            return;
        };
        let _write_guard = self.write_lock.lock();
        let flushed_version = self.persist_state.lock().flushed_version;
        let snapshot = {
            let inner = self.inner.read();
            if inner.version <= flushed_version {
                return;
            }
            let mut list: Vec<ClientKey> = inner.entries.values().cloned().collect();
            list.sort_by_key(|k| k.id);
            (inner.version, list)
        };
        self.write_snapshot(path, snapshot.0, &snapshot.1);
    }

    /// 尾部防抖定时器触发时的落盘入口：先清除 `flush_scheduled` 再拍快照，确保并发新写入不会漏刷。
    fn flush_from_timer(&self) {
        let Some(path) = &self.path else {
            return;
        };
        let _write_guard = self.write_lock.lock();
        let flushed_version = {
            let mut state = self.persist_state.lock();
            state.flush_scheduled = false;
            state.flushed_version
        };
        let snapshot = {
            let inner = self.inner.read();
            if inner.version <= flushed_version {
                return;
            }
            let mut list: Vec<ClientKey> = inner.entries.values().cloned().collect();
            list.sort_by_key(|k| k.id);
            (inner.version, list)
        };
        self.write_snapshot(path, snapshot.0, &snapshot.1);
    }

    fn write_snapshot(&self, path: &Path, version: u64, list: &[ClientKey]) {
        match serde_json::to_string_pretty(list) {
            Ok(json) => {
                if let Err(e) = crate::model::config::atomic_write_file(path, json.as_bytes()) {
                    tracing::warn!("写入客户端 Key 文件失败: {}", e);
                } else {
                    let mut state = self.persist_state.lock();
                    if version > state.flushed_version {
                        state.flushed_version = version;
                    }
                }
            }
            Err(e) => tracing::warn!("序列化客户端 Key 失败: {}", e),
        }
    }

    fn schedule_usage_flush(self: &Arc<Self>, target_version: u64) {
        if self.path.is_none() {
            return;
        }
        let interval = {
            let state = self.persist_state.lock();
            if state.flushed_version >= target_version {
                return;
            }
            if !state.usage_flush_interval.is_zero() && state.flush_scheduled {
                return;
            }
            state.usage_flush_interval
        };
        if interval.is_zero() {
            self.flush_pending();
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let should_spawn = {
                let mut state = self.persist_state.lock();
                if state.flushed_version >= target_version || state.flush_scheduled {
                    false
                } else {
                    state.flush_scheduled = true;
                    true
                }
            };
            if should_spawn {
                let weak = Arc::downgrade(self);
                handle.spawn(async move {
                    tokio::time::sleep(interval).await;
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Some(store) = weak.upgrade() {
                            store.flush_from_timer();
                        }
                    })
                    .await;
                });
            }
        } else {
            // 非 tokio 上下文（如同步单元测试或工具脚本）退回立即解耦落盘，避免丢失数据
            self.flush_pending();
        }
    }
}

impl ClientKeyManager {
    pub fn new() -> Self {
        Self {
            store: Arc::new(ClientKeyStore::new(
                Inner {
                    entries: HashMap::new(),
                    by_key: HashMap::new(),
                    next_id: 1,
                    version: 0,
                },
                None,
            )),
        }
    }

    /// 配置高频用量写入的尾部防抖合并间隔（`Duration::ZERO` 表示每次解耦立即落盘）。
    #[allow(dead_code)]
    pub fn with_usage_flush_interval(self, interval: Duration) -> Self {
        self.set_usage_flush_interval(interval);
        self
    }

    /// 运行时调整高频用量写入的防抖落盘间隔；切为 `Duration::ZERO` 时立即刷盘一次。
    #[allow(dead_code)]
    pub fn set_usage_flush_interval(&self, interval: Duration) {
        self.store.persist_state.lock().usage_flush_interval = interval;
        if interval.is_zero() {
            self.store.flush_pending();
        }
    }

    /// 显式将内存中尚未落盘的用量与元数据变更同步刷盘（适合优雅停机前调用）。
    #[allow(dead_code)]
    pub fn flush_pending_usage(&self) {
        self.store.flush_pending();
    }

    /// 从文件加载（不存在时返回空管理器）
    pub fn load<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let entries: Vec<ClientKey> = if path.exists() {
            let content = std::fs::read_to_string(&path)?;
            if content.trim().is_empty() {
                Vec::new()
            } else {
                serde_json::from_str(&content)?
            }
        } else {
            Vec::new()
        };

        let mut by_id = HashMap::with_capacity(entries.len());
        let mut max_id = 0u64;
        for ck in entries {
            max_id = max_id.max(ck.id);
            if by_id.insert(ck.id, ck).is_some() {
                tracing::warn!("加载客户端 Key 时发现重复 ID，已保留后出现的记录");
            }
        }
        // 在按 ID 去重后再构建 by_key，保证 by_key 中所有 ID 都在 entries 中存在
        let mut by_key = HashMap::with_capacity(by_id.len());
        for (&id, ck) in &by_id {
            if let Some(prev_id) = by_key.insert(ck.key.clone(), id) {
                tracing::warn!(
                    prev_id,
                    new_id = id,
                    "加载客户端 Key 时发现重复明文 Key，已指向后者"
                );
            }
        }

        Ok(Self {
            store: Arc::new(ClientKeyStore::new(
                Inner {
                    entries: by_id,
                    by_key,
                    next_id: max_id + 1,
                    version: 0,
                },
                Some(path),
            )),
        })
    }

    /// 列表（按 id 升序）
    pub fn list(&self) -> Vec<ClientKey> {
        let inner = self.store.inner.read();
        let mut list: Vec<ClientKey> = inner.entries.values().cloned().collect();
        list.sort_by_key(|k| k.id);
        list
    }

    /// 生成并保存新 Key。
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn create(
        &self,
        name: String,
        description: Option<String>,
        group: Option<String>,
    ) -> ClientKey {
        self.create_with_key(name, description, group, generate_client_key())
    }

    /// 创建并一次性应用全部可选配置（单次加锁、单次原子落盘）。
    pub fn create_configured(
        &self,
        name: String,
        description: Option<String>,
        group: Option<String>,
        options: CreateClientKeyOptions<'_>,
    ) -> ClientKey {
        let plaintext = generate_client_key();
        let (entry, changed) = {
            let mut inner = self.store.inner.write();
            if let Some(&id) = inner.by_key.get(&plaintext) {
                (
                    inner
                        .entries
                        .get(&id)
                        .cloned()
                        .expect("by_key 与 entries 应一致"),
                    false,
                )
            } else {
                let id = inner.next_id;
                inner.next_id += 1;
                let mut entry = ClientKey {
                    id,
                    key: plaintext.clone(),
                    name,
                    description,
                    disabled: false,
                    created_at: Utc::now().to_rfc3339(),
                    last_used_at: None,
                    total_calls: 0,
                    total_successful_calls: 0,
                    billing_mode: options.billing_mode,
                    max_calls: options.max_calls,
                    total_input_tokens: 0,
                    total_output_tokens: 0,
                    total_cache_creation_tokens: 0,
                    total_cache_read_tokens: 0,
                    total_credits: 0.0,
                    max_credits: options
                        .max_credits
                        .filter(|v| v.is_finite() && *v >= 0.0),
                    group: group.filter(|g| !g.trim().is_empty()),
                    policy_mode: None,
                    cache_ratio: None,
                    input_multiplier: None,
                    cache_creation_multiplier: None,
                    cache_read_multiplier: None,
                    target_effective_hit_rate: None,
                    creation_share: None,
                    input_scale: None,
                    output_scale: None,
                    sell_multiplier: options
                        .sell_multiplier
                        .map(normalize_sell_multiplier)
                        .unwrap_or(1.0),
                    hide_credit_fields: options.hide_credit_fields.unwrap_or(false),
                    identity_shield: options.identity_shield,
                    is_system: false,
                };
                if let Some(policy) = options.billing_policy
                    && policy.validate().is_ok()
                {
                    entry.store_billing_policy(policy);
                }
                inner.by_key.insert(plaintext, id);
                inner.entries.insert(id, entry.clone());
                inner.version = inner.version.wrapping_add(1);
                (entry, true)
            }
        };
        if changed {
            self.store.flush_pending();
        }
        entry
    }

    /// 使用指定明文创建 Key；明文已存在时返回原条目。
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn create_with_key(
        &self,
        name: String,
        description: Option<String>,
        group: Option<String>,
        plaintext: String,
    ) -> ClientKey {
        let (entry, changed) = {
            let mut inner = self.store.inner.write();
            if let Some(&id) = inner.by_key.get(&plaintext) {
                (
                    inner
                        .entries
                        .get(&id)
                        .cloned()
                        .expect("by_key 与 entries 应一致"),
                    false,
                )
            } else {
                let id = inner.next_id;
                inner.next_id += 1;
                let entry = ClientKey {
                    id,
                    key: plaintext.clone(),
                    name,
                    description,
                    disabled: false,
                    created_at: Utc::now().to_rfc3339(),
                    last_used_at: None,
                    total_calls: 0,
                    total_successful_calls: 0,
                    billing_mode: BillingMode::default(),
                    max_calls: None,
                    total_input_tokens: 0,
                    total_output_tokens: 0,
                    total_cache_creation_tokens: 0,
                    total_cache_read_tokens: 0,
                    total_credits: 0.0,
                    max_credits: None,
                    group: group.filter(|g| !g.trim().is_empty()),
                    policy_mode: None,
                    cache_ratio: None,
                    input_multiplier: None,
                    cache_creation_multiplier: None,
                    cache_read_multiplier: None,
                    target_effective_hit_rate: None,
                    creation_share: None,
                    input_scale: None,
                    output_scale: None,
                    sell_multiplier: 1.0,
                    hide_credit_fields: false,
                    identity_shield: None,
                    is_system: false,
                };
                inner.by_key.insert(plaintext, id);
                inner.entries.insert(id, entry.clone());
                inner.version = inner.version.wrapping_add(1);
                (entry, true)
            }
        };
        if changed {
            self.store.flush_pending();
        }
        entry
    }

    /// 将 `config.apiKey` 同步为唯一的 `id=0` 系统 Key。配置值变化时保留元数据与统计、
    /// 重新启用新值，并删除与新旧明文冲突的非系统条目，使旧值立即失效。
    pub fn sync_system_key(&self, name: String, description: Option<String>, plaintext: String) {
        let changed = {
            let mut inner = self.store.inner.write();
            let previous_key = inner.entries.get(&0).map(|entry| entry.key.clone());
            let mut changed = false;

            if let Some(entry) = inner.entries.get_mut(&0) {
                if entry.key != plaintext {
                    entry.key = plaintext.clone();
                    entry.disabled = false;
                    changed = true;
                }
                if !entry.is_system {
                    entry.is_system = true;
                    changed = true;
                }
            } else {
                inner.entries.insert(
                    0,
                    ClientKey {
                        id: 0,
                        key: plaintext.clone(),
                        name,
                        description,
                        disabled: false,
                        created_at: Utc::now().to_rfc3339(),
                        last_used_at: None,
                        total_calls: 0,
                        total_successful_calls: 0,
                        billing_mode: BillingMode::default(),
                        max_calls: None,
                        total_input_tokens: 0,
                        total_output_tokens: 0,
                        total_cache_creation_tokens: 0,
                        total_cache_read_tokens: 0,
                        total_credits: 0.0,
                        max_credits: None,
                        group: None,
                        policy_mode: None,
                        cache_ratio: None,
                        input_multiplier: None,
                        cache_creation_multiplier: None,
                        cache_read_multiplier: None,
                        target_effective_hit_rate: None,
                        creation_share: None,
                        input_scale: None,
                        output_scale: None,
                        sell_multiplier: 1.0,
                        hide_credit_fields: false,
                        identity_shield: None,
                        is_system: true,
                    },
                );
                changed = true;
            }

            let entries_before = inner.entries.len();
            inner.entries.retain(|id, entry| {
                *id == 0
                    || (entry.key != plaintext
                        && previous_key
                            .as_deref()
                            .map(|old_key| entry.key != old_key)
                            .unwrap_or(true))
            });
            changed |= inner.entries.len() != entries_before;

            for (id, entry) in inner.entries.iter_mut() {
                if *id != 0 && entry.is_system {
                    entry.is_system = false;
                    changed = true;
                }
            }

            let by_key: HashMap<String, u64> = inner
                .entries
                .iter()
                .map(|(id, entry)| (entry.key.clone(), *id))
                .collect();
            changed |= inner.by_key != by_key;
            inner.by_key = by_key;

            if changed {
                inner.version = inner.version.wrapping_add(1);
            }
            changed
        };
        if changed {
            self.store.flush_pending();
        }
    }

    pub fn delete(&self, id: u64) -> bool {
        let removed = {
            let mut inner = self.store.inner.write();
            // 系统 Key 拒绝删除
            if inner.entries.get(&id).map(|e| e.is_system).unwrap_or(false) {
                return false;
            }
            match inner.entries.remove(&id) {
                Some(e) => {
                    inner.by_key.remove(&e.key);
                    inner.version = inner.version.wrapping_add(1);
                    true
                }
                None => false,
            }
        };
        if removed {
            self.store.flush_pending();
        }
        removed
    }

    pub fn set_disabled(&self, id: u64, disabled: bool) -> bool {
        let updated = {
            let mut inner = self.store.inner.write();
            match inner.entries.get_mut(&id) {
                Some(e) => {
                    e.disabled = disabled;
                    inner.version = inner.version.wrapping_add(1);
                    true
                }
                None => false,
            }
        };
        if updated {
            self.store.flush_pending();
        }
        updated
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn update_meta(
        &self,
        id: u64,
        name: Option<String>,
        description: Option<Option<String>>,
        group: Option<Option<String>>,
        billing: Option<(BillingMode, Option<u64>)>,
    ) -> bool {
        self.update_configured(
            id,
            UpdateClientKeyPatch {
                name,
                description,
                group,
                billing,
                ..Default::default()
            },
        )
    }

    /// 一次性更新客户端 Key 的元数据与计费/开关字段（单次加锁、单次原子落盘）。
    pub fn update_configured(&self, id: u64, patch: UpdateClientKeyPatch<'_>) -> bool {
        if let Some(policy) = patch.billing_policy
            && policy.validate().is_err()
        {
            return false;
        }
        if let Some(Some(v)) = patch.sell_multiplier
            && (!v.is_finite() || v < 0.0)
        {
            return false;
        }
        let updated = {
            let mut inner = self.store.inner.write();
            match inner.entries.get_mut(&id) {
                Some(e) => {
                    if let Some(n) = patch.name {
                        e.name = n;
                    }
                    if let Some(d) = patch.description {
                        e.description = d;
                    }
                    if let Some(g) = patch.group {
                        e.group = g.filter(|s| !s.trim().is_empty());
                    }
                    if let Some((mode, max_calls)) = patch.billing {
                        e.billing_mode = mode;
                        e.max_calls = max_calls;
                    }
                    if let Some(policy) = patch.billing_policy {
                        e.store_billing_policy(policy);
                    }
                    if let Some(sell_multiplier) = patch.sell_multiplier {
                        e.sell_multiplier = sell_multiplier.unwrap_or(1.0);
                    }
                    if let Some(hide) = patch.hide_credit_fields {
                        e.hide_credit_fields = hide;
                    }
                    if let Some(identity_shield) = patch.identity_shield {
                        e.identity_shield = identity_shield;
                    }
                    inner.version = inner.version.wrapping_add(1);
                    true
                }
                None => false,
            }
        };
        if updated {
            self.store.flush_pending();
        }
        updated
    }

    /// 返回指定 Key 绑定的分组名（None 表示未绑定或 Key 不存在）
    pub fn group_of(&self, id: u64) -> Option<String> {
        let legacy = self
            .store
            .inner
            .read()
            .entries
            .get(&id)
            .and_then(|e| e.group.clone());
        Some(normalize_group_scope(None, legacy))
    }

    /// 返回该 Key 的下游计费策略；Key 不存在时为原始模式。
    pub fn billing_policy_of(&self, id: u64) -> BillingPolicy {
        self.store
            .inner
            .read()
            .entries
            .get(&id)
            .map(ClientKey::billing_policy)
            .unwrap_or_default()
    }

    pub fn sell_multiplier_of(&self, id: u64) -> f64 {
        self.store
            .inner
            .read()
            .entries
            .get(&id)
            .map(|entry| normalize_sell_multiplier(entry.sell_multiplier))
            .unwrap_or(1.0)
    }

    pub fn hide_credit_fields_of(&self, id: u64) -> bool {
        self.store
            .inner
            .read()
            .entries
            .get(&id)
            .map(|entry| entry.hide_credit_fields)
            .unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn set_hide_credit_fields(&self, id: u64, hide: bool) -> bool {
        self.update_configured(
            id,
            UpdateClientKeyPatch {
                hide_credit_fields: Some(hide),
                ..Default::default()
            },
        )
    }

    pub fn identity_shield_of(&self, id: u64) -> Option<bool> {
        self.store
            .inner
            .read()
            .entries
            .get(&id)
            .and_then(|entry| entry.identity_shield)
    }

    #[allow(dead_code)]
    pub fn set_identity_shield(&self, id: u64, identity_shield: Option<bool>) -> bool {
        self.update_configured(
            id,
            UpdateClientKeyPatch {
                identity_shield: Some(identity_shield),
                ..Default::default()
            },
        )
    }

    /// 列出所有当前被引用的分组名（仅去重，不带计数）。
    pub fn used_group_names(&self) -> Vec<String> {
        let inner = self.store.inner.read();
        let mut set: std::collections::HashSet<String> = std::collections::HashSet::new();
        for e in inner.entries.values() {
            if let Some(g) = &e.group {
                for group in split_group_scope(Some(g)) {
                    set.insert(group);
                }
            }
        }
        let mut list: Vec<String> = set.into_iter().collect();
        list.sort();
        list
    }

    /// 统计指定分组被多少把 Key 绑定（用于分组管理页 / 删除前提示）。
    pub fn count_with_group(&self, group: &str) -> usize {
        self.store
            .inner
            .read()
            .entries
            .values()
            .filter(|e| split_group_scope(e.group.as_deref()).iter().any(|g| g == group))
            .count()
    }

    /// 指定 id 的 Key 是否为系统 Key（不存在也返回 false）。
    pub fn is_system(&self, id: u64) -> bool {
        self.store
            .inner
            .read()
            .entries
            .get(&id)
            .map(|e| e.is_system)
            .unwrap_or(false)
    }

    /// 把所有引用 `old` 的 Key 的 group 字段改为 `new`（分组改名级联用，自动去重）。
    /// 返回受影响的 Key 数。
    pub fn rename_group(&self, old: &str, new: &str) -> usize {
        let affected = {
            let mut inner = self.store.inner.write();
            let mut affected = 0usize;
            for entry in inner.entries.values_mut() {
                let groups = split_group_scope(entry.group.as_deref());
                if groups.iter().any(|g| g == old) {
                    let renamed: Vec<String> = groups
                        .into_iter()
                        .map(|g| if g == old { new.to_string() } else { g })
                        .collect();
                    entry.group = Some(normalize_group_scope(Some(renamed), None));
                    affected += 1;
                }
            }
            if affected > 0 {
                inner.version = inner.version.wrapping_add(1);
            }
            affected
        };
        if affected > 0 {
            self.store.flush_pending();
        }
        affected
    }

    /// 把所有引用 `name` 的 Key 的 group 字段清空（强删分组级联用）。
    /// 返回受影响的 Key 数。
    pub fn clear_group(&self, name: &str) -> usize {
        let affected = {
            let mut inner = self.store.inner.write();
            let mut affected = 0usize;
            for entry in inner.entries.values_mut() {
                let groups = split_group_scope(entry.group.as_deref());
                if groups.iter().any(|g| g == name) {
                    let kept: Vec<String> = groups.into_iter().filter(|g| g != name).collect();
                    entry.group = Some(normalize_group_scope(Some(kept), None));
                    affected += 1;
                }
            }
            if affected > 0 {
                inner.version = inner.version.wrapping_add(1);
            }
            affected
        };
        if affected > 0 {
            self.store.flush_pending();
        }
        affected
    }

    /// 生成新明文并保留 id、元数据、分组、统计及状态；旧明文立即失效。
    /// 系统 Key 的调用方必须同步 `config.apiKey`，否则重启时配置值会覆盖轮换结果。
    pub fn rotate(&self, id: u64) -> Option<ClientKey> {
        let new_key = generate_client_key();
        let snapshot = {
            let mut inner = self.store.inner.write();
            let old_key = inner.entries.get(&id).map(|e| e.key.clone())?;
            inner.by_key.remove(&old_key);
            let entry = inner.entries.get_mut(&id)?;
            entry.key = new_key.clone();
            let snapshot = entry.clone();
            inner.by_key.insert(new_key, id);
            inner.version = inner.version.wrapping_add(1);
            snapshot
        };
        self.store.flush_pending();
        Some(snapshot)
    }

    /// 重置计数（保留 Key 与名称）
    pub fn reset_stats(&self, id: u64) -> bool {
        let updated = {
            let mut inner = self.store.inner.write();
            match inner.entries.get_mut(&id) {
                Some(e) => {
                    e.total_calls = 0;
                    e.total_successful_calls = 0;
                    e.total_input_tokens = 0;
                    e.total_output_tokens = 0;
                    e.total_cache_creation_tokens = 0;
                    e.total_cache_read_tokens = 0;
                    e.total_credits = 0.0;
                    inner.version = inner.version.wrapping_add(1);
                    true
                }
                None => false,
            }
        };
        if updated {
            self.store.flush_pending();
        }
        updated
    }

    /// 不校验前缀，常量时间匹配所有启用 Key；命中后更新使用记录。
    ///
    /// 仅返回命中的 Key id（不含额度判定）。需要额度拦截时用 [`Self::verify_and_touch_ex`]。
    #[allow(dead_code)] // 保留的兼容接口，生产路径已切换到 verify_and_touch_ex
    pub fn verify_and_touch(&self, presented: &str) -> Option<u64> {
        match self.verify_and_touch_ex(presented) {
            KeyAuth::Ok(id) => Some(id),
            // 兼容旧语义：超额与未命中都视为 None
            KeyAuth::OverLimit { .. } | KeyAuth::CallsOverLimit { .. } | KeyAuth::NotFound => None,
        }
    }

    /// 常量时间匹配所有启用 Key；命中后按计费模式检查积分或有效调用上限，
    /// 否则累加调用次数并返回 [`KeyAuth::Ok`]。
    pub fn verify_and_touch_ex(&self, presented: &str) -> KeyAuth {
        let mut inner = self.store.inner.write();
        let mut hit_id: Option<u64> = None;
        for (id, ck) in inner.entries.iter() {
            if ck.disabled {
                continue;
            }
            if ck.key.as_bytes().ct_eq(presented.as_bytes()).into() {
                hit_id = Some(*id);
                // 不 break，继续完整扫描以保持常量时间
            }
        }
        let Some(id) = hit_id else {
            return KeyAuth::NotFound;
        };
        if let Some(entry) = inner.entries.get_mut(&id) {
            match entry.billing_mode {
                BillingMode::Credits => {
                    if let Some(limit) = entry
                        .max_credits
                        .filter(|limit| entry.total_credits >= *limit)
                    {
                        return KeyAuth::OverLimit {
                            id,
                            used: entry.total_credits,
                            limit,
                        };
                    }
                }
                BillingMode::Calls => {
                    if let Some(limit) = entry
                        .max_calls
                        .filter(|limit| entry.total_successful_calls >= *limit)
                    {
                        return KeyAuth::CallsOverLimit {
                            id,
                            used: entry.total_successful_calls,
                            limit,
                        };
                    }
                }
            }
            entry.total_calls += 1;
            entry.last_used_at = Some(Utc::now().to_rfc3339());
            inner.version = inner.version.wrapping_add(1);
        }
        // 不在每次请求都落盘（高频写入），由 record_usage / 定期 flush 持久化
        KeyAuth::Ok(id)
    }

    /// 设置或清除单个 Key 的积分使用上限。`None` 表示取消限制。
    ///
    /// 传入 `Some(v)` 时会归一为非负有限值；小于 0 或非有限值一律拒绝为无效。
    /// 返回 `false` 表示 Key 不存在或入参非法。
    pub fn set_max_credits(&self, id: u64, max_credits: Option<f64>) -> bool {
        if let Some(v) = max_credits {
            if !v.is_finite() || v < 0.0 {
                return false;
            }
        }
        let updated = {
            let mut inner = self.store.inner.write();
            match inner.entries.get_mut(&id) {
                Some(e) => {
                    e.max_credits = max_credits;
                    inner.version = inner.version.wrapping_add(1);
                    true
                }
                None => false,
            }
        };
        if updated {
            self.store.flush_pending();
        }
        updated
    }

    /// 设置 Key 的计费策略。策略非法（见 [`BillingPolicy::validate`]）或 Key 不存在时返回 `false`。
    #[allow(dead_code)]
    pub fn set_billing_policy(&self, id: u64, policy: &BillingPolicy) -> bool {
        self.update_configured(
            id,
            UpdateClientKeyPatch {
                billing_policy: Some(policy),
                ..Default::default()
            },
        )
    }

    /// 设置卖出倍率（只用于内部销售统计）；`None` 恢复为 1。
    #[allow(dead_code)]
    pub fn set_sell_multiplier(&self, id: u64, sell_multiplier: Option<f64>) -> bool {
        self.update_configured(
            id,
            UpdateClientKeyPatch {
                sell_multiplier: Some(sell_multiplier),
                ..Default::default()
            },
        )
    }

    /// 成功结算时累计用量；内部压缩轮次保留用量但不重复计次。
    ///
    /// 内存计数立即生效；磁盘持久化按 `usage_flush_interval` 尾部防抖合批落盘，
    /// 管理写操作及 Drop/停机时会自动立即刷盘。
    pub fn record_usage(&self, usage: &UsageRecord, count_call: bool) {
        let target_version = {
            let mut inner = self.store.inner.write();
            if let Some(entry) = inner.entries.get_mut(&usage.key_id) {
                if count_call {
                    entry.total_successful_calls = entry.total_successful_calls.saturating_add(1);
                }
                entry.total_input_tokens =
                    entry.total_input_tokens.saturating_add(usage.input_tokens);
                entry.total_output_tokens =
                    entry.total_output_tokens.saturating_add(usage.output_tokens);
                entry.total_cache_creation_tokens = entry
                    .total_cache_creation_tokens
                    .saturating_add(usage.cache_creation_tokens);
                entry.total_cache_read_tokens = entry
                    .total_cache_read_tokens
                    .saturating_add(usage.cache_read_tokens);
                if usage.credits.is_finite() && usage.credits > 0.0 {
                    entry.total_credits += usage.credits;
                }
                entry.last_used_at = Some(Utc::now().to_rfc3339());
                inner.version = inner.version.wrapping_add(1);
                Some(inner.version)
            } else {
                None
            }
        };
        if let Some(version) = target_version {
            self.store.schedule_usage_flush(version);
        }
    }

    pub fn record_successful_call(&self, id: u64) {
        let target_version = {
            let mut inner = self.store.inner.write();
            if let Some(entry) = inner.entries.get_mut(&id) {
                entry.total_successful_calls = entry.total_successful_calls.saturating_add(1);
                entry.last_used_at = Some(Utc::now().to_rfc3339());
                inner.version = inner.version.wrapping_add(1);
                Some(inner.version)
            } else {
                None
            }
        };
        if let Some(version) = target_version {
            self.store.schedule_usage_flush(version);
        }
    }

    /// 获取统计后的 active Key 数（未禁用）
    pub fn active_count(&self) -> usize {
        self.store
            .inner
            .read()
            .entries
            .values()
            .filter(|e| !e.disabled)
            .count()
    }
}

/// 规范化 Key 的分组 scope：default 始终包含，额外分组用 `|` 连接以兼容
/// 旧版单字符串 `group` 持久化字段。
pub fn normalize_group_scope(groups: Option<Vec<String>>, legacy: Option<String>) -> String {
    let mut out = vec!["default".to_string()];
    let mut add = |value: String| {
        let value = value.trim().to_string();
        if !value.is_empty() && !out.iter().any(|g| g == &value) {
            out.push(value);
        }
    };
    if let Some(values) = groups {
        for value in values { add(value); }
    }
    if let Some(value) = legacy {
        for part in value.split('|') { add(part.to_string()); }
    }
    out.join("|")
}

pub fn split_group_scope(scope: Option<&str>) -> Vec<String> {
    let scope = scope.unwrap_or("default");
    let mut out: Vec<String> = scope
        .split('|')
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if out.is_empty() { out.push("default".to_string()); }
    if !out.iter().any(|g| g == "default") { out.insert(0, "default".to_string()); }
    out
}

impl Default for ClientKeyManager {
    fn default() -> Self {
        Self::new()
    }
}

fn is_false(b: &bool) -> bool {
    !b
}

fn default_one_f64() -> f64 {
    1.0
}

fn is_one_f64(v: &f64) -> bool {
    (*v - 1.0).abs() < f64::EPSILON
}

pub fn normalize_sell_multiplier(v: f64) -> f64 {
    if v.is_finite() && v >= 0.0 { v } else { 1.0 }
}

/// 生成 `sk-` 前缀 + 32 位 base62 密码学安全随机字符串。
///
/// 使用 `uuid::Uuid::new_v4()`（底层为由操作系统熵源初始化的 ChaCha CSPRNG），
/// 跳过固定的 version/variant 字节（索引 6 与 8）并用 `b < 248` 拒绝采样消除取模偏差，
/// 避免非密码学 PRNG（`fastrand`）导致的密钥可预测风险。
pub fn generate_client_key() -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const TARGET_LEN: usize = 32;
    let mut body = String::with_capacity(TARGET_LEN);
    while body.len() < TARGET_LEN {
        let bytes = *uuid::Uuid::new_v4().as_bytes();
        for (idx, b) in bytes.into_iter().enumerate() {
            if idx == 6 || idx == 8 {
                continue;
            }
            if b < 248 {
                body.push(CHARSET[(b % 62) as usize] as char);
                if body.len() == TARGET_LEN {
                    break;
                }
            }
        }
    }
    format!("sk-{}", body)
}

/// 脱敏展示：长 Key 保留前 8 个字符（含前缀）和后 4 个字符；短 Key（<=12 字符）同样强制掩码，绝不原样回显明文。
pub fn mask_client_key(key: &str) -> String {
    let char_count = key.chars().count();
    match char_count {
        0 => String::new(),
        1..=4 => "****".to_string(),
        5..=12 => {
            let start: String = key.chars().take(2).collect();
            let end: String = key.chars().skip(char_count - 1).collect();
            format!("{start}***{end}")
        }
        _ => {
            let start: String = key.chars().take(8).collect();
            let end: String = key.chars().skip(char_count - 4).collect();
            format!("{start}...{end}")
        }
    }
}

pub fn default_path_in(dir: &Path) -> PathBuf {
    dir.join("client_api_keys.json")
}

pub type SharedClientKeyManager = Arc<ClientKeyManager>;

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(
        key_id: u64,
        input_tokens: u64,
        output_tokens: u64,
        cache_creation_tokens: u64,
        cache_read_tokens: u64,
        credits: f64,
    ) -> UsageRecord {
        UsageRecord {
            ts: Utc::now().to_rfc3339(),
            key_id,
            credential_id: 1,
            model: "test-model".into(),
            input_tokens,
            output_tokens,
            cache_creation_tokens,
            cache_read_tokens,
            credits,
            duration_ms: 0,
            status: "success".into(),
            ..Default::default()
        }
    }

    #[test]
    fn create_and_verify() {
        let mgr = ClientKeyManager::new();
        let entry = mgr.create("test".to_string(), None, None);
        assert!(entry.key.starts_with("sk-"));
        assert_eq!(mgr.verify_and_touch(&entry.key), Some(entry.id));
        assert_eq!(mgr.verify_and_touch("nope"), None);
    }

    #[test]
    fn disabled_key_rejected() {
        let mgr = ClientKeyManager::new();
        let entry = mgr.create("test".to_string(), None, None);
        mgr.set_disabled(entry.id, true);
        assert_eq!(mgr.verify_and_touch(&entry.key), None);
        mgr.set_disabled(entry.id, false);
        assert_eq!(mgr.verify_and_touch(&entry.key), Some(entry.id));
    }

    #[test]
    fn record_usage_accumulates() {
        let mgr = ClientKeyManager::new();
        let entry = mgr.create("test".to_string(), None, None);
        mgr.record_usage(&usage(entry.id, 100, 50, 0, 0, 0.0), true);
        mgr.record_usage(&usage(entry.id, 200, 30, 5, 10, 1.5), true);
        let list = mgr.list();
        let e = list.iter().find(|x| x.id == entry.id).unwrap();
        assert_eq!(e.total_input_tokens, 300);
        assert_eq!(e.total_output_tokens, 80);
        assert_eq!(e.total_cache_creation_tokens, 5);
        assert_eq!(e.total_cache_read_tokens, 10);
        assert_eq!(e.total_successful_calls, 2);
    }

    #[test]
    fn calls_billing_uses_successful_requests_not_auth_attempts_or_credits() {
        let manager = ClientKeyManager::new();
        let entry = manager.create("calls".into(), None, None);
        assert!(manager.update_meta(
            entry.id,
            None,
            None,
            None,
            Some((BillingMode::Calls, Some(2)))
        ));
        assert!(manager.set_max_credits(entry.id, Some(0.0)));
        for _ in 0..4 {
            assert_eq!(
                manager.verify_and_touch_ex(&entry.key),
                KeyAuth::Ok(entry.id)
            );
        }
        manager.record_usage(&usage(entry.id, 10, 20, 0, 0, 50.0), false);
        assert_eq!(manager.list()[0].total_successful_calls, 0);
        manager.record_usage(&usage(entry.id, 10, 20, 0, 0, 50.0), true);
        assert_eq!(
            manager.verify_and_touch_ex(&entry.key),
            KeyAuth::Ok(entry.id)
        );
        manager.record_usage(&usage(entry.id, 0, 0, 0, 0, 0.0), true);
        assert_eq!(
            manager.verify_and_touch_ex(&entry.key),
            KeyAuth::CallsOverLimit {
                id: entry.id,
                used: 2,
                limit: 2,
            }
        );
        assert_eq!(manager.verify_and_touch(&entry.key), None);
        let snapshot = manager.list().remove(0);
        assert_eq!(snapshot.total_calls, 5);
        assert_eq!(snapshot.total_successful_calls, 2);
        assert_eq!(snapshot.total_credits, 100.0);

        let rotated = manager.rotate(entry.id).unwrap();
        assert_eq!(rotated.total_successful_calls, 2);
        assert_eq!(rotated.billing_mode, BillingMode::Calls);
        assert_eq!(rotated.max_calls, Some(2));
        assert!(manager.reset_stats(entry.id));
        assert_eq!(manager.list()[0].total_successful_calls, 0);
        assert_eq!(
            manager.verify_and_touch_ex(&rotated.key),
            KeyAuth::Ok(entry.id)
        );
    }

    #[test]
    fn calls_billing_zero_unlimited_and_mode_switch_keep_counters() {
        let manager = ClientKeyManager::new();
        let entry = manager.create("calls".into(), None, None);
        assert!(manager.update_meta(
            entry.id,
            None,
            None,
            None,
            Some((BillingMode::Calls, Some(0)))
        ));
        assert_eq!(
            manager.verify_and_touch_ex(&entry.key),
            KeyAuth::CallsOverLimit {
                id: entry.id,
                used: 0,
                limit: 0,
            }
        );
        assert!(manager.update_meta(entry.id, None, None, None, Some((BillingMode::Calls, None))));
        assert_eq!(
            manager.verify_and_touch_ex(&entry.key),
            KeyAuth::Ok(entry.id)
        );
        manager.record_usage(&usage(entry.id, 1, 1, 0, 0, 2.0), true);
        assert!(manager.set_max_credits(entry.id, Some(1.0)));
        assert!(manager.update_meta(
            entry.id,
            None,
            None,
            None,
            Some((BillingMode::Credits, None))
        ));
        assert_eq!(
            manager.verify_and_touch_ex(&entry.key),
            KeyAuth::OverLimit {
                id: entry.id,
                used: 2.0,
                limit: 1.0,
            }
        );
        assert!(manager.update_meta(
            entry.id,
            None,
            None,
            None,
            Some((BillingMode::Calls, Some(1)))
        ));
        assert_eq!(
            manager.verify_and_touch_ex(&entry.key),
            KeyAuth::CallsOverLimit {
                id: entry.id,
                used: 1,
                limit: 1,
            }
        );
    }

    #[test]
    fn calls_billing_persists_and_legacy_keys_keep_credit_billing() {
        let path =
            std::env::temp_dir().join(format!("client-key-billing-{}.json", uuid::Uuid::new_v4()));
        let manager = ClientKeyManager::load(&path).unwrap();
        let entry = manager.create("calls".into(), None, None);
        assert!(manager.update_meta(
            entry.id,
            None,
            None,
            None,
            Some((BillingMode::Calls, Some(1)))
        ));
        manager.record_usage(&usage(entry.id, 1, 1, 0, 0, 0.0), true);
        let reloaded = ClientKeyManager::load(&path).unwrap();
        assert_eq!(
            reloaded.verify_and_touch_ex(&entry.key),
            KeyAuth::CallsOverLimit {
                id: entry.id,
                used: 1,
                limit: 1,
            }
        );
        std::fs::remove_file(path).unwrap();

        let mut legacy = serde_json::to_value(entry).unwrap();
        for field in ["billingMode", "maxCalls", "totalSuccessfulCalls"] {
            legacy.as_object_mut().unwrap().remove(field);
        }
        legacy["totalCalls"] = serde_json::json!(123);
        let restored: ClientKey = serde_json::from_value(legacy).unwrap();
        assert_eq!(restored.billing_mode, BillingMode::Credits);
        assert_eq!(restored.max_calls, None);
        assert_eq!(restored.total_successful_calls, 0);
        assert_eq!(restored.total_calls, 123);
    }

    #[tokio::test]
    async fn calls_billing_admin_create_update_and_list() {
        use super::super::{handlers, middleware::AdminState, types::*};
        use axum::{
            Json,
            body::to_bytes,
            extract::{Path, Query, State},
            http::StatusCode,
            response::IntoResponse,
        };
        use serde_json::{Value, json};

        let manager = Arc::new(ClientKeyManager::new());
        let tokens = Arc::new(
            crate::kiro::token_manager::MultiTokenManager::new(
                crate::model::config::Config::default(),
                Vec::new(),
                None,
                None,
                false,
            )
            .unwrap(),
        );
        let state = AdminState::new(
            "fixture-admin",
            crate::admin::AdminService::new(tokens, Vec::new()),
            manager.clone(),
            Arc::new(crate::admin::usage_stats::UsageAggregator::new()),
            Arc::new(crate::admin::trace_db::TraceStore::open_in_memory().unwrap()),
            Arc::new(crate::admin::groups::GroupManager::new()),
        );
        let payload =
            serde_json::from_value(json!({"name": "calls", "billingMode": "calls", "maxCalls": 2}))
                .unwrap();
        let response = handlers::create_client_key(State(state.clone()), Json(payload))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let created: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let id = created["id"].as_u64().unwrap();
        assert_eq!(manager.list()[0].billing_mode, BillingMode::Calls);
        assert_eq!(manager.list()[0].max_calls, Some(2));

        for (payload, expected_limit) in [
            (json!({"billingMode": "calls", "maxCalls": 0}), Some(0)),
            (json!({"billingMode": "calls", "maxCalls": null}), None),
        ] {
            let response = handlers::update_client_key(
                State(state.clone()),
                Path(id),
                Json(serde_json::from_value(payload).unwrap()),
            )
            .await
            .into_response();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(manager.list()[0].max_calls, expected_limit);
        }
        let response = handlers::update_client_key(
            State(state.clone()),
            Path(id),
            Json(serde_json::from_value(json!({"name": "renamed"})).unwrap()),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(manager.list()[0].billing_mode, BillingMode::Calls);
        let response = handlers::update_client_key(
            State(state.clone()),
            Path(id),
            Json(serde_json::from_value(json!({"maxCalls": 5})).unwrap()),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(manager.list()[0].max_calls, None);
        let response = handlers::update_client_key(
            State(state.clone()),
            Path(id + 1),
            Json(serde_json::from_value(json!({"billingMode": "calls", "maxCalls": 5})).unwrap()),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let response = handlers::list_client_keys(State(state), Query(ClientKeysQuery::default()))
            .await
            .into_response();
        let listed: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(listed["keys"][0]["billingMode"], "calls");
        assert_eq!(listed["keys"][0]["totalSuccessfulCalls"], 0);
        assert!(listed["keys"][0].get("key").is_none());
        assert!(listed["keys"][0].get("maskedKey").is_some());

        for max_calls in [json!(-1), json!(1.5), json!("10")] {
            assert!(
                serde_json::from_value::<CreateClientKeyRequest>(
                    json!({"name": "invalid", "billingMode": "calls", "maxCalls": max_calls})
                )
                .is_err()
            );
            assert!(
                serde_json::from_value::<UpdateClientKeyRequest>(
                    json!({"billingMode": "calls", "maxCalls": max_calls})
                )
                .is_err()
            );
        }
        assert!(
            serde_json::from_value::<CreateClientKeyRequest>(
                json!({"name": "invalid", "billingMode": "typo"})
            )
            .is_err()
        );
        let legacy: CreateClientKeyRequest =
            serde_json::from_value(json!({"name": "legacy"})).unwrap();
        assert_eq!(legacy.billing_mode, BillingMode::Credits);
    }

    #[test]
    fn max_credits_blocks_when_exceeded() {
        let mgr = ClientKeyManager::new();
        let entry = mgr.create("test".to_string(), None, None);
        assert!(mgr.set_max_credits(entry.id, Some(2.0)));

        // 未超额：正常放行
        assert_eq!(mgr.verify_and_touch_ex(&entry.key), KeyAuth::Ok(entry.id));

        // 累计到达上限后拒绝
        mgr.record_usage(&usage(entry.id, 0, 0, 0, 0, 2.5), true);
        match mgr.verify_and_touch_ex(&entry.key) {
            KeyAuth::OverLimit { id, used, limit } => {
                assert_eq!(id, entry.id);
                assert!((used - 2.5).abs() < 1e-9);
                assert!((limit - 2.0).abs() < 1e-9);
            }
            other => panic!("expected OverLimit, got {other:?}"),
        }
        // 旧接口兼容：超额返回 None
        assert_eq!(mgr.verify_and_touch(&entry.key), None);

        // 重置统计后恢复放行
        assert!(mgr.reset_stats(entry.id));
        assert_eq!(mgr.verify_and_touch_ex(&entry.key), KeyAuth::Ok(entry.id));

        // 清除上限：不再拦截
        mgr.record_usage(&usage(entry.id, 0, 0, 0, 0, 999.0), true);
        assert!(mgr.set_max_credits(entry.id, None));
        assert_eq!(mgr.verify_and_touch_ex(&entry.key), KeyAuth::Ok(entry.id));
    }

    #[test]
    fn set_max_credits_rejects_invalid() {
        let mgr = ClientKeyManager::new();
        let entry = mgr.create("test".to_string(), None, None);
        assert!(!mgr.set_max_credits(entry.id, Some(-1.0)));
        assert!(!mgr.set_max_credits(entry.id, Some(f64::NAN)));
        assert!(!mgr.set_max_credits(999, Some(5.0)));
        assert!(mgr.set_max_credits(entry.id, Some(0.0)));
    }

    #[test]
    fn billing_policy_defaults_to_raw_and_round_trips() {
        let mgr = ClientKeyManager::new();
        let entry = mgr.create("test".to_string(), None, None);
        assert_eq!(mgr.billing_policy_of(entry.id), BillingPolicy::default());
        assert_eq!(mgr.billing_policy_of(999), BillingPolicy::default());

        let inflate = BillingPolicy {
            mode: PolicyBillingMode::Inflate,
            composition: Composition::TargetHitRate(0.8),
            creation_share: Some(0.3),
            input_scale: 1.2,
            output_scale: 1.0,
            ..Default::default()
        };
        assert!(mgr.set_billing_policy(entry.id, &inflate));
        assert_eq!(mgr.billing_policy_of(entry.id), inflate);

        // 落盘格式区分配额模式 billingMode 与下游策略 policyMode，且兼容读取旧版 billingMode
        let json = serde_json::to_value(&mgr.list()[0]).unwrap();
        assert_eq!(json["billingMode"], "credits");
        assert_eq!(json["policyMode"], "inflate");
        assert_eq!(json["targetEffectiveHitRate"], 0.8);
        assert_eq!(json["inputScale"], 1.2);
        assert!(json.get("cacheRatio").is_none());

        let mut legacy_policy_json = json.clone();
        legacy_policy_json.as_object_mut().unwrap().remove("policyMode");
        legacy_policy_json["billingMode"] = serde_json::json!("inflate");
        let migrated: ClientKey = serde_json::from_value(legacy_policy_json).unwrap();
        assert_eq!(migrated.billing_mode, BillingMode::Credits);
        assert_eq!(migrated.policy_mode, Some(PolicyBillingMode::Inflate));
        assert_eq!(migrated.billing_policy(), inflate);

        // 切回原始：构成字段全部清除
        assert!(mgr.set_billing_policy(entry.id, &BillingPolicy::default()));
        let json = serde_json::to_value(&mgr.list()[0]).unwrap();
        assert_eq!(json["policyMode"], "raw");
        assert!(json.get("targetEffectiveHitRate").is_none());
        assert!(json.get("inputScale").is_none());
    }

    #[test]
    fn invalid_billing_policy_is_rejected() {
        let mgr = ClientKeyManager::new();
        let entry = mgr.create("test".to_string(), None, None);
        let bad = [
            BillingPolicy {
                mode: PolicyBillingMode::Redistribute,
                composition: Composition::TargetHitRate(1.5),
                ..Default::default()
            },
            BillingPolicy {
                mode: PolicyBillingMode::Inflate,
                input_scale: 0.5,
                ..Default::default()
            },
            BillingPolicy {
                mode: PolicyBillingMode::LegacyMultipliers,
                ..Default::default()
            },
        ];
        for policy in bad {
            assert!(!mgr.set_billing_policy(entry.id, &policy), "{policy:?}");
        }
        assert_eq!(mgr.billing_policy_of(entry.id), BillingPolicy::default());
    }

    /// 升级前写入的旧配置按旧版优先级推导，计费结果不变。
    #[test]
    fn legacy_billing_fields_map_to_equivalent_policy() {
        let key = |extra: serde_json::Value| -> ClientKey {
            let mut base = serde_json::json!({
                "id": 1, "key": "sk-x", "name": "old", "createdAt": "2026-01-01T00:00:00Z"
            });
            base.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value(base).unwrap()
        };

        assert_eq!(key(serde_json::json!({})).billing_policy(), BillingPolicy::default());

        let ratio = key(serde_json::json!({"cacheRatio": 0.5})).billing_policy();
        assert_eq!(ratio.mode, PolicyBillingMode::Redistribute);
        assert_eq!(ratio.composition, Composition::ScaleCache(0.5));

        // 目标命中率优先于分类倍率
        let target = key(serde_json::json!({
            "targetEffectiveHitRate": 0.8, "inputMultiplier": 1.2
        }))
        .billing_policy();
        assert_eq!(target.mode, PolicyBillingMode::Redistribute);
        assert_eq!(target.composition, Composition::TargetHitRate(0.8));

        // 分类倍率优先于缓存系数（旧版同样只认倍率）
        let legacy = key(serde_json::json!({
            "cacheRatio": 0.5, "inputMultiplier": 1.2, "cacheReadMultiplier": 2.0
        }))
        .billing_policy();
        assert_eq!(legacy.mode, PolicyBillingMode::LegacyMultipliers);
        assert_eq!(legacy.composition, Composition::Keep);
        assert_eq!(legacy.legacy.input, 1.2);
        assert_eq!(legacy.legacy.creation, 1.0);
        assert_eq!(legacy.legacy.read, 2.0);
    }

    #[test]
    fn mask_format() {
        assert_eq!(mask_client_key("sk-abcdefghijklmnop"), "sk-abcde...mnop");
        assert_eq!(mask_client_key("short"), "sh***t");
        assert_eq!(mask_client_key("abc"), "****");
        assert_eq!(mask_client_key(""), "");
        assert_eq!(mask_client_key("密钥🔐测试abcdefgh"), "密钥🔐测试abc...efgh");
    }

    #[test]
    fn rotate_replaces_key_but_keeps_metadata_and_stats() {
        let mgr = ClientKeyManager::new();
        let entry = mgr.create("kb".to_string(), Some("desc".into()), Some("groupA".into()));
        mgr.record_usage(&usage(entry.id, 100, 50, 5, 10, 1.5), true);
        let old_key = entry.key.clone();
        let rotated = mgr.rotate(entry.id).expect("rotate should succeed");
        assert_ne!(rotated.key, old_key);
        assert!(rotated.key.starts_with("sk-"));
        assert_eq!(rotated.id, entry.id);
        assert_eq!(rotated.name, "kb");
        assert_eq!(rotated.description.as_deref(), Some("desc"));
        assert_eq!(rotated.group.as_deref(), Some("groupA"));
        assert_eq!(rotated.total_input_tokens, 100);
        assert_eq!(rotated.total_output_tokens, 50);
        assert_eq!(mgr.verify_and_touch(&old_key), None);
        assert_eq!(mgr.verify_and_touch(&rotated.key), Some(entry.id));
    }

    #[test]
    fn rotate_unknown_id_returns_none() {
        let mgr = ClientKeyManager::new();
        assert!(mgr.rotate(999).is_none());
    }

    #[test]
    fn sync_system_key_uses_id_zero() {
        let mgr = ClientKeyManager::new();
        mgr.sync_system_key("默认密钥".into(), None, "custom-api-key".into());
        assert!(mgr.is_system(0));
        assert_eq!(mgr.list().first().map(|k| k.id), Some(0));
        assert_eq!(mgr.verify_and_touch("custom-api-key"), Some(0));
        mgr.sync_system_key("默认密钥".into(), None, "custom-api-key".into());
        assert_eq!(mgr.list().iter().filter(|k| k.is_system).count(), 1);
    }

    #[test]
    fn sync_system_key_replaces_config_value_and_revokes_old_key() {
        let mgr = ClientKeyManager::new();
        mgr.sync_system_key("默认密钥".into(), Some("初始描述".into()), "custom-a".into());
        mgr.update_meta(
            0,
            Some("保留名称".into()),
            Some(Some("保留描述".into())),
            Some(Some("group-a".into())),
            None,
        );
        mgr.record_usage(&usage(0, 100, 50, 5, 10, 1.5), true);
        assert_eq!(mgr.verify_and_touch("custom-a"), Some(0));
        mgr.set_disabled(0, true);

        let conflicting = mgr.create_with_key(
            "冲突密钥".into(),
            None,
            None,
            "custom-b".into(),
        );
        assert_ne!(conflicting.id, 0);

        mgr.sync_system_key("默认密钥".into(), None, "custom-b".into());

        assert_eq!(mgr.verify_and_touch("custom-a"), None);
        assert_eq!(mgr.verify_and_touch("custom-b"), Some(0));
        let entries = mgr.list();
        assert_eq!(entries.len(), 1);
        let system = &entries[0];
        assert_eq!(system.id, 0);
        assert!(system.is_system);
        assert_eq!(system.name, "保留名称");
        assert_eq!(system.description.as_deref(), Some("保留描述"));
        assert_eq!(system.group.as_deref(), Some("group-a"));
        assert!(!system.disabled);
        assert_eq!(system.total_input_tokens, 100);
        assert_eq!(system.total_output_tokens, 50);
    }

    #[test]
    fn system_key_cannot_be_deleted() {
        let mgr = ClientKeyManager::new();
        mgr.sync_system_key("默认密钥".into(), None, "custom-api-key".into());
        assert!(!mgr.delete(0), "系统密钥 id=0 不可删除");
        assert!(mgr.is_system(0));
    }

    #[test]
    fn generate_client_key_produces_valid_unique_base62_keys() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let key = generate_client_key();
            assert!(key.starts_with("sk-"));
            let body = &key[3..];
            assert_eq!(body.len(), 32);
            assert!(body.bytes().all(|b| b.is_ascii_alphanumeric()));
            assert!(seen.insert(key), "generated duplicate key");
        }
    }

    #[test]
    fn load_with_duplicate_ids_keeps_by_key_consistent() {
        let path = std::env::temp_dir().join(format!(
            "kiro-client-keys-dup-{}.json",
            uuid::Uuid::new_v4()
        ));
        let raw = r#"[
            {"id": 1, "name": "old", "key": "sk-oldkey1234567890", "createdAt": "2026-01-01T00:00:00Z"},
            {"id": 1, "name": "new", "key": "sk-newkey1234567890", "createdAt": "2026-01-02T00:00:00Z"}
        ]"#;
        std::fs::write(&path, raw).unwrap();
        let mgr = ClientKeyManager::load(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(mgr.verify_and_touch("sk-oldkey1234567890"), None);
        assert_eq!(mgr.verify_and_touch("sk-newkey1234567890"), Some(1));
        // create_with_key with old stale key must not panic
        let recreated = mgr.create_with_key(
            "recreated".into(),
            None,
            None,
            "sk-oldkey1234567890".into(),
        );
        assert_eq!(recreated.id, 2);
    }

    #[test]
    fn record_usage_saturates_tokens_and_ignores_missing_key() {
        let mgr = ClientKeyManager::new();
        let created = mgr.create("sat".into(), None, None);
        mgr.record_usage(&usage(created.id, u64::MAX - 5, 10, 0, 0, 1.0), true);
        mgr.record_usage(&usage(created.id, 100, 10, 0, 0, f64::NAN), true);
        mgr.record_usage(&usage(999_999, 100, 10, 0, 0, 1.0), true);
        let entry = mgr.list().into_iter().find(|k| k.id == created.id).unwrap();
        assert_eq!(entry.total_input_tokens, u64::MAX);
        assert_eq!(entry.total_credits, 1.0);
    }

    #[test]
    fn rename_group_deduplicates_existing_target_group() {
        let mgr = ClientKeyManager::new();
        let created = mgr.create(
            "multi".into(),
            None,
            Some("default|old|new".to_string()),
        );
        assert_eq!(mgr.rename_group("old", "new"), 1);
        let updated = mgr.list().into_iter().find(|k| k.id == created.id).unwrap();
        assert_eq!(updated.group.as_deref(), Some("default|new"));
    }

    #[tokio::test]
    async fn debounced_usage_persists_after_window_on_admin_mutation_and_on_drop() {
        let path = std::env::temp_dir().join(format!(
            "kiro-client-keys-debounce-{}.json",
            uuid::Uuid::new_v4()
        ));
        {
            let mgr = ClientKeyManager::load(&path)
                .unwrap()
                .with_usage_flush_interval(Duration::from_millis(80));
            let created = mgr.create("debounced".into(), None, None);

            // 1. 连续写入：内存立即累计，窗口内尚未落盘，窗口过后合批落盘
            mgr.record_usage(&usage(created.id, 100, 20, 0, 0, 1.0), true);
            mgr.record_usage(&usage(created.id, 50, 10, 0, 0, 0.5), true);
            let mem = mgr.list().into_iter().find(|k| k.id == created.id).unwrap();
            assert_eq!(mem.total_input_tokens, 150);
            assert_eq!(mem.total_successful_calls, 2);

            let immediate_disk = ClientKeyManager::load(&path).unwrap();
            let disk_before = immediate_disk
                .list()
                .into_iter()
                .find(|k| k.id == created.id)
                .unwrap();
            assert_eq!(
                disk_before.total_input_tokens, 0,
                "debounced usage should not flush synchronously before window elapses"
            );

            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let mut disk_after = None;
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(25)).await;
                if let Ok(reloaded) = ClientKeyManager::load(&path) {
                    if let Some(entry) = reloaded.list().into_iter().find(|k| k.id == created.id) {
                        if entry.total_input_tokens == 150 {
                            disk_after = Some(entry);
                            break;
                        }
                    }
                }
            }
            let disk_after = disk_after
                .expect("debounced usage should persist to disk once the debounce timer completes");
            assert_eq!(disk_after.total_input_tokens, 150);
            assert_eq!(disk_after.total_successful_calls, 2);

            // 2. 管理写操作立即顺带把待刷用量一起落盘
            mgr.record_usage(&usage(created.id, 25, 5, 0, 0, 0.25), true);
            assert!(mgr.set_disabled(created.id, true));
            let after_admin = ClientKeyManager::load(&path).unwrap();
            let disk_admin = after_admin
                .list()
                .into_iter()
                .find(|k| k.id == created.id)
                .unwrap();
            assert!(disk_admin.disabled);
            assert_eq!(disk_admin.total_input_tokens, 175);
            assert_eq!(disk_admin.total_successful_calls, 3);

            // 3. Drop 时同步把剩余待刷用量落盘（设长窗口验证不是靠定时器）
            mgr.set_usage_flush_interval(Duration::from_secs(60));
            mgr.record_usage(&usage(created.id, 10, 2, 0, 0, 0.1), true);
        }

        let after_drop = ClientKeyManager::load(&path).unwrap();
        let disk_drop = after_drop.list().into_iter().next().unwrap();
        assert_eq!(disk_drop.total_input_tokens, 185);
        assert_eq!(disk_drop.total_successful_calls, 4);
        let _ = std::fs::remove_file(&path);
    }
}
