use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use parking_lot::RwLock;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum TlsBackend {
    Rustls,
    NativeTls,
}

impl Default for TlsBackend {
    fn default() -> Self {
        Self::Rustls
    }
}

/// 对话 / MCP 请求使用的上游域名。
///
/// - `Amazonaws`（默认）：`q.{region}.amazonaws.com`
/// - `Kiro`：`runtime.{region}.kiro.dev`，新版 Kiro IDE / Kiro CLI 使用的域名，
///   官方客户端仅内置 us-east-1、eu-central-1 等少数区域
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ApiDomain {
    #[default]
    Amazonaws,
    Kiro,
}

impl ApiDomain {
    /// Management APIs use a separate host from streaming requests on Kiro.
    pub fn management_host(self, region: &str) -> String {
        match self {
            Self::Amazonaws => format!("q.{}.amazonaws.com", region),
            Self::Kiro => format!("management.{}.kiro.dev", region),
        }
    }

    pub fn runtime_host(self, region: &str) -> String {
        match self {
            Self::Amazonaws => format!("q.{}.amazonaws.com", region),
            Self::Kiro => format!("runtime.{}.kiro.dev", region),
        }
    }
}

/// 工具兼容模式。
///
/// - `ClaudeCode`：把 Claude Code 内置工具（Write/Edit/Bash/Read/Glob/Grep/LS/WebSearch）
///   的工具名与入参双向适配为 Kiro 内置工具（fs_write/str_replace/... ），并替换为 Kiro 内置 schema。
/// - `Raw`（默认）：保留客户端工具名、描述和参数，仅做上游要求的名称长度与 schema 规范化。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ToolCompatibilityMode {
    ClaudeCode,
    #[default]
    Raw,
}

/// 历史消息 `thinking.signature` 校验策略。
///
/// - `Strict`（默认）：严格对齐官方验真——语法非法、本机合成签名/思考文本被篡改，或外部签名被上游判定无效
///   （`THINKING_SIGNATURE_INVALID`）均直接返回官方 `HTTP 400 Invalid 'signature' in 'thinking' block`。
/// - `Compatible`：本地语法非法及本机合成签名/思考文本被篡改仍返回 `HTTP 400`；仅当外部签名具有合法
///   protobuf 外形且被上游拒收时，才允许剥离历史思考块降级重试（适用于无会话粘性的跨渠道混池）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ThinkingSignatureVerification {
    #[default]
    Strict,
    Compatible,
}

/// 单条响应词替换规则配置（全局扩展规则，叠加于内置去 Kiro 自称规则之上）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdentityReplaceRuleConfig {
    /// 待匹配文本或正则表达式（长度 1..=512 字节）
    pub find: String,
    /// 替换目标模板（支持正则 `${1}` 捕获组，允许为空字符串）
    #[serde(default)]
    pub replace: String,
    /// 是否忽略大小写（默认 true）
    #[serde(default = "default_identity_true")]
    pub ignore_case: bool,
    /// 是否作为正则表达式解析（默认 false，即固定词面匹配）
    #[serde(default)]
    pub regex: bool,
}

/// 方案 B 外置纯血 Claude 探针微路由认证头类型。
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum IdentityProbeAuthType {
    /// Anthropic 官方 / Sub2API 标准 `x-api-key` 请求头
    #[default]
    #[serde(rename = "x-api-key", alias = "x_api_key", alias = "xApiKey")]
    XApiKey,
    /// `Authorization: Bearer <api_key>` 请求头
    #[serde(rename = "bearer", alias = "Bearer")]
    Bearer,
}

fn default_probe_router_timeout_secs() -> u64 {
    60
}

fn fmt_redacted_secret(value: &Option<String>) -> &'static str {
    match value {
        Some(s) if !s.is_empty() => "Some(<redacted>)",
        Some(_) => "Some(<empty>)",
        None => "None",
    }
}

/// 方案 B：外置纯血 Claude 探针微路由器配置。
///
/// 仅当请求命中高置信对抗身份探针（如数学/编码/藏头诗 `V3`、多模态图片指令 `V13`、系统提示词提取 `V4` 等，
/// 占比 `<0.05%`）时，将单次请求透传至外置纯血 Claude 兼容上游，日常编码与 `.kiro` / Kiro IDE 技术问答 100% 留在 Kiro；
/// 若外置上游异常或超时，自动静默降级回本地 Kiro + 方案 A。
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdentityProbeRouterConfig {
    /// 是否启用方案 B 外置纯血探针微路由（默认 false）
    #[serde(default)]
    pub enabled: bool,
    /// 外置纯血上游地址（支持根地址如 `https://api.anthropic.com`、`/v1` 或完整 `/v1/messages`）
    #[serde(default)]
    pub base_url: String,
    /// 外置纯血上游 API Key（Admin API GET 永不明文回传，可由环境变量 `KIRO_RS_PROBE_ROUTER_API_KEY` 兜底）
    #[serde(default)]
    pub api_key: String,
    /// 认证头格式（`"x-api-key"` 或 `"bearer"`，默认 `"x-api-key"`）
    #[serde(default)]
    pub auth_type: IdentityProbeAuthType,
    /// 连接与等待上游首包响应头的超时秒数（默认 60，范围 5..=600）
    #[serde(default = "default_probe_router_timeout_secs")]
    pub timeout_secs: u64,
    /// 可选模型映射表（客户端模型名 -> 纯血上游模型 ID；未命中时默认透传去 `-thinking` 后缀的原模型名）
    #[serde(default)]
    pub model_map: HashMap<String, String>,
}

impl std::fmt::Debug for IdentityProbeRouterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_key = if self.api_key.is_empty() {
            "<empty>"
        } else {
            "<redacted>"
        };
        f.debug_struct("IdentityProbeRouterConfig")
            .field("enabled", &self.enabled)
            .field("base_url", &self.base_url)
            .field("api_key", &redacted_key)
            .field("auth_type", &self.auth_type)
            .field("timeout_secs", &self.timeout_secs)
            .field("model_map", &self.model_map)
            .finish()
    }
}

impl Default for IdentityProbeRouterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: String::new(),
            api_key: String::new(),
            auth_type: IdentityProbeAuthType::XApiKey,
            timeout_secs: default_probe_router_timeout_secs(),
            model_map: HashMap::new(),
        }
    }
}

impl IdentityProbeRouterConfig {
    /// 返回生效的外置纯血基础 URL（配置优先，缺省回退环境变量 `KIRO_RS_PROBE_ROUTER_URL`）。
    pub fn effective_base_url(&self) -> Option<String> {
        let configured = self.base_url.trim();
        if !configured.is_empty() {
            return Some(configured.to_string());
        }
        std::env::var("KIRO_RS_PROBE_ROUTER_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// 返回生效的外置纯血 API Key（配置优先，缺省回退环境变量 `KIRO_RS_PROBE_ROUTER_API_KEY`）。
    pub fn effective_api_key(&self) -> Option<String> {
        let configured = self.api_key.trim();
        if !configured.is_empty() {
            return Some(configured.to_string());
        }
        std::env::var("KIRO_RS_PROBE_ROUTER_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// 方案 B 当前是否处于可执行状态（总开关开启且 URL + API Key 均非空）。
    pub fn is_active(&self) -> bool {
        self.enabled
            && self.normalized_messages_url().is_some()
            && self.effective_api_key().is_some()
    }

    /// 将配置的 `base_url` 规范化为最终的 `/v1/messages` 目标端点 URL。
    pub fn normalized_messages_url(&self) -> Option<String> {
        let raw = self.effective_base_url()?;
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return None;
        }
        let parsed = reqwest::Url::parse(trimmed).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return None;
        }
        let lower_path = parsed.path().trim_end_matches('/').to_ascii_lowercase();
        if lower_path.ends_with("/v1/messages") || lower_path.ends_with("/messages") {
            Some(trimmed.to_string())
        } else if lower_path.ends_with("/v1") {
            Some(format!("{trimmed}/messages"))
        } else {
            Some(format!("{trimmed}/v1/messages"))
        }
    }

    /// 返回脱敏后的 API Key 预览（如 `sk-a***9f2c`），绝不暴露完整密钥。
    pub fn masked_api_key_preview(&self) -> Option<String> {
        let key = self.effective_api_key()?;
        let chars: Vec<char> = key.chars().collect();
        if chars.len() <= 8 {
            Some("****".to_string())
        } else {
            let head: String = chars.iter().take(4).collect();
            let tail: String = chars[chars.len() - 4..].iter().collect();
            Some(format!("{head}***{tail}"))
        }
    }

    /// 校验配置合法性（供 Admin API 更新时使用）。
    pub fn validate(&self) -> Result<(), String> {
        if self.timeout_secs < 5 || self.timeout_secs > 600 {
            return Err("probeRouter.timeoutSecs 必须在 5..=600 秒之间".to_string());
        }
        let trimmed_url = self.base_url.trim();
        if !trimmed_url.is_empty() {
            let parsed = reqwest::Url::parse(trimmed_url)
                .map_err(|_| "probeRouter.baseUrl 不是合法的 HTTP/HTTPS URL".to_string())?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err("probeRouter.baseUrl 必须以 http:// 或 https:// 开头且包含有效主机名".to_string());
            }
        }
        if self.enabled {
            if self.normalized_messages_url().is_none() {
                return Err("启用方案 B 探针微路由前请先填写合法的 baseUrl".to_string());
            }
            if self.effective_api_key().is_none() {
                return Err("启用方案 B 探针微路由前请先填写 apiKey".to_string());
            }
        }
        Ok(())
    }
}

/// 身份防自曝（去 Kiro 自称）全局配置。
///
/// 请求生效优先级：`ClientKey.identityShield > Group.identityShield > Config.identityShield.enabled`。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdentityShieldConfig {
    /// 全局默认总开关（默认 true）
    #[serde(default = "default_identity_true")]
    pub enabled: bool,
    /// 第 1 层 v3.3：第二人称身份探针零冲突消融与极性变换开关（默认 true）
    #[serde(default = "default_identity_true")]
    pub probe_polarity_enabled: bool,
    /// 可选自定义白标身份锚定开关（默认 true；仅当 `identity_anchor_prompt` 显式配置为非默认自定义人设时注入）
    #[serde(default = "default_identity_true")]
    pub anchor_enabled: bool,
    /// 可选自定义白标身份声明文本（默认空串，v3.3 默认零冲突不往 history[0] 塞入 Claude 声明）
    #[serde(default)]
    pub identity_anchor_prompt: String,
    /// 是否在签发 `thinking.signature` 前清洗推理链中的回声与第一人称 Kiro 自曝（默认 true）
    #[serde(default = "default_identity_true")]
    pub replace_thinking: bool,
    /// 是否从返回下游的 `usage.input_tokens` 中自动扣回网关注入的自定义身份上下文 Token 差额（默认 true）
    #[serde(default = "default_identity_true")]
    pub deduct_injected_tokens: bool,
    /// 是否启用内置 v3.3 多语种 50 条去 Kiro 第一人称自称预设规则集（默认 true）
    #[serde(default = "default_identity_true")]
    pub builtin_rules_enabled: bool,
    /// 管理员自定义扩展替换规则（优先于内置规则执行）
    #[serde(default)]
    pub rules: Vec<IdentityReplaceRuleConfig>,
    /// 方案 B：外置纯血 Claude 探针微路由器（默认关闭，可在 Admin UI 在线热启用）
    #[serde(default)]
    pub probe_router: IdentityProbeRouterConfig,
}

fn default_identity_true() -> bool {
    true
}

impl Default for IdentityShieldConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            probe_polarity_enabled: true,
            anchor_enabled: true,
            identity_anchor_prompt: String::new(),
            replace_thinking: true,
            deduct_injected_tokens: true,
            builtin_rules_enabled: true,
            rules: Vec::new(),
            probe_router: IdentityProbeRouterConfig::default(),
        }
    }
}

/// 自定义模型定义。
///
/// 用户在 `config.json` 的 `customModels` 数组里声明客户端模型别名到 Kiro 后端
/// 模型 ID 的映射及元数据。运行期由 [`crate::model::custom_models`] 全局注册表按
/// `id`（大小写不敏感）精确匹配，优先于内置的模糊映射逻辑——既能新增模型，也能
/// 覆盖内置模型的映射。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomModel {
    /// 客户端请求时使用的模型名（别名）。匹配大小写不敏感。
    pub id: String,

    /// 映射到的 Kiro 后端模型 ID（实际下发给上游）。
    pub backend_id: String,

    /// `/v1/models` 展示名（可选，缺省用 `id`）。
    #[serde(default)]
    pub display_name: Option<String>,

    /// 上下文窗口大小（可选，缺省 200000）。
    #[serde(default)]
    pub context_window: Option<i32>,

    /// 单次响应最大 token 数，用于 `/v1/models` 展示（可选，缺省 64000）。
    #[serde(default)]
    pub max_tokens: Option<i32>,

    /// 是否支持原生 reasoning / `output_config`（可选，缺省 false）。
    /// 命中的自定义模型置 true 时，会按 backend_id 放行 `additionalModelRequestFields`。
    #[serde(default)]
    pub supports_reasoning: Option<bool>,

    /// `/v1/models` 的 `owned_by` 字段（可选，缺省 "custom"）。
    #[serde(default)]
    pub owned_by: Option<String>,
}

/// 下游计费价格（每 token）。模型名按小写匹配；缺失项使用 0。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BillingPrice {
    #[serde(default)]
    pub input: f64,
    #[serde(default)]
    pub cache_creation: f64,
    #[serde(default)]
    pub cache_read: f64,
    #[serde(default)]
    pub output: f64,
}

/// Runtime-shared model prices. Admin updates this map atomically; each request snapshots it.
pub type SharedBillingPrices = Arc<RwLock<HashMap<String, BillingPrice>>>;

/// KNA 应用配置
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    #[serde(default = "default_host")]
    pub host: String,

    #[serde(default = "default_port")]
    pub port: u16,

    #[serde(default = "default_region")]
    pub region: String,

    /// Auth Region（用于 Token 刷新），未配置时回退到 region
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_region: Option<String>,

    /// API Region（用于 API 请求），未配置时回退到 region
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_region: Option<String>,

    #[serde(default = "default_kiro_version")]
    pub kiro_version: String,

    #[serde(default)]
    pub machine_id: Option<String>,

    #[serde(default)]
    pub api_key: Option<String>,

    #[serde(default = "default_system_version")]
    pub system_version: String,

    #[serde(default = "default_node_version")]
    pub node_version: String,

    #[serde(default = "default_tls_backend")]
    pub tls_backend: TlsBackend,

    /// Deadline for establishing an upstream API connection.
    #[serde(default = "default_upstream_connect_timeout_secs")]
    pub upstream_connect_timeout_secs: u64,

    /// Maximum silence while waiting for headers or the next upstream body read.
    #[serde(default = "default_upstream_read_timeout_secs")]
    pub upstream_read_timeout_secs: u64,

    /// Deadline for a whole upstream API request, body included. An active
    /// stream cannot reset it, so it also caps how long an answer may be.
    /// Defaults to 0 (disabled): a stream that is still delivering tokens is
    /// never cut mid-answer, and stalled upstreams are cut by
    /// `upstream_read_timeout_secs`. Set a positive value to cap request time.
    #[serde(default = "default_upstream_total_timeout_secs")]
    pub upstream_total_timeout_secs: u64,

    /// 外部 count_tokens API 地址（可选）
    #[serde(default)]
    pub count_tokens_api_url: Option<String>,

    /// count_tokens API 密钥（可选）
    #[serde(default)]
    pub count_tokens_api_key: Option<String>,

    /// count_tokens API 认证类型（可选，"x-api-key" 或 "bearer"，默认 "x-api-key"）
    #[serde(default = "default_count_tokens_auth_type")]
    pub count_tokens_auth_type: String,

    /// HTTP 代理地址（可选）
    /// 支持格式: http://host:port, https://host:port, socks5://host:port
    #[serde(default)]
    pub proxy_url: Option<String>,

    /// 代理认证用户名（可选）
    #[serde(default)]
    pub proxy_username: Option<String>,

    /// 代理认证密码（可选）
    #[serde(default)]
    pub proxy_password: Option<String>,

    /// Admin API 密钥（可选，启用 Admin API 功能）
    #[serde(default)]
    pub admin_api_key: Option<String>,

    /// 后台余额刷新完成后的等待秒数；0 表示不启动后台刷新。
    /// 优先级：配置文件 > KIRO_RS_BALANCE_REFRESH_INTERVAL_SECS > 300。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance_refresh_interval_secs: Option<u64>,

    /// 上一次成功更新前正在运行的版本号，用于在前端展示「回退到 vX.Y.Z」按钮。
    /// 实际回退动作通过 `<exe>.backup` 文件完成，无需访问网络。
    #[serde(default)]
    pub update_previous_version: Option<String>,

    /// GitHub Personal Access Token（可选）。设置后 GitHub Releases 接口会带上
    /// `Authorization: Bearer <token>`，把限流从匿名 60/h 提到认证 5000/h。
    /// 仅需 `public_repo` 读取权限即可。
    #[serde(default)]
    pub github_token: Option<String>,

    /// 上一次成功完成在线更新的时间（RFC3339）。前端用于显示「上次更新于 …」。
    #[serde(default)]
    pub update_last_applied_at: Option<String>,

    /// 是否启用无人值守自动更新。开启后服务会在每天的 `update_auto_apply_time`
    /// 时刻检查 GitHub Releases，发现新版本即自动下载二进制并替换重启。
    #[serde(default)]
    pub update_auto_apply: bool,

    /// 自动更新的每日触发时间（本地时区，`HH:MM` 24 小时制）。
    /// 默认 03:00 凌晨执行，对在线服务影响最小。
    #[serde(default = "default_update_auto_apply_time")]
    pub update_auto_apply_time: String,

    /// 负载均衡模式（"priority" 或 "balanced"）
    #[serde(default = "default_load_balancing_mode")]
    pub load_balancing_mode: String,

    /// 优先级反转开关（默认 false：数字小的优先；true：数字大的优先）
    #[serde(default = "default_invert_priority")]
    pub invert_priority: bool,

    /// 会话粘性路由开关（默认 true）。
    ///
    /// 开启后同一 `conversationId` 的后续轮次优先沿用上一轮成功的凭据；该凭据不可用
    /// （禁用 / 冷却 / RPM 打满 / 不支持模型 / 不在分组）时才回落到 `load_balancing_mode`。
    /// 注意：Kiro 上游 prompt cache 按 profile 隔离而非按账号，同 profile 的账号之间换号
    /// 不会丢缓存；粘性主要在多 profile 部署下保住缓存，单 profile 下作用是会话可追溯。
    /// 注意：粘性优先于 priority 模式的「高优先级恢复后立即回切」，代价是
    /// 会话在 TTL 内不会主动迁回高优先级凭据。
    #[serde(default = "default_session_affinity_enabled")]
    pub session_affinity_enabled: bool,

    /// 会话绑定的有效期（秒，默认 3600）。每次成功请求都会续期。
    #[serde(default = "default_session_affinity_ttl_secs")]
    pub session_affinity_ttl_secs: u64,

    /// 账号级 429 限流触发时是否冷却当前凭据并故障转移（默认 true）。
    ///
    /// 适用于 USER_REQUEST_RATE_EXCEEDED、CREDIT_CONSUMPTION_RATE_EXCEEDED
    /// 和 suspicious activity 等明确绑定账号的 429。关闭后直接返回客户端，不会由
    /// `model_api_429_retry_enabled` 在原账号上继续重试。
    #[serde(default = "default_account_throttle_failover")]
    pub account_throttle_failover: bool,

    /// 账号级 429 限流冷却时长（秒，默认 1800 = 30 分钟）。
    #[serde(default = "default_account_throttle_cooldown_secs")]
    pub account_throttle_cooldown_secs: u64,

    /// 同一凭据在 `account_throttle_hit_window_secs` 窗口内累计多少次账号级 429
    /// 才进入冷却（默认 1 = 首次命中即冷却，保持原有行为）。
    ///
    /// 设为 2 以上时，前几次账号级 429 不会冷却凭据，而是退避
    /// `account_throttle_retry_delay_ms` 后继续重试；任意一次成功或窗口过期都会
    /// 清零计数。用于吸收上游偶发的短时限流，避免单个 429 就把账号踢出调度。
    #[serde(default = "default_account_throttle_min_hits")]
    pub account_throttle_min_hits: u32,

    /// 未达到 `account_throttle_min_hits` 时，同一请求重试前的退避毫秒数
    /// （默认 800）。范围 0..=60000。
    #[serde(default = "default_account_throttle_retry_delay_ms")]
    pub account_throttle_retry_delay_ms: u64,

    /// 账号级 429 命中计数的滑动窗口（秒，默认 60）。范围 1..=3600。
    #[serde(default = "default_account_throttle_hit_window_secs")]
    pub account_throttle_hit_window_secs: u64,

    /// 普通模型 API 429 是否由中转侧自动重试（默认 true）。
    ///
    /// 仅控制不需要切换凭据的容量类 429（如 `INSUFFICIENT_MODEL_CAPACITY`）。
    /// 关闭后首个普通 429 立即返回客户端；账号级故障转移不受影响。
    #[serde(default = "default_model_api_429_retry_enabled")]
    pub model_api_429_retry_enabled: bool,

    /// 是否启用单账号每分钟请求次数（RPM）主动限流（默认 false）。
    ///
    /// 开启后：每个凭据独立维护最近 60 秒的滑动窗口计数，达到 `account_rpm_limit`
    /// 上限时，该凭据在窗口内被临时排除出候选，请求自动故障转移到下一个可用凭据；
    /// 所有凭据都超限时返回 429。窗口计数不持久化，进程重启后清空。
    /// 关闭时（默认）完全不计数、不影响调度，存量用户无感知。
    #[serde(default = "default_account_rpm_limit_enabled")]
    pub account_rpm_limit_enabled: bool,

    /// 单账号每分钟请求次数上限（默认 60）。仅在 `account_rpm_limit_enabled` 为 true 时生效。
    #[serde(default = "default_account_rpm_limit")]
    pub account_rpm_limit: u32,

    /// 是否启用单账号并发上限（默认 true）。
    ///
    /// 开启后：每个账号同时处理的模型请求不超过上限（账号可单独覆盖），流式请求
    /// 一直占用到响应读完。账号满了先换号；粘性会话先等自己的账号空出（见
    /// `account_concurrency_sticky_wait_secs`）；所有账号都满时排队，超时返回 429。
    #[serde(default = "default_account_concurrency_limit_enabled")]
    pub account_concurrency_limit_enabled: bool,

    /// 单账号默认并发上限（默认 3）。
    #[serde(default = "default_account_concurrency_limit")]
    pub account_concurrency_limit: u32,

    /// 粘性会话的绑定账号并发已满时，等它空出的最长秒数（默认 15，0 = 不等直接换号）。
    #[serde(default = "default_account_concurrency_sticky_wait_secs")]
    pub account_concurrency_sticky_wait_secs: u64,

    /// 所有可用账号并发都满时，排队等待空位的最长秒数（默认 60，0 = 不排队直接 429）。
    #[serde(default = "default_account_concurrency_queue_wait_secs")]
    pub account_concurrency_queue_wait_secs: u64,

    /// 是否识别账号封禁响应并立即禁用凭据（默认 true）。
    ///
    /// 开启后：某凭据收到的响应体命中内置封禁检测（JSON `reason` 为
    /// `TEMPORARILY_SUSPENDED`，或同时含 "suspended" 与 "locked" 等文案）
    /// 或命中 `suspended_ban_keywords` 中任一自定义关键词时，立即标记为
    /// `Suspended` 并禁用。**不限 HTTP 状态码**（403、429 等均可触发）。
    /// 被封禁的凭据**不参与自愈**，需人工核实后手动重置。
    ///
    /// 关闭后：完全回退旧行为，封禁响应按普通错误处理。
    #[serde(default = "default_suspended_detection_enabled")]
    pub suspended_detection_enabled: bool,

    /// 自定义封禁文案关键词列表（默认空）。
    ///
    /// 响应体中包含列表中任一关键词（大小写不敏感）时，视为账号被封禁，
    /// 立即禁用凭据。与内置检测（`TEMPORARILY_SUSPENDED` reason 等）叠加生效。
    /// 例如 `["temporarily suspended", "account has been locked"]`。
    #[serde(default)]
    pub suspended_ban_keywords: Vec<String>,

    /// 是否启用凭据自愈（默认 true）。
    ///
    /// 当前请求的 model/group 作用域没有可用凭据时，只恢复该作用域内因
    /// `TooManyFailures` 被自动禁用且仍满足冷却/上限的凭据。
    #[serde(default = "default_self_heal_enabled")]
    pub self_heal_enabled: bool,

    /// 同一凭据两次自愈之间的最小冷却间隔（秒，默认 300 = 5 分钟）。
    ///
    /// 冷却窗口内即使再次全灭也不触发自愈。这是打断 issue #51「全禁 → 自愈 →
    /// 403 → 再禁」死循环的关键：持续故障时自愈频率被限到每 5 分钟一次，
    /// 而非每个请求都重置刷屏并无效打上游。
    #[serde(default = "default_self_heal_min_interval_secs")]
    pub self_heal_min_interval_secs: u64,

    /// 连续自愈的最大轮数（默认 5，`0` 表示不限）。
    ///
    /// 同一凭据连续自愈达到此值且同一模型期间没有成功调用时，停止自愈并记录
    /// 错误日志提示人工介入。其它凭据、分组或模型的成功不会清零该计数。
    #[serde(default = "default_self_heal_max_consecutive_rounds")]
    pub self_heal_max_consecutive_rounds: u32,

    /// 是否在上游月度额度重置后自动恢复 `QuotaExceeded` 凭据（默认 false）。
    ///
    /// 开启后，后台余额任务仅在该凭据的 `nextResetAt` 到期时复查它自己；确认
    /// `remaining > 0` 后才恢复调度。关闭时，`QuotaExceeded` 凭据保持禁用，
    /// 需管理员手动恢复。
    #[serde(default)]
    pub quota_reset_recovery_enabled: bool,

    /// 是否启用凭据代理的自动检测与轮换（默认 true）。
    ///
    /// 开启后，代理池健康检查会把凭据实际在用的代理（含全局代理、凭据级代理中
    /// 未登记到池内的地址）纳入探测范围；探测判定不可用的代理会被标记，使用该
    /// 代理的凭据自动轮换到池内其它可用代理。
    #[serde(default = "default_proxy_auto_rotate_enabled")]
    pub proxy_auto_rotate_enabled: bool,

    /// 无可用代理时是否允许凭据回退直连（默认 false）。
    ///
    /// 关闭时，代理全部不可用的凭据保持原代理配置不变，请求继续失败直至代理恢复，
    /// 避免真实出口 IP 意外暴露；开启时这些凭据临时改为 `direct`，并在池内重新出现
    /// 可用代理后自动改回代理。
    #[serde(default)]
    pub proxy_direct_fallback_enabled: bool,

    /// 按凭据缓存上游可用模型列表的 TTL（秒，默认 3600）。
    #[serde(default = "default_model_cache_ttl_secs")]
    pub model_cache_ttl_secs: u64,

    /// 是否开启非流式响应的 thinking 块提取（默认 true）
    ///
    /// 启用后，非流式响应中的 `<thinking>...</thinking>` 标签会被解析为
    /// 独立的 `{"type": "thinking", ...}` 内容块,与流式响应行为一致。
    #[serde(default = "default_extract_thinking")]
    pub extract_thinking: bool,

    /// 工具兼容模式。默认 `raw` 保留客户端工具定义与参数；`claude-code` 显式启用旧映射。
    #[serde(default = "default_tool_compatibility_mode")]
    pub tool_compatibility_mode: ToolCompatibilityMode,

    /// 历史 `thinking.signature` 校验模式（默认 `strict` 对齐官方 `400` 验真；`compatible` 允许合法外形跨池签名降级）。
    #[serde(default)]
    pub thinking_signature_verification: ThinkingSignatureVerification,

    /// 身份防自曝（去 Kiro 自称）全局配置（可由分组 `Group.identityShield` 与密钥 `ClientKey.identityShield` 三态覆盖）。
    #[serde(default)]
    pub identity_shield: IdentityShieldConfig,

    /// 默认端点名称（凭据未显式指定 endpoint 时使用，默认 "ide"）
    #[serde(default = "default_endpoint")]
    pub default_endpoint: String,

    /// 对话 / MCP 请求的上游域名：`amazonaws`（默认）或 `kiro`。
    /// 仅影响 ide / cli 端点的 generateAssistantResponse 与 mcp，不影响 token 刷新和用量查询
    #[serde(default)]
    pub api_domain: ApiDomain,

    /// 是否启用中转层 prompt cache 本地计量模拟。未设置时回落到
    /// `KIRO_RS_CACHE_METERING` 环境变量，再回落到默认开启。
    ///
    /// 关闭后：不查不写任何缓存态，usage 全量计入 `input_tokens`、
    /// `cache_creation_input_tokens` / `cache_read_input_tokens` 恒为 0。
    /// 上游若下发真实 `metadataEvent.tokenUsage`，仍按真值上报，不受此开关影响。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_metering_enabled: Option<bool>,

    /// prompt cache 计量模拟的条目上限。未设置时回落到 `KIRO_RS_CACHE_CAPACITY`
    /// 环境变量，再回落到内置默认 262144。
    ///
    /// 选型公式：`C >= peak_req_per_sec * entries_per_req * TTL_secs`。
    /// 生效值钳到 `[1024, 8388608]`。启动时固定，运行时不可改。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_metering_capacity: Option<usize>,

    /// 是否把 prompt cache 计量快照落到 `cache_metering.json`。未设置时回落到
    /// `KIRO_RS_CACHE_PERSIST` 环境变量，再回落到默认**关闭**。
    ///
    /// 关闭后启动不读该文件、运行与退出都不写该文件，也不会删除已有文件。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_metering_persist_enabled: Option<bool>,

    /// prompt cache 计量快照的落盘间隔（秒）。未设置时回落到
    /// `KIRO_RS_CACHE_FLUSH_INTERVAL_SECS` 环境变量，再回落到默认 300。
    /// 生效值钳到 `[10, 3600]`。仅在落盘开启时有意义。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_metering_flush_interval_secs: Option<u64>,

    /// 是否开启 miss 归因（墓碑表，用于区分 `miss_evicted` / `miss_expired`）。
    /// 未设置时回落到 `KIRO_RS_CACHE_MISS_DIAGNOSTICS` 环境变量，再回落到默认开启。
    ///
    /// 关闭后不建墓碑表（内存归零），`miss_evicted` 退化为 `miss_no_entry`，
    /// 其余计数器与 `entries_len` 仍然输出。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_metering_miss_diagnostics: Option<bool>,

    /// 是否启用请求链路追踪（写 traces.db）。默认 true。
    ///
    /// 关闭后：不再写入 trace 记录、不走 TraceSink，但 `GET /api/admin/traces`
    /// 仍可查询历史已存记录。适合隐私敏感或磁盘紧张的场景。
    #[serde(default = "default_trace_enabled")]
    pub trace_enabled: bool,

    /// 采集上游用量并启用独立的账号成本账本。
    #[serde(default)]
    pub cost_tracking_enabled: bool,

    /// 请求链路追踪记录保留天数（默认 7）。后台任务每天清理超期记录。
    #[serde(default = "default_trace_retention_days")]
    pub trace_retention_days: u32,

    /// 请求用量日志（usage_log.*.jsonl + 聚合桶）保留天数（默认 31）。
    #[serde(default = "default_usage_log_retention_days")]
    pub usage_log_retention_days: u32,

    /// 端点特定的配置
    ///
    /// 键为端点名（如 "ide" / "cli"），值为该端点自由定义的参数对象。
    /// 未在此表出现的端点沿用实现内置默认值。
    #[serde(default)]
    pub endpoints: HashMap<String, serde_json::Value>,

    /// 自定义模型映射表。
    ///
    /// 每条把一个客户端模型别名映射到 Kiro 后端模型 ID 并附带元数据。默认空数组
    /// （完全向后兼容）。启动时装入 [`crate::model::custom_models`] 全局注册表，
    /// 供 `map_model` / `get_context_window_size` / `/v1/models` 查询。
    #[serde(default)]
    pub custom_models: Vec<CustomModel>,

    /// 按模型配置的 token 价格表；价格单位由运营约定，默认空表。
    #[serde(default)]
    pub billing_prices: HashMap<String, BillingPrice>,

    /// 凭据 metadata 的 JSON Schema。未配置时使用程序内置 schema。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_metadata_schema: Option<serde_json::Value>,

    /// 自定义响应头规则列表。
    ///
    /// 允许用户在 UI / config.json 配置下发给客户端的自定义响应头。
    /// 键（header name）完全自定义；值（header value）支持变量插值（如 `{trace_id}`, `{model}` 等）。
    #[serde(default = "crate::model::custom_headers::default_custom_headers")]
    pub custom_headers: Vec<crate::model::custom_headers::CustomHeaderRule>,

    /// 上游内容过滤拒答（CONTENT_FILTERED）自动回退配置（默认关闭，可选开启）。
    ///
    /// 开启后，当映射中的源模型（默认预置 `claude-opus-5.5 -> claude-opus-4.8`）在尚未输出
    /// 正文/工具调用前收到 `CONTENT_FILTERED`（空类别或 `CYBER`）时，自动回退到目标模型重试一次，
    /// 并可按 `sessionTtlSecs` 为同一会话建立短 TTL 粘性回退。
    #[serde(default)]
    pub refusal_fallback: crate::model::refusal_fallback::RefusalFallbackConfig,

    /// 配置文件路径（运行时元数据，不写入 JSON）
    #[serde(skip)]
    config_path: Option<PathBuf>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let masked_proxy = self
            .proxy_url
            .as_deref()
            .map(crate::http_client::mask_proxy_url);
        f.debug_struct("Config")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("region", &self.region)
            .field("auth_region", &self.auth_region)
            .field("api_region", &self.api_region)
            .field("kiro_version", &self.kiro_version)
            .field("machine_id", &fmt_redacted_secret(&self.machine_id))
            .field("api_key", &fmt_redacted_secret(&self.api_key))
            .field("system_version", &self.system_version)
            .field("node_version", &self.node_version)
            .field("tls_backend", &self.tls_backend)
            .field("upstream_connect_timeout_secs", &self.upstream_connect_timeout_secs)
            .field("upstream_read_timeout_secs", &self.upstream_read_timeout_secs)
            .field("upstream_total_timeout_secs", &self.upstream_total_timeout_secs)
            .field("count_tokens_api_url", &self.count_tokens_api_url)
            .field("count_tokens_api_key", &fmt_redacted_secret(&self.count_tokens_api_key))
            .field("count_tokens_auth_type", &self.count_tokens_auth_type)
            .field("proxy_url", &masked_proxy)
            .field("proxy_username", &self.proxy_username)
            .field("proxy_password", &fmt_redacted_secret(&self.proxy_password))
            .field("admin_api_key", &fmt_redacted_secret(&self.admin_api_key))
            .field("balance_refresh_interval_secs", &self.balance_refresh_interval_secs)
            .field("update_previous_version", &self.update_previous_version)
            .field("github_token", &fmt_redacted_secret(&self.github_token))
            .field("update_last_applied_at", &self.update_last_applied_at)
            .field("update_auto_apply", &self.update_auto_apply)
            .field("update_auto_apply_time", &self.update_auto_apply_time)
            .field("load_balancing_mode", &self.load_balancing_mode)
            .field("invert_priority", &self.invert_priority)
            .field("session_affinity_enabled", &self.session_affinity_enabled)
            .field("session_affinity_ttl_secs", &self.session_affinity_ttl_secs)
            .field("account_throttle_failover", &self.account_throttle_failover)
            .field("account_throttle_cooldown_secs", &self.account_throttle_cooldown_secs)
            .field("account_throttle_min_hits", &self.account_throttle_min_hits)
            .field("account_throttle_retry_delay_ms", &self.account_throttle_retry_delay_ms)
            .field("account_throttle_hit_window_secs", &self.account_throttle_hit_window_secs)
            .field("model_api_429_retry_enabled", &self.model_api_429_retry_enabled)
            .field("account_rpm_limit_enabled", &self.account_rpm_limit_enabled)
            .field("account_rpm_limit", &self.account_rpm_limit)
            .field("account_concurrency_limit_enabled", &self.account_concurrency_limit_enabled)
            .field("account_concurrency_limit", &self.account_concurrency_limit)
            .field("account_concurrency_sticky_wait_secs", &self.account_concurrency_sticky_wait_secs)
            .field("account_concurrency_queue_wait_secs", &self.account_concurrency_queue_wait_secs)
            .field("suspended_detection_enabled", &self.suspended_detection_enabled)
            .field("suspended_ban_keywords", &self.suspended_ban_keywords)
            .field("self_heal_enabled", &self.self_heal_enabled)
            .field("self_heal_min_interval_secs", &self.self_heal_min_interval_secs)
            .field("self_heal_max_consecutive_rounds", &self.self_heal_max_consecutive_rounds)
            .field("quota_reset_recovery_enabled", &self.quota_reset_recovery_enabled)
            .field("proxy_auto_rotate_enabled", &self.proxy_auto_rotate_enabled)
            .field("proxy_direct_fallback_enabled", &self.proxy_direct_fallback_enabled)
            .field("model_cache_ttl_secs", &self.model_cache_ttl_secs)
            .field("extract_thinking", &self.extract_thinking)
            .field("tool_compatibility_mode", &self.tool_compatibility_mode)
            .field("thinking_signature_verification", &self.thinking_signature_verification)
            .field("identity_shield", &self.identity_shield)
            .field("default_endpoint", &self.default_endpoint)
            .field("api_domain", &self.api_domain)
            .field("cache_metering_enabled", &self.cache_metering_enabled)
            .field("cache_metering_capacity", &self.cache_metering_capacity)
            .field("cache_metering_persist_enabled", &self.cache_metering_persist_enabled)
            .field("cache_metering_flush_interval_secs", &self.cache_metering_flush_interval_secs)
            .field("cache_metering_miss_diagnostics", &self.cache_metering_miss_diagnostics)
            .field("trace_enabled", &self.trace_enabled)
            .field("cost_tracking_enabled", &self.cost_tracking_enabled)
            .field("trace_retention_days", &self.trace_retention_days)
            .field("usage_log_retention_days", &self.usage_log_retention_days)
            .field("endpoints", &self.endpoints)
            .field("custom_models", &self.custom_models)
            .field("billing_prices", &self.billing_prices)
            .field("credential_metadata_schema", &self.credential_metadata_schema)
            .field("custom_headers", &self.custom_headers)
            .field("refusal_fallback", &self.refusal_fallback)
            .field("config_path", &self.config_path)
            .finish()
    }
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    8080
}

fn default_region() -> String {
    "us-east-1".to_string()
}

fn default_kiro_version() -> String {
    "2.3.0".to_string()
}

fn default_system_version() -> String {
    "macos".to_string()
}

fn default_node_version() -> String {
    "22.22.0".to_string()
}

fn default_count_tokens_auth_type() -> String {
    "x-api-key".to_string()
}

fn default_tls_backend() -> TlsBackend {
    TlsBackend::Rustls
}

fn default_upstream_connect_timeout_secs() -> u64 {
    15
}
fn default_upstream_read_timeout_secs() -> u64 {
    120
}
fn default_upstream_total_timeout_secs() -> u64 {
    // M6：不设整请求截止时间，静默由 read timeout（默认 120 秒）负责。
    0
}

fn default_load_balancing_mode() -> String {
    "priority".to_string()
}

fn default_invert_priority() -> bool {
    false
}

fn default_session_affinity_enabled() -> bool {
    true
}

fn default_session_affinity_ttl_secs() -> u64 {
    3600
}

fn default_account_throttle_failover() -> bool {
    true
}

fn default_account_throttle_cooldown_secs() -> u64 {
    30 * 60
}

fn default_account_throttle_min_hits() -> u32 {
    1
}

fn default_account_throttle_retry_delay_ms() -> u64 {
    800
}

fn default_account_throttle_hit_window_secs() -> u64 {
    60
}

fn default_model_api_429_retry_enabled() -> bool {
    true
}

fn default_account_rpm_limit_enabled() -> bool {
    false
}

fn default_account_rpm_limit() -> u32 {
    60
}

fn default_account_concurrency_limit_enabled() -> bool {
    true
}

fn default_account_concurrency_limit() -> u32 {
    3
}

fn default_account_concurrency_sticky_wait_secs() -> u64 {
    15
}

fn default_account_concurrency_queue_wait_secs() -> u64 {
    60
}

fn default_suspended_detection_enabled() -> bool {
    true
}

fn default_self_heal_enabled() -> bool {
    true
}

fn default_self_heal_min_interval_secs() -> u64 {
    5 * 60
}

fn default_self_heal_max_consecutive_rounds() -> u32 {
    5
}

fn default_proxy_auto_rotate_enabled() -> bool {
    true
}

fn default_model_cache_ttl_secs() -> u64 {
    60 * 60
}

fn default_update_auto_apply_time() -> String {
    "03:00".to_string()
}

fn default_extract_thinking() -> bool {
    true
}

fn default_tool_compatibility_mode() -> ToolCompatibilityMode {
    ToolCompatibilityMode::Raw
}

fn default_endpoint() -> String {
    crate::kiro::endpoint::ide::IDE_ENDPOINT_NAME.to_string()
}

fn default_trace_enabled() -> bool {
    true
}

fn default_trace_retention_days() -> u32 {
    7
}

fn default_usage_log_retention_days() -> u32 {
    31
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            region: default_region(),
            auth_region: None,
            api_region: None,
            kiro_version: default_kiro_version(),
            machine_id: None,
            api_key: None,
            system_version: default_system_version(),
            node_version: default_node_version(),
            tls_backend: default_tls_backend(),
            upstream_connect_timeout_secs: default_upstream_connect_timeout_secs(),
            upstream_read_timeout_secs: default_upstream_read_timeout_secs(),
            upstream_total_timeout_secs: default_upstream_total_timeout_secs(),
            count_tokens_api_url: None,
            count_tokens_api_key: None,
            count_tokens_auth_type: default_count_tokens_auth_type(),
            proxy_url: None,
            proxy_username: None,
            proxy_password: None,
            admin_api_key: None,
            balance_refresh_interval_secs: None,
            update_previous_version: None,
            github_token: None,
            update_last_applied_at: None,
            update_auto_apply: false,
            update_auto_apply_time: default_update_auto_apply_time(),
            load_balancing_mode: default_load_balancing_mode(),
            invert_priority: default_invert_priority(),
            session_affinity_enabled: default_session_affinity_enabled(),
            session_affinity_ttl_secs: default_session_affinity_ttl_secs(),
            account_throttle_failover: default_account_throttle_failover(),
            account_throttle_cooldown_secs: default_account_throttle_cooldown_secs(),
            account_throttle_min_hits: default_account_throttle_min_hits(),
            account_throttle_retry_delay_ms: default_account_throttle_retry_delay_ms(),
            account_throttle_hit_window_secs: default_account_throttle_hit_window_secs(),
            model_api_429_retry_enabled: default_model_api_429_retry_enabled(),
            account_rpm_limit_enabled: default_account_rpm_limit_enabled(),
            account_rpm_limit: default_account_rpm_limit(),
            account_concurrency_limit_enabled: default_account_concurrency_limit_enabled(),
            account_concurrency_limit: default_account_concurrency_limit(),
            account_concurrency_sticky_wait_secs: default_account_concurrency_sticky_wait_secs(),
            account_concurrency_queue_wait_secs: default_account_concurrency_queue_wait_secs(),
            suspended_detection_enabled: default_suspended_detection_enabled(),
            suspended_ban_keywords: Vec::new(),
            self_heal_enabled: default_self_heal_enabled(),
            self_heal_min_interval_secs: default_self_heal_min_interval_secs(),
            self_heal_max_consecutive_rounds: default_self_heal_max_consecutive_rounds(),
            quota_reset_recovery_enabled: false,
            proxy_auto_rotate_enabled: default_proxy_auto_rotate_enabled(),
            proxy_direct_fallback_enabled: false,
            model_cache_ttl_secs: default_model_cache_ttl_secs(),
            extract_thinking: default_extract_thinking(),
            tool_compatibility_mode: default_tool_compatibility_mode(),
            thinking_signature_verification: ThinkingSignatureVerification::default(),
            identity_shield: IdentityShieldConfig::default(),
            default_endpoint: default_endpoint(),
            api_domain: ApiDomain::default(),
            cache_metering_enabled: None,
            cache_metering_capacity: None,
            cache_metering_persist_enabled: None,
            cache_metering_flush_interval_secs: None,
            cache_metering_miss_diagnostics: None,
            trace_enabled: default_trace_enabled(),
            cost_tracking_enabled: false,
            trace_retention_days: default_trace_retention_days(),
            usage_log_retention_days: default_usage_log_retention_days(),
            endpoints: HashMap::new(),
            custom_models: Vec::new(),
            billing_prices: HashMap::new(),
            credential_metadata_schema: None,
            custom_headers: crate::model::custom_headers::default_custom_headers(),
            refusal_fallback: crate::model::refusal_fallback::RefusalFallbackConfig::default(),
            config_path: None,
        }
    }
}

impl Config {
    pub fn resolve_balance_refresh_interval(
        &self,
        env_value: Result<String, std::env::VarError>,
    ) -> anyhow::Result<std::time::Duration> {
        let seconds = if let Some(seconds) = self.balance_refresh_interval_secs {
            seconds
        } else {
            match env_value {
                Ok(value) => value.trim().parse::<u64>().context(
                    "KIRO_RS_BALANCE_REFRESH_INTERVAL_SECS 必须是非负整数（秒，0 表示关闭）",
                )?,
                Err(std::env::VarError::NotPresent) => 300,
                Err(std::env::VarError::NotUnicode(_)) => {
                    anyhow::bail!(
                        "KIRO_RS_BALANCE_REFRESH_INTERVAL_SECS 必须是有效的 Unicode 字符串"
                    )
                }
            }
        };
        Ok(std::time::Duration::from_secs(seconds))
    }

    /// 获取默认配置文件路径
    pub fn default_config_path() -> &'static str {
        "config.json"
    }

    /// 获取有效的 Auth Region（用于 Token 刷新）
    /// 优先使用 auth_region，未配置时回退到 region
    pub fn effective_auth_region(&self) -> &str {
        self.auth_region.as_deref().unwrap_or(&self.region)
    }

    /// 获取有效的 API Region（用于 API 请求）
    /// 优先使用 api_region，未配置时回退到 region
    pub fn effective_api_region(&self) -> &str {
        self.api_region.as_deref().unwrap_or(&self.region)
    }

    /// 从文件加载配置
    pub fn load<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            // 配置文件不存在，返回默认配置
            let mut config = Self::default();
            config.config_path = Some(path.to_path_buf());
            return Ok(config);
        }

        let content = fs::read_to_string(path)?;
        let mut config: Config = serde_json::from_str(&content)?;
        config.config_path = Some(path.to_path_buf());

        // 用户手工把字符串字段清空（如 `"updateAutoApplyTime": ""`）时，serde 默认值不会
        // 介入；这里把"看起来像空"的关键字段回退到默认值，避免后续业务用到
        // 空字符串导致难以诊断的错误。
        if config.update_auto_apply_time.trim().is_empty() {
            config.update_auto_apply_time = default_update_auto_apply_time();
        }

        Ok(config)
    }

    /// 获取配置文件路径（如果有）
    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }

    /// 将当前配置原子写回原始配置文件（同目录 `.tmp` 刷盘后 `rename`，避免崩溃或磁盘满留下半截 JSON）
    pub fn save(&self) -> anyhow::Result<()> {
        let path = self
            .config_path
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("配置文件路径未知，无法保存配置"))?;

        let content = serde_json::to_string_pretty(self).context("序列化配置失败")?;
        atomic_write_file(path, content.as_bytes())
            .with_context(|| format!("写入配置文件失败: {}", path.display()))?;
        Ok(())
    }
}

/// 同目录临时文件写入并原子替换目标路径（跨 Linux / Windows 安全防截断损坏）。
pub fn atomic_write_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}");
    let tmp_path = match parent {
        Some(dir) => dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mode = fs::metadata(path)
                .ok()
                .map(|m| m.permissions().mode() & 0o7777)
                .unwrap_or(0o600);
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&tmp_path)?;
            // 避免进程 umask 放宽或收紧已有文件的精确权限位
            let _ = file.set_permissions(fs::Permissions::from_mode(mode));
            file
        };
        #[cfg(not(unix))]
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(contents)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn tool_mode_defaults_to_raw_without_overriding_explicit_compatibility() {
        for config in [Config::default(), serde_json::from_str("{}").unwrap()] {
            assert_eq!(config.tool_compatibility_mode, super::ToolCompatibilityMode::Raw);
        }
        assert_eq!(super::ToolCompatibilityMode::default(), super::ToolCompatibilityMode::Raw);
        let explicit: Config = serde_json::from_str(r#"{"toolCompatibilityMode":"claude-code"}"#).unwrap();
        assert_eq!(explicit.tool_compatibility_mode, super::ToolCompatibilityMode::ClaudeCode);
    }

    #[test]
    fn balance_refresh_interval_defaults_for_existing_configs() {
        for config in [Config::default(), serde_json::from_str("{}").unwrap()] {
            assert_eq!(config.balance_refresh_interval_secs, None);
            let interval = config
                .resolve_balance_refresh_interval(Err(std::env::VarError::NotPresent))
                .unwrap();
            assert_eq!(interval.as_secs(), 300);
            let serialized = serde_json::to_value(&config).unwrap();
            assert!(serialized.get("balanceRefreshIntervalSecs").is_none());
        }
    }

    #[test]
    fn balance_refresh_interval_accepts_explicit_values_and_round_trips() {
        for seconds in [0, 1, 300, 1800, 3600] {
            let value = serde_json::json!({"balanceRefreshIntervalSecs": seconds});
            let config: Config = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(config.balance_refresh_interval_secs, Some(seconds));
            assert_eq!(
                config
                    .resolve_balance_refresh_interval(Err(std::env::VarError::NotPresent))
                    .unwrap()
                    .as_secs(),
                seconds
            );
            let serialized = serde_json::to_value(&config).unwrap();
            assert_eq!(
                serialized["balanceRefreshIntervalSecs"],
                value["balanceRefreshIntervalSecs"]
            );
        }
    }

    #[test]
    fn balance_refresh_interval_uses_environment_when_unconfigured() {
        let config = Config::default();
        for (value, seconds) in [("0", 0), ("1800", 1800), (" 3600 ", 3600)] {
            assert_eq!(
                config
                    .resolve_balance_refresh_interval(Ok(value.to_string()))
                    .unwrap()
                    .as_secs(),
                seconds
            );
        }
        assert!(
            serde_json::to_value(&config)
                .unwrap()
                .get("balanceRefreshIntervalSecs")
                .is_none()
        );
    }

    #[test]
    fn balance_refresh_interval_config_takes_precedence_over_environment() {
        for seconds in [0, 1800] {
            let mut config = Config::default();
            config.balance_refresh_interval_secs = Some(seconds);
            for value in ["0", "3600", "invalid"] {
                assert_eq!(
                    config
                        .resolve_balance_refresh_interval(Ok(value.to_string()))
                        .unwrap()
                        .as_secs(),
                    seconds
                );
            }
        }
    }

    #[test]
    fn balance_refresh_interval_rejects_invalid_environment_values() {
        let config = Config::default();
        for value in ["", " ", "-1", "1.5", "invalid", "18446744073709551616"] {
            let error = config
                .resolve_balance_refresh_interval(Ok(value.to_string()))
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("KIRO_RS_BALANCE_REFRESH_INTERVAL_SECS")
            );
        }
        assert!(
            config
                .resolve_balance_refresh_interval(Err(std::env::VarError::NotUnicode(
                    std::ffi::OsString::new()
                )))
                .is_err()
        );
    }

    #[test]
    fn balance_refresh_interval_rejects_invalid_config_values() {
        for value in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("1800"),
            serde_json::json!(true),
        ] {
            assert!(
                serde_json::from_value::<Config>(serde_json::json!({
                    "balanceRefreshIntervalSecs": value
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn upstream_deadlines_default_for_existing_configs() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(config.upstream_connect_timeout_secs, 15);
        assert_eq!(config.upstream_read_timeout_secs, 120);
        assert_eq!(Config::default().upstream_connect_timeout_secs, 15);
        assert_eq!(Config::default().upstream_read_timeout_secs, 120);
    }

    /// M6：默认不设整请求截止时间，仍在输出的长回复不会被切断。
    #[test]
    fn upstream_total_timeout_defaults_to_disabled() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(config.upstream_total_timeout_secs, 0);
        assert_eq!(Config::default().upstream_total_timeout_secs, 0);
    }

    #[test]
    fn upstream_deadlines_accept_explicit_values() {
        let config: Config = serde_json::from_str(
            r#"{"upstreamConnectTimeoutSecs":7,"upstreamReadTimeoutSecs":45}"#,
        )
        .unwrap();
        assert_eq!(config.upstream_connect_timeout_secs, 7);
        assert_eq!(config.upstream_read_timeout_secs, 45);
    }

    #[test]
    fn upstream_total_timeout_accepts_explicit_value() {
        let config: Config = serde_json::from_str(r#"{"upstreamTotalTimeoutSecs":1800}"#).unwrap();
        assert_eq!(config.upstream_total_timeout_secs, 1800);
    }

    /// 0 is a meaningful setting, not a missing one: it turns the overall
    /// deadline off for deployments that would rather let long answers finish.
    #[test]
    fn upstream_total_timeout_accepts_zero_to_disable() {
        let config: Config = serde_json::from_str(r#"{"upstreamTotalTimeoutSecs":0}"#).unwrap();
        assert_eq!(config.upstream_total_timeout_secs, 0);
    }

    #[test]
    fn model_cache_ttl_defaults_for_existing_configs() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(config.model_cache_ttl_secs, 3600);
        assert_eq!(Config::default().model_cache_ttl_secs, 3600);
    }

    #[test]
    fn model_cache_ttl_accepts_explicit_value() {
        let config: Config = serde_json::from_str(r#"{"modelCacheTtlSecs":120}"#).unwrap();
        assert_eq!(config.model_cache_ttl_secs, 120);
    }

    #[test]
    fn self_heal_config_defaults_for_existing_configs() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert!(config.suspended_detection_enabled);
        assert!(config.self_heal_enabled);
        assert_eq!(config.self_heal_min_interval_secs, 300);
        assert_eq!(config.self_heal_max_consecutive_rounds, 5);

        let default = Config::default();
        assert!(default.suspended_detection_enabled);
        assert!(default.self_heal_enabled);
        assert_eq!(default.self_heal_min_interval_secs, 300);
        assert_eq!(default.self_heal_max_consecutive_rounds, 5);
    }

    #[test]
    fn self_heal_config_accepts_explicit_values() {
        let config: Config = serde_json::from_str(
            r#"{
                "suspendedDetectionEnabled": false,
                "selfHealEnabled": false,
                "selfHealMinIntervalSecs": 60,
                "selfHealMaxConsecutiveRounds": 0
            }"#,
        )
        .unwrap();
        assert!(!config.suspended_detection_enabled);
        assert!(!config.self_heal_enabled);
        assert_eq!(config.self_heal_min_interval_secs, 60);
        assert_eq!(config.self_heal_max_consecutive_rounds, 0);
    }

    /// 并发控制默认开启：升级后未写这些字段的老配置也立即生效。
    #[test]
    fn account_concurrency_defaults_to_enabled_with_limit_three() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert!(config.account_concurrency_limit_enabled);
        assert_eq!(config.account_concurrency_limit, 3);
        assert_eq!(config.account_concurrency_sticky_wait_secs, 15);
        assert_eq!(config.account_concurrency_queue_wait_secs, 60);

        let default = Config::default();
        assert!(default.account_concurrency_limit_enabled);
        assert_eq!(default.account_concurrency_limit, 3);

        let explicit: Config = serde_json::from_str(
            r#"{"accountConcurrencyLimitEnabled":false,"accountConcurrencyLimit":8,
                "accountConcurrencyStickyWaitSecs":0,"accountConcurrencyQueueWaitSecs":5}"#,
        )
        .unwrap();
        assert!(!explicit.account_concurrency_limit_enabled);
        assert_eq!(explicit.account_concurrency_limit, 8);
        assert_eq!(explicit.account_concurrency_sticky_wait_secs, 0);
        assert_eq!(explicit.account_concurrency_queue_wait_secs, 5);
    }

    #[test]
    fn quota_reset_recovery_defaults_to_disabled() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert!(!config.quota_reset_recovery_enabled);
        let config: Config = serde_json::from_str(r#"{"quotaResetRecoveryEnabled":true}"#).unwrap();
        assert!(config.quota_reset_recovery_enabled);
    }

    #[test]
    fn account_rpm_limit_defaults_for_existing_configs() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert!(!config.account_rpm_limit_enabled);
        assert_eq!(config.account_rpm_limit, 60);

        let default = Config::default();
        assert!(!default.account_rpm_limit_enabled);
        assert_eq!(default.account_rpm_limit, 60);
    }

    #[test]
    fn model_api_429_retry_defaults_to_enabled_for_existing_configs() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert!(config.model_api_429_retry_enabled);
        assert!(Config::default().model_api_429_retry_enabled);
    }

    #[test]
    fn model_api_429_retry_accepts_explicitly_disabled() {
        let config: Config = serde_json::from_str(r#"{"modelApi429RetryEnabled":false}"#).unwrap();
        assert!(!config.model_api_429_retry_enabled);
    }

    #[test]
    fn account_rpm_limit_accepts_explicit_values() {
        let config: Config = serde_json::from_str(
            r#"{
                "accountRpmLimitEnabled": true,
                "accountRpmLimit": 120
            }"#,
        )
        .unwrap();
        assert!(config.account_rpm_limit_enabled);
        assert_eq!(config.account_rpm_limit, 120);
    }

    #[test]
    fn invert_priority_defaults_and_explicit_values() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert!(!config.invert_priority);

        let default = Config::default();
        assert!(!default.invert_priority);

        let explicit: Config =
            serde_json::from_str(r#"{"invertPriority": true}"#).unwrap();
        assert!(explicit.invert_priority);
    }

    #[test]
    fn account_throttle_hit_policy_defaults_and_explicit_values() {
        let default = Config::default();
        assert_eq!(default.account_throttle_min_hits, 1);
        assert_eq!(default.account_throttle_retry_delay_ms, 800);
        assert_eq!(default.account_throttle_hit_window_secs, 60);

        let config: Config = serde_json::from_str(
            r#"{
                "accountThrottleMinHits": 3,
                "accountThrottleRetryDelayMs": 1500,
                "accountThrottleHitWindowSecs": 120
            }"#,
        )
        .unwrap();
        assert_eq!(config.account_throttle_min_hits, 3);
        assert_eq!(config.account_throttle_retry_delay_ms, 1500);
        assert_eq!(config.account_throttle_hit_window_secs, 120);
    }

    #[test]
    fn refusal_fallback_defaults_and_roundtrips() {
        for config in [Config::default(), serde_json::from_str("{}").unwrap()] {
            assert!(!config.refusal_fallback.enabled);
            assert_eq!(
                config
                    .refusal_fallback
                    .models
                    .get("claude-opus-5.5")
                    .map(String::as_str),
                Some("claude-opus-4.8")
            );
            assert_eq!(config.refusal_fallback.session_ttl_secs, 900);
        }

        let explicit: Config = serde_json::from_str(
            r#"{
                "refusalFallback": {
                    "enabled": true,
                    "models": { "claude-opus-5.5": "claude-opus-5" },
                    "sessionTtlSecs": 300
                }
            }"#,
        )
        .unwrap();
        assert!(explicit.refusal_fallback.enabled);
        assert_eq!(
            explicit
                .refusal_fallback
                .models
                .get("claude-opus-5.5")
                .map(String::as_str),
            Some("claude-opus-5")
        );
        assert_eq!(explicit.refusal_fallback.session_ttl_secs, 300);

        let serialized = serde_json::to_value(&explicit).unwrap();
        assert_eq!(serialized["refusalFallback"]["enabled"], true);
        assert_eq!(
            serialized["refusalFallback"]["models"]["claude-opus-5.5"],
            "claude-opus-5"
        );
        assert_eq!(serialized["refusalFallback"]["sessionTtlSecs"], 300);
    }
}
