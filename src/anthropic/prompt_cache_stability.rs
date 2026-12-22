//! 上游 Prompt Cache 稳定性防漂移模块（`history[0]` 稳定化）
//!
//! 移植并适配自 `TsinHzl/kiro2cc-proxy` 的前缀缓存防漂移机制：
//! 1. **计费头哈希归一化（`normalize_billing_header`）**：Claude Code 每轮会在
//!    `x-anthropic-billing-header` 中刷新 `cch=<hash>`，导致 `history[0]` 字节逐轮变化、
//!    上游前缀缓存整段失效。统一归零为 `cch=0` 后系统区保持逐轮完全一致。
//! 2. **动态 Hook / 预算提醒分流（`is_dynamic_hook_injection` / `is_token_budget_reminder`）**：
//!    将每轮变化的 Hook 输出、延迟工具/MCP 连接状态通知以及 `<total_tokens>` 预算提醒
//!    从 `history[0]` 分流到当前 user 消息开头（`<total_tokens>` 仅保留最新一条），
//!    模型仍完整可见，但不破坏 `history[0]` 前缀缓存。
//! 3. **会话系统块基线（`SessionSystemBaseline`）**：按 `conversation_id` 记录首次见到的
//!    稳定系统块指纹多重集；后续请求若完整包含基线块且中途追加了新块（如按路径加载的
//!    `~/.claude/rules/*.md`），自动将新增块分流至当前 user 消息开头，避免 `history[0]`
//!    漂移。内置主对话命中次数优先淘汰策略与字节量误判防护。

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 单个会话最多保留的系统块基线数（主对话 + 若干类子代理/辅助请求）
const MAX_BASELINES_PER_SESSION: usize = 4;

/// 全局最多追踪的会话数；超出时淘汰最久未使用的会话
const MAX_TRACKED_SESSIONS: usize = 256;

/// 基线空闲超过该时长后视为过期，淘汰时优先回收（此时上游前缀缓存也已过期）
const BASELINE_STALE_AFTER: Duration = Duration::from_secs(30 * 60);

/// 单个系统块的指纹：(内容哈希, 字节长度)
type BlockFingerprint = (u64, usize);

struct CacheEntry<T> {
    value: T,
    last_used: Instant,
}

impl<T> CacheEntry<T> {
    fn new(value: T) -> Self {
        Self {
            value,
            last_used: Instant::now(),
        }
    }
}

#[derive(Clone)]
struct Baseline {
    fps: Vec<BlockFingerprint>,
    /// 基线各块总字节数，用于误判防护（防止短辅助请求吞并大主提示词）
    bytes: usize,
    last_used: Instant,
    /// 被后续请求匹配到的次数；主对话高频命中，子代理突发登记不会挤出主基线
    hits: u32,
}

static SESSION_BASELINES: OnceLock<Mutex<HashMap<String, CacheEntry<Vec<Baseline>>>>> =
    OnceLock::new();

fn fingerprint(block: &str) -> BlockFingerprint {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    block.hash(&mut hasher);
    (hasher.finish(), block.len())
}

/// 规范化 `x-anthropic-billing-header` 中的逐轮变化哈希 `cch=<value>` 为 `cch=0`。
///
/// 仅在包含 `x-anthropic-billing-header` 且含 `cch=` 的行内替换，对普通文本零开销透传。
pub(crate) fn normalize_billing_header(text: String) -> String {
    if !text.contains("cch=") || !text.contains("x-anthropic-billing-header") {
        return text;
    }

    let mut out = String::with_capacity(text.len());
    for segment in text.split_inclusive('\n') {
        if segment.contains("x-anthropic-billing-header") && segment.contains("cch=") {
            out.push_str(&normalize_cch_in_line(segment));
        } else {
            out.push_str(segment);
        }
    }
    out
}

fn normalize_cch_in_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find("cch=") {
        let before_ok = pos == 0
            || matches!(
                rest.as_bytes()[pos - 1],
                b' ' | b'\t' | b';' | b',' | b':' | b'('
            );
        out.push_str(&rest[..pos]);
        rest = &rest[pos + 4..];
        if !before_ok {
            out.push_str("cch=");
            continue;
        }
        let val_len = rest
            .bytes()
            .take_while(|b| !matches!(b, b';' | b' ' | b'\t' | b'\r' | b'\n' | b',' | b')'))
            .count();
        if val_len > 0 {
            out.push_str("cch=0");
            rest = &rest[val_len..];
        } else {
            out.push_str("cch=");
        }
    }
    out.push_str(rest);
    out
}

/// 去掉 `<system-reminder>` 外壳标签后的纯文本视图，用于匹配动态注入前缀。
fn strip_system_reminder_wrapper(text: &str) -> &str {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("<system-reminder>") {
        let inner = rest
            .strip_suffix("</system-reminder>")
            .unwrap_or(rest)
            .trim();
        return inner;
    }
    trimmed
}

/// 判断系统块是否为 Claude Code 逐轮变化的动态 Hook 输出或状态提醒。
///
/// 这类块内容随每轮工具执行 / MCP 连接 / 延迟工具变化而改写，放进 `history[0]`
/// 会让整段上游前缀缓存失效；分流到当前 user 消息开头后模型仍可见且前缀缓存保持命中。
pub(crate) fn is_dynamic_hook_injection(text: &str) -> bool {
    let inner = strip_system_reminder_wrapper(text);
    if inner.is_empty() {
        return false;
    }

    // Claude Code 各类 Hook 事件注入
    if inner.starts_with("UserPromptSubmit hook")
        || inner.starts_with("PreToolUse hook")
        || inner.starts_with("PostToolUse hook")
        || inner.starts_with("Stop hook")
        || inner.starts_with("SubagentStop hook")
        || inner.starts_with("SessionStart hook")
        || inner.starts_with("Notification hook")
    {
        return true;
    }

    // Claude Code 动态延迟工具 / MCP / Task 工具状态提醒
    inner.starts_with("The following deferred tools are now available")
        || inner.starts_with("The following MCP servers are still connecting")
        || inner.starts_with("The task tools haven't been used recently")
        || inner.starts_with("The TodoWrite tool hasn't been used recently")
        || inner.starts_with("Your todo list is currently empty")
        || inner.starts_with("Your todo list has changed")
        || inner.starts_with("Today's date is ")
}

/// 判断系统块是否为 Claude Code 的 `<total_tokens>` 上下文预算提醒。
///
/// 每轮递增变化，且历史上旧的预算提醒无价值：分流到当前消息并仅保留最新一条。
pub(crate) fn is_token_budget_reminder(text: &str) -> bool {
    let inner = strip_system_reminder_wrapper(text);
    inner.contains("<total_tokens>") && inner.contains("</total_tokens>")
}

fn pick_victim(baselines: &[Baseline], now: Instant) -> Option<usize> {
    baselines
        .iter()
        .enumerate()
        .min_by_key(|(_, b)| {
            let stale = now.saturating_duration_since(b.last_used) > BASELINE_STALE_AFTER;
            (!stale, if stale { 0 } else { b.hits }, b.last_used)
        })
        .map(|(i, _)| i)
}

fn evict_oldest_session_if_full(map: &mut HashMap<String, CacheEntry<Vec<Baseline>>>) {
    while map.len() > MAX_TRACKED_SESSIONS {
        if let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        } else {
            break;
        }
    }
}

/// 若 `baseline` 是 `current` 的子多重集，返回 `current` 中新增块的下标列表。
fn extras_of(baseline: &[BlockFingerprint], current: &[BlockFingerprint]) -> Option<Vec<usize>> {
    let mut remaining: Vec<Option<BlockFingerprint>> = baseline.iter().copied().map(Some).collect();
    let mut extras = Vec::new();
    for (idx, fp) in current.iter().enumerate() {
        match remaining.iter_mut().find(|slot| **slot == Some(*fp)) {
            Some(slot) => *slot = None,
            None => extras.push(idx),
        }
    }
    remaining.iter().all(Option::is_none).then_some(extras)
}

/// 按会话基线识别中途新增的系统块，返回与 `blocks` 等长的布尔标记（`true` 表示应分流）。
fn detect_mid_session_new_blocks(session_id: &str, blocks: &[String]) -> Vec<bool> {
    if blocks.is_empty() || session_id.trim().is_empty() {
        return vec![false; blocks.len()];
    }

    let fps: Vec<BlockFingerprint> = blocks.iter().map(|b| fingerprint(b)).collect();
    let now = Instant::now();

    let map = SESSION_BASELINES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
    let entry = map
        .entry(session_id.to_string())
        .or_insert_with(|| CacheEntry::new(Vec::new()));
    entry.last_used = now;

    // 多个基线均匹配时取字节数最大的（分流最少）
    let best = entry
        .value
        .iter()
        .enumerate()
        .filter_map(|(i, b)| {
            let extras = extras_of(&b.fps, &fps)?;
            let extra_bytes: usize = extras.iter().map(|&k| fps[k].1).sum();
            // 误判防护：新增总字节数不得超过基线本身，防止短辅助请求吞并整份主提示词
            (extra_bytes <= b.bytes).then_some((i, b.bytes, extras))
        })
        .max_by_key(|(_, bytes, _)| *bytes);

    if let Some((i, _, extras)) = best {
        entry.value[i].last_used = now;
        entry.value[i].hits = entry.value[i].hits.saturating_add(1);
        let mut is_extra = vec![false; blocks.len()];
        for &k in &extras {
            is_extra[k] = true;
        }
        return is_extra;
    }

    if entry.value.len() >= MAX_BASELINES_PER_SESSION
        && let Some(victim) = pick_victim(&entry.value, now)
    {
        entry.value.swap_remove(victim);
    }
    entry.value.push(Baseline {
        bytes: fps.iter().map(|f| f.1).sum(),
        fps,
        last_used: now,
        hits: 0,
    });
    evict_oldest_session_if_full(&mut map);
    vec![false; blocks.len()]
}

/// 系统块防漂移分流结果
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SystemBlockPartition {
    /// 留在 `history[0]` 的稳定系统块（已完成 `cch=0` 归一化）
    pub stable_blocks: Vec<String>,
    /// 分流到当前 user 消息开头的动态块与会话中途新增块
    pub diverted_blocks: Vec<String>,
}

/// 对客户端 `system` 块列表执行防漂移归一化与分流。
///
/// - 所有块先做 `normalize_billing_header`（`cch=<val>` → `cch=0`）；
/// - 命中 `is_dynamic_hook_injection` 的块直接分流到 `diverted_blocks`；
/// - 命中 `is_token_budget_reminder` 的块仅保留最后一条并分流到 `diverted_blocks`；
/// - 若 `enable_baseline_diversion` 为 true 且存在至少 2 个剩余稳定块，通过会话基线
///   把会话中途新增的系统块分流到 `diverted_blocks`。
pub(crate) fn partition_system_blocks(
    session_id: &str,
    blocks: &[&str],
    enable_baseline_diversion: bool,
) -> SystemBlockPartition {
    let mut candidate_stable: Vec<String> = Vec::with_capacity(blocks.len());
    let mut diverted_hooks: Vec<String> = Vec::new();
    let mut latest_budget_reminder: Option<String> = None;

    for &raw in blocks {
        let normalized = normalize_billing_header(raw.to_string());
        if is_token_budget_reminder(&normalized) {
            latest_budget_reminder = Some(normalized);
        } else if is_dynamic_hook_injection(&normalized) {
            diverted_hooks.push(normalized);
        } else {
            candidate_stable.push(normalized);
        }
    }

    let mut stable_blocks = Vec::with_capacity(candidate_stable.len());
    let mut diverted_blocks = Vec::new();

    if enable_baseline_diversion && !candidate_stable.is_empty() {
        let flags = detect_mid_session_new_blocks(session_id, &candidate_stable);
        for (block, is_new) in candidate_stable.into_iter().zip(flags) {
            if is_new {
                diverted_blocks.push(block);
            } else {
                stable_blocks.push(block);
            }
        }
    } else {
        stable_blocks = candidate_stable;
    }

    diverted_blocks.extend(diverted_hooks);
    if let Some(budget) = latest_budget_reminder {
        diverted_blocks.push(budget);
    }

    SystemBlockPartition {
        stable_blocks,
        diverted_blocks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(tag: &str) -> String {
        format!("prompt-cache-stability-test-{tag}")
    }

    #[test]
    fn normalize_billing_header_zeros_cch_only_on_billing_line() {
        let input = "x-anthropic-billing-header: cc_version=2.1.128; cch=9f8a7b6c;\nnormal text cch=keepme";
        let out = normalize_billing_header(input.to_string());
        assert_eq!(
            out,
            "x-anthropic-billing-header: cc_version=2.1.128; cch=0;\nnormal text cch=keepme"
        );
    }

    #[test]
    fn normalize_billing_header_passthrough_when_absent() {
        let input = "You are a helpful coding assistant.";
        assert_eq!(normalize_billing_header(input.to_string()), input);
    }

    #[test]
    fn dynamic_hooks_and_budget_reminders_are_diverted_keeping_only_latest_budget() {
        let blocks = [
            "x-anthropic-billing-header: cc_version=2.1; cch=abc123;",
            "Core system instructions.",
            "<system-reminder>\nUserPromptSubmit hook additional context: git branch main\n</system-reminder>",
            "<system-reminder>\nToken usage: <total_tokens>1200</total_tokens>\n</system-reminder>",
            "<system-reminder>\nToken usage: <total_tokens>4800</total_tokens>\n</system-reminder>",
        ];

        let part = partition_system_blocks(&sid("hooks-budget"), &blocks, true);
        assert_eq!(
            part.stable_blocks,
            vec![
                "x-anthropic-billing-header: cc_version=2.1; cch=0;",
                "Core system instructions.",
            ]
        );
        assert_eq!(part.diverted_blocks.len(), 2);
        assert!(part.diverted_blocks[0].contains("UserPromptSubmit hook"));
        assert!(part.diverted_blocks[1].contains("<total_tokens>4800</total_tokens>"));
    }

    #[test]
    fn mid_session_rule_block_is_diverted_without_changing_stable_prefix() {
        let s = sid("mid-session-rule");
        let a = format!("header:{}", "a".repeat(500));
        let b = format!("core:{}", "b".repeat(500));
        let rule = format!("Contents of ~/.claude/rules/rust.md: {}", "r".repeat(120));

        let p1 = partition_system_blocks(&s, &[&a, &b], true);
        assert_eq!(p1.stable_blocks, vec![a.clone(), b.clone()]);
        assert!(p1.diverted_blocks.is_empty());

        let p2 = partition_system_blocks(&s, &[&a, &rule, &b], true);
        assert_eq!(p2.stable_blocks, vec![a, b]);
        assert_eq!(p2.diverted_blocks, vec![rule]);
    }

    #[test]
    fn small_helper_baseline_cannot_swallow_larger_main_prompt() {
        let s = sid("small-helper");
        let helper = "Short title helper";
        let main = "x".repeat(4000);

        let _ = partition_system_blocks(&s, &[helper], true);
        let p2 = partition_system_blocks(&s, &[helper, &main], true);
        assert_eq!(p2.stable_blocks, vec![helper.to_string(), main]);
        assert!(p2.diverted_blocks.is_empty());
    }

    #[test]
    fn subagent_burst_does_not_evict_frequently_used_main_baseline() {
        let s = sid("subagent-burst");
        let a = "a".repeat(2000);
        let b = "b".repeat(2000);
        let rule = "r".repeat(200);

        let _ = partition_system_blocks(&s, &[&a, &b], true);
        for _ in 0..5 {
            let _ = partition_system_blocks(&s, &[&a, &b], true);
        }
        for i in 0..(MAX_BASELINES_PER_SESSION + 2) {
            let sub = format!("subagent-{i}:{}", "s".repeat(300));
            let _ = partition_system_blocks(&s, &[&sub], true);
        }

        let p = partition_system_blocks(&s, &[&a, &b, &rule], true);
        assert_eq!(p.stable_blocks, vec![a, b]);
        assert_eq!(p.diverted_blocks, vec![rule]);
    }
}
