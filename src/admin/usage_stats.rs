//! 请求用量记录 + 时序聚合
//!
//! 记录每次 `/v1/messages` 请求的 token 消耗与命中信息：
//! - 落盘：`usage_log.YYYY-MM-DD.jsonl`，每行一条 [`UsageRecord`]，按本地日期滚动
//! - 内存：[`UsageAggregator`] 维护近 31 天的小时桶 + 近 31 天的天桶，按需查询
//!
//! 启动时扫描历史 JSONL 文件重建聚合，保证重启后趋势图不丢数据。

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, TimeZone, Timelike, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// JSONL 文件保留天数
const RETENTION_DAYS: i64 = 31;
/// 小时桶数量（31 天）
const HOUR_BUCKETS: usize = 24 * 31;
/// 天桶数量（31 天）
const DAY_BUCKETS: usize = 31;
const RPM_WINDOW_SECS: i64 = 60;

/// 单次请求的用量记录（与 JSONL 一行一一对应）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageRecord {
    /// 请求结束时间（RFC3339）
    pub ts: String,
    /// 客户端 Key id；0 表示用 master apiKey 调用
    pub key_id: u64,
    /// 实际命中的上游凭据 id；0 表示请求未走到上游
    pub credential_id: u64,
    /// 模型名（请求里声明的，可能含 -thinking 后缀）
    pub model: String,
    /// 计费后口径（下游看到的值）
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_creation_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub credits: f64,
    /// 原始口径（未应用 Key 计费策略，仅管理端统计）
    #[serde(default)]
    pub raw_input_tokens: u64,
    #[serde(default)]
    pub raw_output_tokens: u64,
    #[serde(default)]
    pub raw_cache_creation_tokens: u64,
    #[serde(default)]
    pub raw_cache_read_tokens: u64,
    #[serde(default)]
    pub raw_credits: f64,
    /// 账号成本：原始 credit × 凭据成本倍率
    #[serde(default)]
    pub account_cost: f64,
    /// 卖出消费：计费后 credit × Key 卖出倍率
    #[serde(default)]
    pub sell_consumption: f64,
    /// 端到端耗时（毫秒）
    #[serde(default)]
    pub duration_ms: u64,
    /// "success" 或 "error"
    pub status: String,
}

impl UsageRecord {
    fn billed_totals(&self) -> UsageTotals {
        UsageTotals {
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cache_creation_tokens: self.cache_creation_tokens,
            cache_read_tokens: self.cache_read_tokens,
            credits: self.credits,
        }
    }

    /// 原始口径。加入原始字段之前写入的老记录没有这些值，回填为计费后口径——
    /// 那时还没有计费策略，两者相同。
    fn raw_totals(&self) -> UsageTotals {
        let raw = UsageTotals {
            input_tokens: self.raw_input_tokens,
            output_tokens: self.raw_output_tokens,
            cache_creation_tokens: self.raw_cache_creation_tokens,
            cache_read_tokens: self.raw_cache_read_tokens,
            credits: self.raw_credits,
        };
        if raw.is_empty() {
            self.billed_totals()
        } else {
            raw
        }
    }
}

/// 统计口径
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StatsView {
    /// 未应用 Key 计费策略的原始值
    Raw,
    /// 下游看到的计费后值
    #[default]
    Billed,
}

impl StatsView {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "raw" => Some(Self::Raw),
            "billed" => Some(Self::Billed),
            _ => None,
        }
    }
}

/// 一套口径的累计用量
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct UsageTotals {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_tokens: u64,
    pub cache_read_tokens: u64,
    pub credits: f64,
}

impl UsageTotals {
    fn add(&mut self, other: &UsageTotals) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_creation_tokens = self
            .cache_creation_tokens
            .saturating_add(other.cache_creation_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        if other.credits.is_finite() {
            self.credits += other.credits;
        }
    }

    fn is_empty(&self) -> bool {
        self.input_tokens == 0
            && self.output_tokens == 0
            && self.cache_creation_tokens == 0
            && self.cache_read_tokens == 0
            && self.credits == 0.0
    }
}

/// 按天 rotate 的 JSONL writer
pub struct UsageRecorder {
    inner: Mutex<RecorderState>,
    dir: PathBuf,
    /// 保留天数（运行时可改），cleanup_old_logs 时读取。
    retention_days: std::sync::atomic::AtomicI64,
}

struct RecorderState {
    /// 当前打开的 writer 与对应日期
    current_date: Option<NaiveDate>,
    writer: Option<BufWriter<File>>,
}

impl UsageRecorder {
    /// 指定初始保留天数构造
    pub fn with_retention(dir: PathBuf, retention_days: i64) -> Self {
        // 兜底：调用方传入空路径时归一为 "."，避免 join 出无目录前缀的路径导致写入 CWD
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        if !dir.exists() {
            if let Err(e) = std::fs::create_dir_all(&dir) {
                tracing::warn!("创建 usage_log 目录失败 {}: {}", dir.display(), e);
            }
        }
        Self {
            inner: Mutex::new(RecorderState {
                current_date: None,
                writer: None,
            }),
            dir,
            retention_days: std::sync::atomic::AtomicI64::new(retention_days.max(1)),
        }
    }

    fn log_path(&self, date: NaiveDate) -> PathBuf {
        self.dir
            .join(format!("usage_log.{}.jsonl", date.format("%Y-%m-%d")))
    }

    /// 同步写入一条记录。失败仅 warn，不阻塞请求。
    pub fn record(&self, rec: &UsageRecord) {
        let line = match serde_json::to_string(rec) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("usage_log 序列化失败: {}", e);
                return;
            }
        };
        let today = Local::now().date_naive();
        let mut state = self.inner.lock();
        if state.current_date != Some(today) || state.writer.is_none() {
            // 切换到当日文件
            let path = self.log_path(today);
            match OpenOptions::new().create(true).append(true).open(&path) {
                Ok(file) => {
                    state.writer = Some(BufWriter::new(file));
                    state.current_date = Some(today);
                }
                Err(e) => {
                    tracing::warn!("打开 usage_log {} 失败: {}", path.display(), e);
                    return;
                }
            }
        }
        if let Some(w) = state.writer.as_mut() {
            if let Err(e) = writeln!(w, "{}", line) {
                tracing::warn!("写入 usage_log 失败: {}", e);
                state.writer = None;
                return;
            }
            // 立即 flush，保证崩溃时不丢失最近一条；失败时丢弃损坏句柄便于下次重开
            if let Err(e) = w.flush() {
                tracing::warn!("刷新 usage_log 失败: {}", e);
                state.writer = None;
            }
        }
    }

    /// 获取保留天数
    pub fn retention_days(&self) -> i64 {
        self.retention_days
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 设置保留天数（>=1）
    pub fn set_retention_days(&self, days: i64) {
        self.retention_days
            .store(days.max(1), std::sync::atomic::Ordering::Relaxed);
    }

    /// 清理超过保留期的旧文件
    pub fn cleanup_old_logs(&self) {
        let cutoff = Local::now().date_naive() - Duration::days(self.retention_days());
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(it) => it,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let name = match entry.file_name().into_string() {
                Ok(s) => s,
                Err(_) => continue,
            };
            if let Some(date) = parse_usage_log_filename(&name) {
                if date < cutoff {
                    let _ = std::fs::remove_file(entry.path());
                    tracing::info!("已清理过期 usage_log: {}", name);
                }
            }
        }
    }
}

fn parse_usage_log_filename(name: &str) -> Option<NaiveDate> {
    // 形如 usage_log.2026-05-22.jsonl
    let body = name.strip_prefix("usage_log.")?.strip_suffix(".jsonl")?;
    NaiveDate::parse_from_str(body, "%Y-%m-%d").ok()
}

/// 单个时间桶的统计：原始与计费后两套口径并存，查询时按 [`StatsView`] 取一套。
#[derive(Debug, Default, Clone, Copy)]
pub struct BucketStats {
    pub calls: u64,
    pub errors: u64,
    pub billed: UsageTotals,
    pub raw: UsageTotals,
    pub account_cost: f64,
    pub sell_consumption: f64,
}

impl BucketStats {
    fn add(&mut self, rec: &UsageRecord) {
        self.billed.add(&rec.billed_totals());
        self.raw.add(&rec.raw_totals());
        if rec.account_cost.is_finite() {
            self.account_cost += rec.account_cost;
        }
        if rec.sell_consumption.is_finite() {
            self.sell_consumption += rec.sell_consumption;
        }
        self.calls = self.calls.saturating_add(1);
        if rec.status != "success" {
            self.errors = self.errors.saturating_add(1);
        }
    }

    /// 把另一个 stats 累加到自己上（用于 group 过滤后重新汇总）
    fn add_stats(&mut self, other: &BucketStats) {
        self.billed.add(&other.billed);
        self.raw.add(&other.raw);
        if other.account_cost.is_finite() {
            self.account_cost += other.account_cost;
        }
        if other.sell_consumption.is_finite() {
            self.sell_consumption += other.sell_consumption;
        }
        self.calls = self.calls.saturating_add(other.calls);
        self.errors = self.errors.saturating_add(other.errors);
    }

    pub fn totals(&self, view: StatsView) -> &UsageTotals {
        match view {
            StatsView::Raw => &self.raw,
            StatsView::Billed => &self.billed,
        }
    }
}

/// 单个时间桶含分组数据
#[derive(Debug, Default, Clone)]
struct BucketEntry {
    /// 桶起始时间戳（小时桶为整点 Unix 秒；天桶为本地 0 点 Unix 秒）
    ts: i64,
    overall: BucketStats,
    by_key: HashMap<u64, BucketStats>,
    by_model: HashMap<String, BucketStats>,
    by_credential: HashMap<u64, BucketStats>,
    by_key_model: HashMap<u64, HashMap<String, BucketStats>>,
    by_key_credential: HashMap<u64, HashMap<u64, BucketStats>>,
}

/// 时间维度聚合器
pub struct UsageAggregator {
    inner: parking_lot::RwLock<AggregatorInner>,
}

struct AggregatorInner {
    /// 小时桶（环形数组按桶起始时间索引），最近 31 天
    hour_buckets: Vec<BucketEntry>,
    /// 天桶（按本地日期），最近 31 天
    day_buckets: Vec<BucketEntry>,
    recent_credential_calls: BTreeMap<i64, HashMap<u64, u64>>,
}

/// 预设聚合查询时间范围
#[derive(Debug, Clone, Copy)]
pub enum Range {
    Last24h,
    Last7d,
    Last30d,
}

impl Range {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "24h" => Some(Range::Last24h),
            "7d" => Some(Range::Last7d),
            "30d" => Some(Range::Last30d),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsGranularity {
    Hour,
    Day,
}

impl StatsGranularity {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "hour" => Some(StatsGranularity::Hour),
            "day" => Some(StatsGranularity::Day),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StatsQueryWindow {
    pub start_ts: i64,
    pub end_ts: i64,
    pub granularity: StatsGranularity,
}

impl StatsQueryWindow {
    pub fn preset(range: Range, granularity: StatsGranularity) -> Self {
        let now = Utc::now().timestamp();
        let start_ts = match range {
            Range::Last24h => now - 24 * 3600,
            Range::Last7d => now - 7 * 24 * 3600,
            Range::Last30d => now - 30 * 24 * 3600,
        };
        Self {
            start_ts,
            // +1 保证整点时刻（如 HH:00:00）刚落入当前桶的记录不会被 `< end_ts` 排除
            end_ts: now.saturating_add(1),
            granularity,
        }
    }
}

/// 时序点（导出给前端）。token / credit 为查询所选口径的值。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeSeriesPoint {
    /// 桶起始时间（RFC3339）
    pub ts: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_tokens: u64,
    pub cache_read_tokens: u64,
    pub calls: u64,
    pub errors: u64,
    pub credits: f64,
    pub account_cost: f64,
    pub sell_consumption: f64,
}

/// 模型分布
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelDistribution {
    pub model: String,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_tokens: u64,
    pub cache_read_tokens: u64,
    pub credits: f64,
}

/// 上游凭据分布
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialDistribution {
    pub credential_id: u64,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_tokens: u64,
    pub cache_read_tokens: u64,
    pub errors: u64,
    pub credits: f64,
    pub account_cost: f64,
    pub sell_consumption: f64,
}

#[derive(Debug, Default, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialActivity {
    pub today_calls: u64,
    pub rpm: u64,
}

/// 入口 Key 分布
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyDistribution {
    pub key_id: u64,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_tokens: u64,
    pub cache_read_tokens: u64,
    pub errors: u64,
    pub credits: f64,
    pub account_cost: f64,
    pub sell_consumption: f64,
}

/// 概览：今日 + 累计
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewStats {
    /// 今日（本地 0 点起）的调用次数
    pub today_calls: u64,
    pub today_input_tokens: u64,
    pub today_output_tokens: u64,
    pub today_errors: u64,
    pub today_credits: f64,
    /// 最近 7 天累计
    pub week_calls: u64,
    pub week_input_tokens: u64,
    pub week_output_tokens: u64,
    pub week_credits: f64,
}

impl UsageAggregator {
    pub fn new() -> Self {
        Self {
            inner: parking_lot::RwLock::new(AggregatorInner {
                hour_buckets: Vec::new(),
                day_buckets: Vec::new(),
                recent_credential_calls: BTreeMap::new(),
            }),
        }
    }

    /// 启动时从历史 JSONL 重建聚合
    pub fn rebuild_from_logs(&self, dir: &Path) {
        // 兜底：空路径归一为 "."，否则 read_dir("") 会失败导致重建为 0
        let dir_buf;
        let dir = if dir.as_os_str().is_empty() {
            dir_buf = PathBuf::from(".");
            dir_buf.as_path()
        } else {
            dir
        };
        let entries = match std::fs::read_dir(dir) {
            Ok(it) => it,
            Err(e) => {
                tracing::warn!("读取 usage_log 目录失败 {}: {}", dir.display(), e);
                return;
            }
        };
        let cutoff = Local::now().date_naive() - Duration::days(RETENTION_DAYS);
        // 先收集并按日期升序排列日志文件，避免文件系统遍历乱序导致旧桶插入与容量淘汰抖动
        let mut files: Vec<(NaiveDate, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let name = match entry.file_name().into_string() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let Some(date) = parse_usage_log_filename(&name) else {
                continue;
            };
            if date < cutoff {
                continue;
            }
            files.push((date, entry.path()));
        }
        files.sort_by_key(|(date, _)| *date);

        let mut count = 0u64;
        for (_, path) in files {
            let file = match File::open(&path) {
                Ok(f) => f,
                Err(_) => continue,
            };
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<UsageRecord>(&line) {
                    self.ingest(&rec);
                    count += 1;
                }
            }
        }
        tracing::info!(
            "UsageAggregator 重建完成：从 {} 装载 {} 条历史记录",
            dir.display(),
            count
        );
    }

    /// 接收一条记录并落入对应桶
    pub fn ingest(&self, rec: &UsageRecord) {
        self.ingest_at(rec, Utc::now());
    }

    fn ingest_at(&self, rec: &UsageRecord, now: DateTime<Utc>) {
        let dt: DateTime<Utc> = match DateTime::parse_from_rfc3339(&rec.ts) {
            Ok(d) => d.with_timezone(&Utc),
            Err(_) => now,
        };
        let local = dt.with_timezone(&Local);

        // 小时桶起始：当地小时整点 → 转回 UTC unix 秒（直接算术下取整，避免 DST 重叠时段回退为 0）
        let hour_ts = floor_to_hour_epoch(&local);
        // 天桶起始：本地 0 点 → 转回 UTC unix 秒
        let day_ts = floor_to_day_epoch(&local);

        let mut inner = self.inner.write();

        upsert_bucket(&mut inner.hour_buckets, hour_ts, rec, HOUR_BUCKETS);
        upsert_bucket(&mut inner.day_buckets, day_ts, rec, DAY_BUCKETS);

        let now_ts = now.timestamp();
        let latest_ts = inner
            .recent_credential_calls
            .last_key_value()
            .map(|(timestamp, _)| (*timestamp).max(now_ts))
            .unwrap_or(now_ts);
        let cutoff = latest_ts - RPM_WINDOW_SECS;
        inner
            .recent_credential_calls
            .retain(|timestamp, _| *timestamp > cutoff);
        let request_ts = dt.timestamp();
        if rec.credential_id != 0 && request_ts > cutoff && request_ts <= now_ts {
            *inner
                .recent_credential_calls
                .entry(request_ts)
                .or_default()
                .entry(rec.credential_id)
                .or_default() += 1;
        }
    }

    pub fn query_credential_activity(&self) -> HashMap<u64, CredentialActivity> {
        self.query_credential_activity_at(Utc::now())
    }

    fn query_credential_activity_at(&self, now: DateTime<Utc>) -> HashMap<u64, CredentialActivity> {
        let inner = self.inner.read();
        let today = now.with_timezone(&Local).date_naive();
        let mut activity: HashMap<u64, CredentialActivity> = HashMap::new();
        for bucket in &inner.day_buckets {
            let is_today = DateTime::from_timestamp(bucket.ts, 0)
                .is_some_and(|start| start.with_timezone(&Local).date_naive() == today);
            if is_today {
                for (credential_id, stats) in &bucket.by_credential {
                    activity.entry(*credential_id).or_default().today_calls += stats.calls;
                }
            }
        }
        let now_ts = now.timestamp();
        for counts in inner
            .recent_credential_calls
            .range((now_ts - RPM_WINDOW_SECS + 1)..=now_ts)
            .map(|(_, counts)| counts)
        {
            for (credential_id, calls) in counts {
                activity.entry(*credential_id).or_default().rpm += calls;
            }
        }
        activity
    }

    /// 时序数据查询
    pub fn query_timeseries(
        &self,
        window: StatsQueryWindow,
        key_id: Option<u64>,
        cred_filter: Option<&std::collections::HashSet<u64>>,
        view: StatsView,
    ) -> Vec<TimeSeriesPoint> {
        let inner = self.inner.read();
        let buckets = select_buckets(&inner, window.granularity);

        let mut points: Vec<TimeSeriesPoint> = buckets
            .iter()
            .filter(|b| bucket_in_window(b, window))
            .filter(|b| bucket_matches_key(b, key_id))
            .map(|b| {
                // 不带 group 过滤 → 走老逻辑（更快，命中预聚合 by_key/overall 桶）
                let stats = match cred_filter {
                    None => stats_for_key(b, key_id),
                    Some(allow) => credential_group_for_key(b, key_id)
                        .map(|group| {
                            let mut s = BucketStats::default();
                            for (cid, cs) in group {
                                if allow.contains(cid) {
                                    s.add_stats(cs);
                                }
                            }
                            s
                        })
                        .unwrap_or_default(),
                };
                let totals = stats.totals(view);
                TimeSeriesPoint {
                    ts: ts_to_rfc3339(b.ts),
                    input_tokens: totals.input_tokens,
                    output_tokens: totals.output_tokens,
                    cache_creation_tokens: totals.cache_creation_tokens,
                    cache_read_tokens: totals.cache_read_tokens,
                    calls: stats.calls,
                    errors: stats.errors,
                    credits: totals.credits,
                    account_cost: stats.account_cost,
                    sell_consumption: stats.sell_consumption,
                }
            })
            .collect();
        points.sort_by_key(|p| p.ts.clone());
        points
    }

    /// 模型分布
    pub fn query_by_model(
        &self,
        window: StatsQueryWindow,
        key_id: Option<u64>,
        view: StatsView,
    ) -> Vec<ModelDistribution> {
        let inner = self.inner.read();
        let buckets = select_buckets(&inner, window.granularity);
        let mut acc: HashMap<String, BucketStats> = HashMap::new();
        for b in buckets.iter().filter(|b| bucket_in_window(b, window)) {
            let Some(group) = model_group_for_key(b, key_id) else {
                continue;
            };
            for (model, stats) in group {
                acc.entry(model.clone()).or_default().add_stats(stats);
            }
        }
        let mut out: Vec<ModelDistribution> = acc
            .into_iter()
            .map(|(model, stats)| {
                let totals = stats.totals(view);
                ModelDistribution {
                    model,
                    calls: stats.calls,
                    input_tokens: totals.input_tokens,
                    output_tokens: totals.output_tokens,
                    cache_creation_tokens: totals.cache_creation_tokens,
                    cache_read_tokens: totals.cache_read_tokens,
                    credits: totals.credits,
                }
            })
            .collect();
        out.sort_by(|a, b| b.calls.cmp(&a.calls));
        out
    }

    /// 上游凭据分布
    pub fn query_by_credential(
        &self,
        window: StatsQueryWindow,
        key_id: Option<u64>,
        cred_filter: Option<&std::collections::HashSet<u64>>,
        view: StatsView,
    ) -> Vec<CredentialDistribution> {
        let inner = self.inner.read();
        let buckets = select_buckets(&inner, window.granularity);
        let mut acc: HashMap<u64, BucketStats> = HashMap::new();
        for b in buckets.iter().filter(|b| bucket_in_window(b, window)) {
            let Some(group) = credential_group_for_key(b, key_id) else {
                continue;
            };
            for (id, stats) in group {
                if let Some(allow) = cred_filter {
                    if !allow.contains(id) {
                        continue;
                    }
                }
                let entry = acc.entry(*id).or_default();
                entry.add_stats(stats);
            }
        }
        let mut out: Vec<CredentialDistribution> = acc
            .into_iter()
            .map(|(id, stats)| {
                let totals = stats.totals(view);
                CredentialDistribution {
                    credential_id: id,
                    calls: stats.calls,
                    input_tokens: totals.input_tokens,
                    output_tokens: totals.output_tokens,
                    cache_creation_tokens: totals.cache_creation_tokens,
                    cache_read_tokens: totals.cache_read_tokens,
                    errors: stats.errors,
                    credits: totals.credits,
                    account_cost: stats.account_cost,
                    sell_consumption: stats.sell_consumption,
                }
            })
            .collect();
        out.sort_by(|a, b| b.calls.cmp(&a.calls));
        out
    }

    /// 入口 Key 分布
    ///
    /// 按 key 维度横向汇总时间窗内的用量。`cred_filter` 为 `Some` 时（分组筛选），
    /// 仅统计命中白名单凭据的记录，走 `by_key_credential`；否则走预聚合的 `by_key`。
    pub fn query_by_key(
        &self,
        window: StatsQueryWindow,
        cred_filter: Option<&std::collections::HashSet<u64>>,
        view: StatsView,
    ) -> Vec<KeyDistribution> {
        let inner = self.inner.read();
        let buckets = select_buckets(&inner, window.granularity);
        let mut acc: HashMap<u64, BucketStats> = HashMap::new();
        for b in buckets.iter().filter(|b| bucket_in_window(b, window)) {
            match cred_filter {
                None => {
                    for (key_id, stats) in &b.by_key {
                        acc.entry(*key_id).or_default().add_stats(stats);
                    }
                }
                Some(allow) => {
                    for (key_id, group) in &b.by_key_credential {
                        let entry = acc.entry(*key_id).or_default();
                        for (cid, cs) in group {
                            if allow.contains(cid) {
                                entry.add_stats(cs);
                            }
                        }
                    }
                }
            }
        }
        let mut out: Vec<KeyDistribution> = acc
            .into_iter()
            .filter(|(_, stats)| stats.calls > 0)
            .map(|(key_id, stats)| {
                let totals = stats.totals(view);
                KeyDistribution {
                    key_id,
                    calls: stats.calls,
                    input_tokens: totals.input_tokens,
                    output_tokens: totals.output_tokens,
                    cache_creation_tokens: totals.cache_creation_tokens,
                    cache_read_tokens: totals.cache_read_tokens,
                    errors: stats.errors,
                    credits: totals.credits,
                    account_cost: stats.account_cost,
                    sell_consumption: stats.sell_consumption,
                }
            })
            .collect();
        out.sort_by(|a, b| b.calls.cmp(&a.calls));
        out
    }

    /// 概览（今日 + 最近 7 天）
    pub fn overview(&self, view: StatsView) -> OverviewStats {
        let inner = self.inner.read();
        let now_local = Local::now();
        let today_start = floor_to_day_epoch(&now_local);

        let mut today = BucketStats::default();
        for b in inner.hour_buckets.iter().filter(|b| b.ts >= today_start) {
            today.add_stats(&b.overall);
        }

        let week_cutoff = floor_to_hour_epoch(&(Utc::now() - Duration::days(7)));
        let mut week = BucketStats::default();
        for b in inner.hour_buckets.iter().filter(|b| b.ts >= week_cutoff) {
            week.add_stats(&b.overall);
        }

        let today_totals = today.totals(view);
        let week_totals = week.totals(view);
        OverviewStats {
            today_calls: today.calls,
            today_input_tokens: today_totals.input_tokens,
            today_output_tokens: today_totals.output_tokens,
            today_errors: today.errors,
            today_credits: today_totals.credits,
            week_calls: week.calls,
            week_input_tokens: week_totals.input_tokens,
            week_output_tokens: week_totals.output_tokens,
            week_credits: week_totals.credits,
        }
    }
}

impl Default for UsageAggregator {
    fn default() -> Self {
        Self::new()
    }
}

/// 把记录写入对应桶；保持 `buckets` 按 `ts` 升序排列，超过容量时移除最旧的。
fn upsert_bucket(buckets: &mut Vec<BucketEntry>, ts: i64, rec: &UsageRecord, max: usize) {
    // 实时写入 99% 命中最新桶，O(1) 快路径
    if let Some(last) = buckets.last_mut() {
        if last.ts == ts {
            add_record_to_bucket(last, rec);
            return;
        }
    }
    match buckets.binary_search_by_key(&ts, |b| b.ts) {
        Ok(idx) => {
            add_record_to_bucket(&mut buckets[idx], rec);
        }
        Err(pos) => {
            let mut entry = BucketEntry {
                ts,
                ..Default::default()
            };
            add_record_to_bucket(&mut entry, rec);
            buckets.insert(pos, entry);
            if buckets.len() > max {
                let excess = buckets.len() - max;
                buckets.drain(..excess);
            }
        }
    }
}

fn add_record_to_bucket(bucket: &mut BucketEntry, rec: &UsageRecord) {
    bucket.overall.add(rec);
    bucket.by_key.entry(rec.key_id).or_default().add(rec);
    bucket
        .by_model
        .entry(rec.model.clone())
        .or_default()
        .add(rec);
    bucket
        .by_key_model
        .entry(rec.key_id)
        .or_default()
        .entry(rec.model.clone())
        .or_default()
        .add(rec);
    if rec.credential_id == 0 {
        return;
    }
    bucket
        .by_credential
        .entry(rec.credential_id)
        .or_default()
        .add(rec);
    bucket
        .by_key_credential
        .entry(rec.key_id)
        .or_default()
        .entry(rec.credential_id)
        .or_default()
        .add(rec);
}

fn bucket_matches_key(bucket: &BucketEntry, key_id: Option<u64>) -> bool {
    key_id
        .map(|id| bucket.by_key.contains_key(&id))
        .unwrap_or(true)
}

fn credential_group_for_key(
    bucket: &BucketEntry,
    key_id: Option<u64>,
) -> Option<&HashMap<u64, BucketStats>> {
    match key_id {
        Some(id) => bucket.by_key_credential.get(&id),
        None => Some(&bucket.by_credential),
    }
}

fn model_group_for_key(
    bucket: &BucketEntry,
    key_id: Option<u64>,
) -> Option<&HashMap<String, BucketStats>> {
    match key_id {
        Some(id) => bucket.by_key_model.get(&id),
        None => Some(&bucket.by_model),
    }
}

fn bucket_in_window(bucket: &BucketEntry, window: StatsQueryWindow) -> bool {
    let effective_start = match window.granularity {
        StatsGranularity::Hour => DateTime::<Utc>::from_timestamp(window.start_ts, 0)
            .map(|dt| floor_to_hour_epoch(&dt))
            .unwrap_or(window.start_ts),
        StatsGranularity::Day => DateTime::<Utc>::from_timestamp(window.start_ts, 0)
            .map(|dt| floor_to_day_epoch(&dt.with_timezone(&Local)))
            .unwrap_or(window.start_ts),
    };
    bucket.ts >= effective_start && bucket.ts < window.end_ts
}

fn select_buckets(inner: &AggregatorInner, granularity: StatsGranularity) -> &[BucketEntry] {
    match granularity {
        StatsGranularity::Hour => &inner.hour_buckets,
        StatsGranularity::Day => &inner.day_buckets,
    }
}

fn stats_for_key(bucket: &BucketEntry, key_id: Option<u64>) -> BucketStats {
    match key_id {
        Some(id) => bucket.by_key.get(&id).copied().unwrap_or_default(),
        None => bucket.overall,
    }
}

fn floor_to_hour_epoch<Tz: TimeZone>(dt: &DateTime<Tz>) -> i64 {
    dt.timestamp() - (dt.minute() as i64) * 60 - (dt.second() as i64)
}

fn floor_to_day_epoch(dt: &DateTime<Local>) -> i64 {
    let mapped = Local.with_ymd_and_hms(dt.year(), dt.month(), dt.day(), 0, 0, 0);
    mapped
        .earliest()
        .or_else(|| mapped.latest())
        .map(|d| d.timestamp())
        .unwrap_or_else(|| floor_to_hour_epoch(dt) - (dt.hour() as i64) * 3600)
}

fn ts_to_rfc3339(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|d| d.to_rfc3339())
        .unwrap_or_default()
}

pub type SharedRecorder = Arc<UsageRecorder>;
pub type SharedAggregator = Arc<UsageAggregator>;

#[cfg(test)]
mod tests {
    use super::*;

    fn activity_test_time() -> DateTime<Utc> {
        Local
            .with_ymd_and_hms(2026, 11, 4, 12, 0, 0)
            .single()
            .unwrap()
            .with_timezone(&Utc)
    }

    fn activity_record(credential_id: u64, timestamp: DateTime<Utc>, status: &str) -> UsageRecord {
        UsageRecord {
            ts: timestamp.to_rfc3339(),
            key_id: 1,
            credential_id,
            model: "activity-test".to_string(),
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            credits: 0.0,
            duration_ms: 100,
            status: status.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn credential_activity_counts_completed_requests_by_credential() {
        let aggregator = UsageAggregator::new();
        let now = activity_test_time();
        for (credential_id, age, status) in [
            (7, 0, "success"),
            (7, 0, "error"),
            (7, 59, "success"),
            (7, 60, "error"),
            (7, 3600, "success"),
            (8, 5, "success"),
            (9, 2 * 86400, "success"),
            (0, 0, "error"),
        ] {
            aggregator.ingest_at(
                &activity_record(credential_id, now - Duration::seconds(age), status),
                now,
            );
        }

        let activity = aggregator.query_credential_activity_at(now);
        assert_eq!(activity.len(), 2);
        assert_eq!(
            activity[&7],
            CredentialActivity {
                today_calls: 5,
                rpm: 3
            }
        );
        assert_eq!(
            activity[&8],
            CredentialActivity {
                today_calls: 1,
                rpm: 1
            }
        );
        let json = serde_json::to_value(activity).unwrap();
        assert_eq!(json["7"]["todayCalls"], 5);
        assert_eq!(json["7"]["rpm"], 3);
    }

    #[test]
    fn credential_activity_rpm_expires_without_new_requests() {
        let aggregator = UsageAggregator::new();
        let now = activity_test_time();
        aggregator.ingest_at(&activity_record(7, now, "success"), now);

        assert_eq!(
            aggregator.query_credential_activity_at(now + Duration::seconds(59))[&7].rpm,
            1
        );
        assert_eq!(
            aggregator.query_credential_activity_at(now + Duration::seconds(60))[&7],
            CredentialActivity {
                today_calls: 1,
                rpm: 0
            }
        );
    }

    #[test]
    fn credential_activity_resets_today_at_local_midnight() {
        let aggregator = UsageAggregator::new();
        let now = Local
            .with_ymd_and_hms(2026, 11, 5, 0, 0, 30)
            .single()
            .unwrap()
            .with_timezone(&Utc);
        aggregator.ingest_at(
            &activity_record(7, now - Duration::seconds(45), "success"),
            now,
        );
        aggregator.ingest_at(
            &activity_record(7, now - Duration::seconds(15), "error"),
            now,
        );

        assert_eq!(
            aggregator.query_credential_activity_at(now)[&7],
            CredentialActivity {
                today_calls: 1,
                rpm: 2
            }
        );
        assert!(
            aggregator
                .query_credential_activity_at(now + Duration::days(1))
                .is_empty()
        );
    }

    #[test]
    fn credential_activity_accepts_out_of_order_records() {
        let aggregator = UsageAggregator::new();
        let now = activity_test_time();
        for age in [1, 59, 120, 2] {
            aggregator.ingest_at(
                &activity_record(7, now - Duration::seconds(age), "success"),
                now,
            );
        }
        assert_eq!(
            aggregator.query_credential_activity_at(now)[&7],
            CredentialActivity {
                today_calls: 4,
                rpm: 3
            }
        );
    }

    #[test]
    fn credential_activity_preserves_newer_concurrent_records() {
        let aggregator = UsageAggregator::new();
        let earlier = activity_test_time();
        let later = earlier + Duration::seconds(1);
        aggregator.ingest_at(&activity_record(7, later, "success"), later);
        aggregator.ingest_at(&activity_record(7, earlier, "success"), earlier);

        assert_eq!(
            aggregator.query_credential_activity_at(later)[&7],
            CredentialActivity {
                today_calls: 2,
                rpm: 2
            }
        );
    }

    #[test]
    fn credential_activity_bounds_recent_buckets_and_ignores_future_rpm() {
        let aggregator = UsageAggregator::new();
        let start = activity_test_time();
        for elapsed in 0..=120 {
            let now = start + Duration::seconds(elapsed);
            aggregator.ingest_at(&activity_record(7, now, "success"), now);
        }
        let now = start + Duration::seconds(120);
        aggregator.ingest_at(&activity_record(7, start, "success"), now);
        aggregator.ingest_at(
            &activity_record(7, now + Duration::seconds(1), "success"),
            now,
        );

        assert_eq!(aggregator.inner.read().recent_credential_calls.len(), 60);
        assert_eq!(aggregator.query_credential_activity_at(now)[&7].rpm, 60);
    }

    #[test]
    fn credential_activity_rebuilds_from_usage_logs() {
        let directory =
            std::env::temp_dir().join(format!("kiro-activity-{}", uuid::Uuid::new_v4()));
        let recorder = UsageRecorder::with_retention(directory.clone(), RETENTION_DAYS);
        let now = Utc::now();
        recorder.record(&activity_record(7, now, "success"));
        recorder.record(&activity_record(7, now, "error"));
        drop(recorder);

        let aggregator = UsageAggregator::new();
        aggregator.rebuild_from_logs(&directory);
        assert_eq!(
            aggregator.query_credential_activity_at(now)[&7],
            CredentialActivity {
                today_calls: 2,
                rpm: 2
            }
        );
        for entry in std::fs::read_dir(&directory).unwrap() {
            std::fs::remove_file(entry.unwrap().path()).unwrap();
        }
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn parse_log_filename() {
        assert!(parse_usage_log_filename("usage_log.2026-05-22.jsonl").is_some());
        assert!(parse_usage_log_filename("foo.bar").is_none());
    }

    #[test]
    fn aggregator_basic_ingest_and_overview() {
        let agg = UsageAggregator::new();
        let now = Utc::now();
        let rec = UsageRecord {
            ts: now.to_rfc3339(),
            key_id: 1,
            credential_id: 5,
            model: "claude-opus-4-7".to_string(),
            input_tokens: 1000,
            output_tokens: 200,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            credits: 0.05,
            duration_ms: 1500,
            status: "success".to_string(),
            ..Default::default()
        };
        agg.ingest(&rec);
        agg.ingest(&rec);

        let ov = agg.overview(StatsView::Billed);
        assert_eq!(ov.today_calls, 2);
        assert_eq!(ov.today_input_tokens, 2000);

        let window = StatsQueryWindow::preset(Range::Last24h, StatsGranularity::Hour);
        let series = agg.query_timeseries(window, None, None, StatsView::Billed);
        assert!(!series.is_empty());

        let by_model = agg.query_by_model(window, None, StatsView::Billed);
        assert_eq!(by_model.len(), 1);
        assert_eq!(by_model[0].model, "claude-opus-4-7");
        assert_eq!(by_model[0].calls, 2);

        let by_cred = agg.query_by_credential(window, None, None, StatsView::Billed);
        assert_eq!(by_cred.len(), 1);
        assert_eq!(by_cred[0].credential_id, 5);

        let by_key = agg.query_by_key(window, None, StatsView::Billed);
        assert_eq!(by_key.len(), 1);
        assert_eq!(by_key[0].key_id, 1);
        assert_eq!(by_key[0].calls, 2);
        assert_eq!(by_key[0].input_tokens, 2000);
    }

    /// 原始与计费后两套口径分开累计，按 view 取值；calls / errors / 成本与口径无关。
    #[test]
    fn views_select_raw_or_billed_totals() {
        let agg = UsageAggregator::new();
        let rec = UsageRecord {
            ts: Utc::now().to_rfc3339(),
            key_id: 1,
            credential_id: 5,
            model: "m".to_string(),
            // 计费后：加量 1.2 倍并改成 80% 命中
            input_tokens: 800,
            output_tokens: 500,
            cache_creation_tokens: 1600,
            cache_read_tokens: 9600,
            credits: 0.36,
            raw_input_tokens: 1000,
            raw_output_tokens: 500,
            raw_cache_creation_tokens: 2000,
            raw_cache_read_tokens: 7000,
            raw_credits: 0.30,
            account_cost: 0.30,
            sell_consumption: 0.72,
            status: "success".to_string(),
            ..Default::default()
        };
        agg.ingest(&rec);
        let window = StatsQueryWindow::preset(Range::Last24h, StatsGranularity::Hour);

        let raw = &agg.query_timeseries(window, None, None, StatsView::Raw)[0];
        assert_eq!(
            (raw.input_tokens, raw.cache_creation_tokens, raw.cache_read_tokens),
            (1000, 2000, 7000)
        );
        assert!((raw.credits - 0.30).abs() < 1e-12);

        let billed = &agg.query_timeseries(window, None, None, StatsView::Billed)[0];
        assert_eq!(
            (billed.input_tokens, billed.cache_creation_tokens, billed.cache_read_tokens),
            (800, 1600, 9600)
        );
        assert!((billed.credits - 0.36).abs() < 1e-12);

        // 与口径无关的字段两边一致
        assert_eq!(raw.calls, billed.calls);
        assert!((raw.sell_consumption - 0.72).abs() < 1e-12);
        assert!((billed.account_cost - 0.30).abs() < 1e-12);

        let by_key = agg.query_by_key(window, None, StatsView::Raw);
        assert_eq!(by_key[0].cache_read_tokens, 7000);
        let by_model = agg.query_by_model(window, None, StatsView::Billed);
        assert_eq!(by_model[0].cache_read_tokens, 9600);
        let by_cred = agg.query_by_credential(window, None, None, StatsView::Raw);
        assert_eq!(by_cred[0].input_tokens, 1000);
        assert_eq!(agg.overview(StatsView::Raw).today_input_tokens, 1000);
        assert_eq!(agg.overview(StatsView::Billed).today_input_tokens, 800);
    }

    /// 加入原始字段之前写入的 JSONL 记录没有 raw*，原始口径回填为计费后的值。
    #[test]
    fn records_without_raw_fields_backfill_raw_view() {
        let line = format!(
            r#"{{"ts":"{}","keyId":1,"credentialId":5,"model":"m","inputTokens":120,"outputTokens":30,"cacheReadTokens":50,"credits":0.1,"status":"success"}}"#,
            Utc::now().to_rfc3339()
        );
        let rec: UsageRecord = serde_json::from_str(&line).unwrap();
        let agg = UsageAggregator::new();
        agg.ingest(&rec);
        let window = StatsQueryWindow::preset(Range::Last24h, StatsGranularity::Hour);
        let raw = &agg.query_timeseries(window, None, None, StatsView::Raw)[0];
        assert_eq!((raw.input_tokens, raw.cache_read_tokens), (120, 50));
        assert!((raw.credits - 0.1).abs() < 1e-12);
    }

    #[test]
    fn stats_view_parses_query_values() {
        assert_eq!(StatsView::parse("raw"), Some(StatsView::Raw));
        assert_eq!(StatsView::parse("billed"), Some(StatsView::Billed));
        assert_eq!(StatsView::parse("modified"), None);
        assert_eq!(StatsView::default(), StatsView::Billed);
    }

    #[test]
    fn query_by_key_ranks_multiple_keys() {
        let agg = UsageAggregator::new();
        let now = Utc::now().to_rfc3339();
        let mk = |key_id: u64, cred: u64, input: u64| UsageRecord {
            ts: now.clone(),
            key_id,
            credential_id: cred,
            model: "m".to_string(),
            input_tokens: input,
            output_tokens: 10,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            credits: 0.01,
            duration_ms: 100,
            status: "success".to_string(),
            ..Default::default()
        };
        agg.ingest(&mk(1, 5, 100));
        agg.ingest(&mk(2, 6, 300));
        agg.ingest(&mk(2, 6, 300));

        let window = StatsQueryWindow::preset(Range::Last24h, StatsGranularity::Hour);
        let by_key = agg.query_by_key(window, None, StatsView::Billed);
        assert_eq!(by_key.len(), 2);
        // key 2 调用更多 → 排在前面
        assert_eq!(by_key[0].key_id, 2);
        assert_eq!(by_key[0].calls, 2);
        assert_eq!(by_key[0].input_tokens, 600);
        assert_eq!(by_key[1].key_id, 1);

        // 分组白名单只放行凭据 5 → 仅 key 1 命中
        let allow: std::collections::HashSet<u64> = [5u64].into_iter().collect();
        let filtered = agg.query_by_key(window, Some(&allow), StatsView::Billed);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].key_id, 1);
        assert_eq!(filtered[0].input_tokens, 100);
    }

    #[test]
    fn credential_cache_totals_respect_key_group_and_window() {
        let agg = UsageAggregator::new();
        let now = activity_test_time();
        for (credential, key, input, write, read, age) in [
            (5, 1, 0, 100, 900, 0),
            (5, 2, 900, 10, 90, 0),
            (6, 1, 200, 50, 0, 0),
            (5, 1, 99_999, 99_999, 99_999, 24),
        ] {
            let mut rec = activity_record(credential, now - Duration::hours(age), "success");
            rec.key_id = key;
            rec.input_tokens = input;
            rec.cache_creation_tokens = write;
            rec.cache_read_tokens = read;
            agg.ingest_at(&rec, now);
        }
        let window = StatsQueryWindow {
            start_ts: now.timestamp() - 3600,
            end_ts: now.timestamp() + 3600,
            granularity: StatsGranularity::Hour,
        };
        let rows = agg.query_by_credential(window, None, None, StatsView::Billed);
        let five = rows.iter().find(|row| row.credential_id == 5).unwrap();
        assert_eq!(
            (
                five.calls,
                five.input_tokens,
                five.cache_creation_tokens,
                five.cache_read_tokens
            ),
            (2, 900, 110, 990)
        );
        let json = serde_json::to_value(five).unwrap();
        assert_eq!(json["cacheCreationTokens"], 110);
        assert_eq!(json["cacheReadTokens"], 990);
        let key_rows = agg.query_by_credential(window, Some(1), None, StatsView::Billed);
        let five = key_rows.iter().find(|row| row.credential_id == 5).unwrap();
        assert_eq!(
            (five.cache_creation_tokens, five.cache_read_tokens),
            (100, 900)
        );
        let allowed = [6].into_iter().collect();
        let group_rows = agg.query_by_credential(window, None, Some(&allowed), StatsView::Billed);
        assert_eq!(group_rows.len(), 1);
        assert_eq!(
            (
                group_rows[0].credential_id,
                group_rows[0].cache_creation_tokens,
                group_rows[0].cache_read_tokens
            ),
            (6, 50, 0)
        );
    }

    #[test]
    fn credential_cache_totals_include_failed_usage_and_report_errors() {
        let agg = UsageAggregator::new();
        let now = activity_test_time();
        // A successful snapshot, a failed request with provider usage, and a
        // failed request whose only available usage is estimated prompt input.
        for (status, input, write, read) in [
            ("success", 100, 100, 800),
            ("error", 20, 30, 50),
            ("error", 900, 0, 0),
        ] {
            let mut rec = activity_record(5, now, status);
            rec.input_tokens = input;
            rec.cache_creation_tokens = write;
            rec.cache_read_tokens = read;
            agg.ingest_at(&rec, now);
        }
        for granularity in [StatsGranularity::Hour, StatsGranularity::Day] {
            let window = StatsQueryWindow {
                start_ts: now.timestamp() - 86400,
                end_ts: now.timestamp() + 3600,
                granularity,
            };
            let rows = agg.query_by_credential(window, None, None, StatsView::Billed);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].calls, 3);
            assert_eq!(rows[0].errors, 2);
            assert_eq!(rows[0].input_tokens, 1020);
            assert_eq!(rows[0].cache_creation_tokens, 130);
            assert_eq!(rows[0].cache_read_tokens, 850);
        }
    }

    #[test]
    fn aggregator_filters_by_client_key() {
        let agg = UsageAggregator::new();
        let now = Utc::now().to_rfc3339();
        let rec_a = UsageRecord {
            ts: now.clone(),
            key_id: 1,
            credential_id: 5,
            model: "m-a".to_string(),
            input_tokens: 100,
            output_tokens: 20,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            credits: 0.01,
            duration_ms: 100,
            status: "success".to_string(),
            ..Default::default()
        };
        let rec_b = UsageRecord {
            ts: now,
            key_id: 2,
            credential_id: 6,
            model: "m-b".to_string(),
            input_tokens: 300,
            output_tokens: 40,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            credits: 0.02,
            duration_ms: 200,
            status: "error".to_string(),
            ..Default::default()
        };
        agg.ingest(&rec_a);
        agg.ingest(&rec_b);

        let window = StatsQueryWindow::preset(Range::Last24h, StatsGranularity::Hour);
        let series = agg.query_timeseries(window, Some(1), None, StatsView::Billed);
        assert_eq!(series.iter().map(|p| p.calls).sum::<u64>(), 1);
        assert_eq!(series.iter().map(|p| p.input_tokens).sum::<u64>(), 100);

        let by_model = agg.query_by_model(window, Some(1), StatsView::Billed);
        assert_eq!(by_model.len(), 1);
        assert_eq!(by_model[0].model, "m-a");

        let by_cred = agg.query_by_credential(window, Some(1), None, StatsView::Billed);
        assert_eq!(by_cred.len(), 1);
        assert_eq!(by_cred[0].credential_id, 5);
    }

    #[test]
    fn aggregator_filters_by_custom_window_and_granularity() {
        let agg = UsageAggregator::new();
        let today = Local::now().date_naive();
        let yesterday = today - Duration::days(1);
        let yesterday_noon = Local
            .with_ymd_and_hms(
                yesterday.year(),
                yesterday.month(),
                yesterday.day(),
                12,
                0,
                0,
            )
            .single()
            .unwrap()
            .with_timezone(&Utc)
            .to_rfc3339();
        let today_noon = Local
            .with_ymd_and_hms(today.year(), today.month(), today.day(), 12, 0, 0)
            .single()
            .unwrap()
            .with_timezone(&Utc)
            .to_rfc3339();
        let rec_yesterday = UsageRecord {
            ts: yesterday_noon,
            key_id: 0,
            credential_id: 5,
            model: "m-yesterday".to_string(),
            input_tokens: 100,
            output_tokens: 20,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            credits: 0.01,
            duration_ms: 100,
            status: "success".to_string(),
            ..Default::default()
        };
        let rec_today = UsageRecord {
            ts: today_noon,
            key_id: 0,
            credential_id: 5,
            model: "m-today".to_string(),
            input_tokens: 300,
            output_tokens: 40,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            credits: 0.02,
            duration_ms: 100,
            status: "success".to_string(),
            ..Default::default()
        };
        agg.ingest(&rec_yesterday);
        agg.ingest(&rec_today);

        let start_ts = Local
            .with_ymd_and_hms(today.year(), today.month(), today.day(), 0, 0, 0)
            .single()
            .unwrap()
            .timestamp();
        let end_ts = Local
            .with_ymd_and_hms(today.year(), today.month(), today.day(), 23, 59, 59)
            .single()
            .unwrap()
            .timestamp();
        let hour_window = StatsQueryWindow {
            start_ts,
            end_ts,
            granularity: StatsGranularity::Hour,
        };
        let day_window = StatsQueryWindow {
            start_ts,
            end_ts,
            granularity: StatsGranularity::Day,
        };

        let hourly = agg.query_timeseries(hour_window, None, None, StatsView::Billed);
        assert_eq!(hourly.iter().map(|p| p.calls).sum::<u64>(), 1);
        assert_eq!(hourly.iter().map(|p| p.input_tokens).sum::<u64>(), 300);

        let daily = agg.query_timeseries(day_window, None, None, StatsView::Billed);
        assert_eq!(daily.iter().map(|p| p.calls).sum::<u64>(), 1);
        assert_eq!(daily.iter().map(|p| p.output_tokens).sum::<u64>(), 40);
    }

    #[test]
    fn error_record_increments_errors() {
        let agg = UsageAggregator::new();
        let rec = UsageRecord {
            ts: Utc::now().to_rfc3339(),
            key_id: 0,
            credential_id: 0,
            model: "claude-opus-4-7".to_string(),
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            credits: 0.0,
            duration_ms: 100,
            status: "error".to_string(),
            ..Default::default()
        };
        agg.ingest(&rec);
        let ov = agg.overview(StatsView::Billed);
        assert_eq!(ov.today_errors, 1);
    }

    #[test]
    fn floor_to_hour_epoch_preserves_distinct_dst_fallback_hours() {
        // 模拟夏令时回拨日重叠的本地 01:30（UTC-4 与 UTC-5），不应塌缩为 0，且相差 3600 秒
        let first_0130 = DateTime::parse_from_rfc3339("2026-11-01T01:30:45-04:00").unwrap();
        let second_0130 = DateTime::parse_from_rfc3339("2026-11-01T01:30:45-05:00").unwrap();

        let h1 = floor_to_hour_epoch(&first_0130);
        let h2 = floor_to_hour_epoch(&second_0130);

        assert_ne!(h1, 0);
        assert_ne!(h2, 0);
        assert_eq!(h1, DateTime::parse_from_rfc3339("2026-11-01T01:00:00-04:00").unwrap().timestamp());
        assert_eq!(h2, DateTime::parse_from_rfc3339("2026-11-01T01:00:00-05:00").unwrap().timestamp());
        assert_eq!(h2 - h1, 3600);
    }

    #[test]
    fn non_finite_floats_do_not_poison_bucket_totals() {
        let agg = UsageAggregator::new();
        let now = Utc::now().to_rfc3339();
        agg.ingest(&UsageRecord {
            ts: now.clone(),
            key_id: 1,
            credential_id: 1,
            model: "claude-opus-4-7".to_string(),
            credits: 1.5,
            account_cost: 0.5,
            sell_consumption: 2.0,
            status: "success".to_string(),
            ..Default::default()
        });
        agg.ingest(&UsageRecord {
            ts: now,
            key_id: 1,
            credential_id: 1,
            model: "claude-opus-4-7".to_string(),
            credits: f64::NAN,
            account_cost: f64::INFINITY,
            sell_consumption: f64::NEG_INFINITY,
            status: "success".to_string(),
            ..Default::default()
        });
        let ov = agg.overview(StatsView::Billed);
        assert_eq!(ov.today_calls, 2);
        assert!((ov.today_credits - 1.5).abs() < 1e-9);
    }

    #[test]
    fn upsert_bucket_maintains_sorted_order_and_evicts_oldest() {
        let mut buckets = Vec::new();
        let rec = UsageRecord {
            status: "success".to_string(),
            ..Default::default()
        };
        upsert_bucket(&mut buckets, 300, &rec, 3);
        upsert_bucket(&mut buckets, 100, &rec, 3);
        upsert_bucket(&mut buckets, 200, &rec, 3);
        upsert_bucket(&mut buckets, 400, &rec, 3);
        let ts_list: Vec<i64> = buckets.iter().map(|b| b.ts).collect();
        assert_eq!(ts_list, vec![200, 300, 400]);
    }

    #[test]
    fn mid_hour_and_mid_day_window_retains_oldest_partial_bucket() {
        let agg = UsageAggregator::new();
        // 模拟当前时间位于半点 14:40:00Z，23 小时 50 分钟前（昨天 14:50:00Z）的记录落在昨天 14:00:00Z 桶内
        let now = DateTime::parse_from_rfc3339("2026-08-10T14:40:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let rec_23h50m_ago = UsageRecord {
            ts: "2026-08-09T14:50:00Z".to_string(),
            key_id: 1,
            credential_id: 1,
            model: "claude-sonnet-4-6".to_string(),
            input_tokens: 500,
            status: "success".to_string(),
            ..Default::default()
        };
        agg.ingest_at(&rec_23h50m_ago, now);

        let hour_win = StatsQueryWindow {
            start_ts: now.timestamp() - 24 * 3600,
            end_ts: now.timestamp() + 1,
            granularity: StatsGranularity::Hour,
        };
        let series = agg.query_timeseries(hour_win, None, None, StatsView::Billed);
        assert_eq!(series.iter().map(|p| p.calls).sum::<u64>(), 1);

        let day_win = StatsQueryWindow {
            start_ts: now.timestamp() - 24 * 3600,
            end_ts: now.timestamp() + 1,
            granularity: StatsGranularity::Day,
        };
        let day_series = agg.query_timeseries(day_win, None, None, StatsView::Billed);
        assert_eq!(day_series.iter().map(|p| p.calls).sum::<u64>(), 1);
    }
}
