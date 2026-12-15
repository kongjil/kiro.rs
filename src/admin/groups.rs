//! 账号分组管理（独立实体版）
//!
//! 此模块把"分组"从依附于凭据 / 客户端 Key 的字符串标签，提升为一等实体：
//! - 分组在 `groups.json` 中独立持久化（与 `credentials.json` 同目录）
//! - 凭据 / 客户端 Key 的 `groups`/`group` 字段引用分组**名字**（保持 schema 兼容）
//! - 增删改凭据 / Key 时，校验所引用的每个分组名都已注册（防 typo 漂移）
//! - 改名走级联：自动同步所有引用的凭据与 Key
//!
//! 设计参考 `client_keys.rs` 的 RwLock + JSON 持久化模式。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

/// 单个分组（持久化实体）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    /// 分组名（主键，区分大小写、不允许重名、不允许首尾空白）
    pub name: String,
    /// 备注（可选）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// 创建时间（ISO8601）
    pub created_at: String,
    /// 负载均衡模式（None 表示继承全局配置: "priority" 或 "balanced"）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balancing_mode: Option<String>,
    /// 优先级反转（None 表示继承全局配置；true 表示数字大优先，false 表示数字小优先）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invert_priority: Option<bool>,
    /// 分组级身份防自曝开关（None 表示继承全局配置；true 强制开启，false 强制关闭）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_shield: Option<bool>,
}

/// 分组管理器（线程安全 + 自动持久化）
pub struct GroupManager {
    inner: RwLock<Inner>,
    path: Option<PathBuf>,
}

struct Inner {
    /// 按 name 索引；HashMap 保证 O(1) 存在性查询
    entries: std::collections::HashMap<String, Group>,
}

/// 校验并规范化分组名：去除首尾空白，拒绝空串、超长（> 64 字符）、包含 `|` 或保留字 `__none__`（不区分大小写）。
pub fn validate_group_name(name: &str) -> Result<String, &'static str> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("分组名不能为空");
    }
    if trimmed.chars().count() > 64 {
        return Err("分组名过长（最多 64 字符）");
    }
    if trimmed.contains('|') {
        return Err("分组名不能包含 '|'");
    }
    if trimmed.eq_ignore_ascii_case("__none__") {
        return Err("分组名不能使用保留字 __none__");
    }
    Ok(trimmed.to_string())
}

impl GroupManager {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(Inner {
                entries: std::collections::HashMap::new(),
            }),
            path: None,
        }
    }

    /// 从 `groups.json` 加载（不存在时返回空管理器）
    pub fn load<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let list: Vec<Group> = if path.exists() {
            let content = std::fs::read_to_string(&path)?;
            if content.trim().is_empty() {
                Vec::new()
            } else {
                serde_json::from_str(&content)?
            }
        } else {
            Vec::new()
        };

        let mut entries = std::collections::HashMap::with_capacity(list.len());
        for g in list {
            entries.insert(g.name.clone(), g);
        }

        Ok(Self {
            inner: RwLock::new(Inner { entries }),
            path: Some(path),
        })
    }

    fn save_locked(&self, inner: &Inner) {
        let path = match &self.path {
            Some(p) => p,
            None => return,
        };
        let mut list: Vec<&Group> = inner.entries.values().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        match serde_json::to_string_pretty(&list) {
            Ok(json) => {
                if let Err(e) = crate::model::config::atomic_write_file(path, json.as_bytes()) {
                    tracing::warn!("写入分组文件失败: {}", e);
                }
            }
            Err(e) => tracing::warn!("序列化分组失败: {}", e),
        }
    }

    /// 列出所有分组（按 name 字典序）
    pub fn list(&self) -> Vec<Group> {
        let inner = self.inner.read();
        let mut list: Vec<Group> = inner.entries.values().cloned().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    /// 单个查询
    pub fn get(&self, name: &str) -> Option<Group> {
        self.inner.read().entries.get(name).cloned()
    }

    /// 是否存在指定分组（用于凭据 / Key 写入前校验）
    pub fn exists(&self, name: &str) -> bool {
        self.inner.read().entries.contains_key(name)
    }

    /// 校验一组名字是否全部已注册；返回未注册的名字列表（调用方据此决定是否拒绝写入）
    #[allow(dead_code)]
    pub fn missing<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let inner = self.inner.read();
        names
            .into_iter()
            .filter(|n| !inner.entries.contains_key(*n))
            .map(|s| s.to_string())
            .collect()
    }

    /// 创建分组。重名直接报错，不会静默覆盖（避免误创建丢备注）
    #[allow(dead_code)]
    pub fn create(&self, name: String, description: Option<String>) -> anyhow::Result<Group> {
        self.create_with_dispatch(name, description, None, None)
    }

    /// 创建分组，同时可指定分组级调度策略（负载均衡模式与优先级反转）。
    pub fn create_with_dispatch(
        &self,
        name: String,
        description: Option<String>,
        load_balancing_mode: Option<String>,
        invert_priority: Option<bool>,
    ) -> anyhow::Result<Group> {
        self.create_with_options(
            name,
            description,
            load_balancing_mode,
            invert_priority,
            None,
        )
    }

    /// 创建分组，同时可指定调度策略与身份防自曝三态覆盖。
    pub fn create_with_options(
        &self,
        name: String,
        description: Option<String>,
        load_balancing_mode: Option<String>,
        invert_priority: Option<bool>,
        identity_shield: Option<bool>,
    ) -> anyhow::Result<Group> {
        let trimmed = validate_group_name(&name).map_err(anyhow::Error::msg)?;
        let valid_mode = match load_balancing_mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some("priority") => Some("priority".to_string()),
            Some("balanced") => Some("balanced".to_string()),
            Some(other) => anyhow::bail!("不支持的负载均衡模式: {}", other),
            None => None,
        };
        let mut inner = self.inner.write();
        if inner.entries.contains_key(&trimmed) {
            anyhow::bail!("分组已存在: {}", trimmed);
        }
        let group = Group {
            name: trimmed,
            description: description.map(|d| d.trim().to_string()).filter(|d| !d.is_empty()),
            created_at: Utc::now().to_rfc3339(),
            load_balancing_mode: valid_mode,
            invert_priority,
            identity_shield,
        };
        inner.entries.insert(group.name.clone(), group.clone());
        self.save_locked(&inner);
        Ok(group)
    }

    /// 更新分组的身份防自曝三态覆盖（`reset_identity_shield = true` 时恢复为继承全局）。
    pub fn update_identity_shield(
        &self,
        name: &str,
        identity_shield: Option<bool>,
        reset_identity_shield: bool,
    ) -> anyhow::Result<Group> {
        let mut inner = self.inner.write();
        let entry = inner
            .entries
            .get_mut(name)
            .ok_or_else(|| anyhow::anyhow!("分组不存在: {}", name))?;
        if reset_identity_shield {
            entry.identity_shield = None;
        } else if identity_shield.is_some() {
            entry.identity_shield = identity_shield;
        }
        let cloned = entry.clone();
        self.save_locked(&inner);
        Ok(cloned)
    }

    /// 解析请求分组 scope（如 `"default|teamA"`）的身份防自曝覆盖：
    /// 优先取非 `default` 分组的显式配置，其次取 `default` 分组的显式配置；全为 `None` 时返回 `None`。
    pub fn resolve_identity_shield_scope(&self, group_scope: Option<&str>) -> Option<bool> {
        let inner = self.inner.read();
        let names = super::client_keys::split_group_scope(group_scope);
        for name in names.iter().filter(|n| n.as_str() != "default") {
            if let Some(val) = inner.entries.get(name).and_then(|g| g.identity_shield) {
                return Some(val);
            }
        }
        inner
            .entries
            .get("default")
            .and_then(|g| g.identity_shield)
    }

    /// 更新分组的调度模式（负载均衡模式与优先级反转）。
    ///
    /// `reset_*` 为 true 时清空对应覆盖，回退到全局配置。
    pub fn update_dispatch_mode(
        &self,
        name: &str,
        load_balancing_mode: Option<String>,
        reset_load_balancing_mode: bool,
        invert_priority: Option<bool>,
        reset_invert_priority: bool,
    ) -> anyhow::Result<Group> {
        let mut inner = self.inner.write();
        let entry = inner
            .entries
            .get_mut(name)
            .ok_or_else(|| anyhow::anyhow!("分组不存在: {}", name))?;

        if reset_load_balancing_mode {
            entry.load_balancing_mode = None;
        } else if let Some(m) = load_balancing_mode {
            let m_trim = m.trim();
            if m_trim.is_empty() {
                entry.load_balancing_mode = None;
            } else if m_trim == "priority" || m_trim == "balanced" {
                entry.load_balancing_mode = Some(m_trim.to_string());
            } else {
                anyhow::bail!("不支持的负载均衡模式: {}", m_trim);
            }
        }

        if reset_invert_priority {
            entry.invert_priority = None;
        } else if invert_priority.is_some() {
            entry.invert_priority = invert_priority;
        }

        let cloned = entry.clone();
        self.save_locked(&inner);
        Ok(cloned)
    }

    /// 查询指定分组 scope（如 `"default|teamA"`）的调度模式与优先级反转配置（None 表示继承全局）。
    /// 优先按顺序取非 `default` 分组的显式配置，未设置项再回退到 `default` 分组的显式配置。
    pub fn resolve_load_balancing(&self, group: Option<&str>) -> (Option<String>, Option<bool>) {
        let inner = self.inner.read();
        let names = crate::admin::client_keys::split_group_scope(group);
        let mut mode: Option<String> = None;
        let mut invert: Option<bool> = None;
        for name in names.iter().filter(|n| n.as_str() != "default") {
            if let Some(g) = inner.entries.get(name) {
                if mode.is_none() {
                    mode = g.load_balancing_mode.clone();
                }
                if invert.is_none() {
                    invert = g.invert_priority;
                }
                if mode.is_some() && invert.is_some() {
                    return (mode, invert);
                }
            }
        }
        if let Some(def) = inner.entries.get("default") {
            if mode.is_none() {
                mode = def.load_balancing_mode.clone();
            }
            if invert.is_none() {
                invert = def.invert_priority;
            }
        }
        (mode, invert)
    }

    /// 更新备注（不改名字）
    pub fn update_description(
        &self,
        name: &str,
        description: Option<String>,
    ) -> anyhow::Result<Group> {
        let mut inner = self.inner.write();
        let entry = inner
            .entries
            .get_mut(name)
            .ok_or_else(|| anyhow::anyhow!("分组不存在: {}", name))?;
        entry.description = description.map(|d| d.trim().to_string()).filter(|d| !d.is_empty());
        let cloned = entry.clone();
        self.save_locked(&inner);
        Ok(cloned)
    }

    /// 改名。返回 `Ok(new_name)`；调用方负责级联更新凭据 / Key 中的引用。
    /// `new_name` 必须未被占用；若与 `old_name` 完全一致则视为 no-op 直接返回成功。
    /// 内置分组 `"default"` 不允许改名，也不允许将其他分组改名为 `"default"`。
    pub fn rename(&self, old_name: &str, new_name: &str) -> anyhow::Result<Group> {
        if old_name.trim() == "default" {
            anyhow::bail!("内置分组 default 不允许改名");
        }
        let trimmed = validate_group_name(new_name).map_err(anyhow::Error::msg)?;
        if trimmed == "default" {
            anyhow::bail!("不能将分组改名为内置分组 default");
        }

        let mut inner = self.inner.write();
        if !inner.entries.contains_key(old_name) {
            anyhow::bail!("分组不存在: {}", old_name);
        }
        if trimmed == old_name {
            return Ok(inner.entries.get(old_name).cloned().unwrap());
        }
        if inner.entries.contains_key(&trimmed) {
            anyhow::bail!("目标分组名已存在: {}", trimmed);
        }
        let mut group = inner.entries.remove(old_name).unwrap();
        group.name = trimmed;
        inner.entries.insert(group.name.clone(), group.clone());
        self.save_locked(&inner);
        Ok(group)
    }

    /// 删除分组。调用方应先确认无引用（或显式接受级联清理）。
    /// 内置分组 `"default"` 禁止删除（始终返回 `false`）。
    /// 返回 `true` 表示真的删了；返回 `false` 表示不存在或禁止删除。
    pub fn delete(&self, name: &str) -> bool {
        if name.trim() == "default" {
            return false;
        }
        let mut inner = self.inner.write();
        let removed = inner.entries.remove(name).is_some();
        if removed {
            self.save_locked(&inner);
        }
        removed
    }

    /// 确保给定非 `default` 的合法分组名已在注册表中创建；已存在的分组保持原配置不变。
    /// 返回本次新注册的分组数量。
    pub fn ensure_registered<I, S>(&self, names: I) -> usize
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let candidates: Vec<String> = names
            .into_iter()
            .filter_map(|raw| validate_group_name(raw.as_ref()).ok())
            .filter(|name| name != "default")
            .collect();
        if candidates.is_empty() {
            return 0;
        }
        let mut inner = self.inner.write();
        let now = Utc::now().to_rfc3339();
        let mut added = 0usize;
        for name in candidates {
            if !inner.entries.contains_key(&name) {
                inner.entries.insert(
                    name.clone(),
                    Group {
                        name,
                        description: None,
                        created_at: now.clone(),
                        load_balancing_mode: None,
                        invert_priority: None,
                        identity_shield: None,
                    },
                );
                added += 1;
            }
        }
        if added > 0 {
            self.save_locked(&inner);
        }
        added
    }

    /// 启动迁移：从已有名字集合（凭据 groups + Key.group 聚合）反向写入注册表。
    /// 已存在的名字保持原备注 / 创建时间不变；只补缺。返回新增数量。
    pub fn bootstrap_from_existing<I: IntoIterator<Item = String>>(&self, names: I) -> usize {
        let mut inner = self.inner.write();
        let now = Utc::now().to_rfc3339();
        let mut added = 0usize;
        for raw in names {
            let Ok(trimmed) = validate_group_name(&raw) else {
                continue;
            };
            if !inner.entries.contains_key(&trimmed) {
                inner.entries.insert(
                    trimmed.clone(),
                    Group {
                        name: trimmed,
                        description: None,
                        created_at: now.clone(),
                        load_balancing_mode: None,
                        invert_priority: None,
                        identity_shield: None,
                    },
                );
                added += 1;
            }
        }
        if added > 0 {
            self.save_locked(&inner);
        }
        added
    }
}

impl Default for GroupManager {
    fn default() -> Self {
        Self::new()
    }
}

/// 默认管理器路径（相对凭据目录）
pub fn default_path_in(dir: &Path) -> PathBuf {
    dir.join("groups.json")
}

/// Arc 包装，便于注入 axum State
pub type SharedGroupManager = Arc<GroupManager>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_then_list_sorted() {
        let mgr = GroupManager::new();
        mgr.create("zz".into(), None).unwrap();
        mgr.create("aa".into(), Some("first".into())).unwrap();
        let list = mgr.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "aa");
        assert_eq!(list[0].description.as_deref(), Some("first"));
        assert_eq!(list[1].name, "zz");
    }

    #[test]
    fn create_rejects_duplicate() {
        let mgr = GroupManager::new();
        mgr.create("dup".into(), None).unwrap();
        assert!(mgr.create("dup".into(), None).is_err());
        assert!(mgr.create("  dup  ".into(), None).is_err()); // trim 后等价
    }

    #[test]
    fn create_rejects_empty_or_too_long() {
        let mgr = GroupManager::new();
        assert!(mgr.create("".into(), None).is_err());
        assert!(mgr.create("   ".into(), None).is_err());
        assert!(mgr.create("a".repeat(65), None).is_err());
    }

    #[test]
    fn missing_reports_unregistered() {
        let mgr = GroupManager::new();
        mgr.create("known".into(), None).unwrap();
        let missing = mgr.missing(["known", "ghost", "another-ghost"].iter().copied());
        assert_eq!(missing.len(), 2);
        assert!(missing.contains(&"ghost".to_string()));
        assert!(missing.contains(&"another-ghost".to_string()));
    }

    #[test]
    fn rename_swaps_key() {
        let mgr = GroupManager::new();
        mgr.create("old".into(), Some("note".into())).unwrap();
        let renamed = mgr.rename("old", "new").unwrap();
        assert_eq!(renamed.name, "new");
        assert_eq!(renamed.description.as_deref(), Some("note"));
        assert!(!mgr.exists("old"));
        assert!(mgr.exists("new"));
    }

    #[test]
    fn rename_to_existing_fails() {
        let mgr = GroupManager::new();
        mgr.create("a".into(), None).unwrap();
        mgr.create("b".into(), None).unwrap();
        assert!(mgr.rename("a", "b").is_err());
        // 原数据不变
        assert!(mgr.exists("a"));
        assert!(mgr.exists("b"));
    }

    #[test]
    fn rename_same_name_is_noop() {
        let mgr = GroupManager::new();
        mgr.create("x".into(), None).unwrap();
        assert!(mgr.rename("x", "x").is_ok());
        assert!(mgr.rename("x", "  x  ").is_ok());
    }

    #[test]
    fn delete_returns_correct_flag() {
        let mgr = GroupManager::new();
        mgr.create("g".into(), None).unwrap();
        assert!(mgr.delete("g"));
        assert!(!mgr.delete("g"));
        assert!(!mgr.exists("g"));
    }

    #[test]
    fn bootstrap_dedups_and_skips_existing() {
        let mgr = GroupManager::new();
        mgr.create("existing".into(), Some("kept".into())).unwrap();
        let added = mgr.bootstrap_from_existing(vec![
            "existing".into(), // 已存在 → 跳过，备注保留
            "new1".into(),
            "new1".into(), // 重复 → 第二次跳过
            "  new2  ".into(),
            "".into(), // 空 → 跳过
        ]);
        assert_eq!(added, 2); // new1 + new2
        let list = mgr.list();
        assert_eq!(list.len(), 3);
        // existing 的备注没被覆盖
        let existing = mgr.get("existing").unwrap();
        assert_eq!(existing.description.as_deref(), Some("kept"));
    }

    #[test]
    fn load_empty_file_yields_empty_manager() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("kiro_test_groups_empty_{}.json", std::process::id()));
        std::fs::write(&path, "").unwrap();
        let mgr = GroupManager::load(&path).unwrap();
        assert!(mgr.list().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn save_roundtrip_preserves_data() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("kiro_test_groups_{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let mgr = GroupManager::load(&path).unwrap();
        mgr.create("alpha".into(), Some("a-desc".into())).unwrap();
        mgr.create("beta".into(), None).unwrap();

        // 重新加载
        let mgr2 = GroupManager::load(&path).unwrap();
        let list = mgr2.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "alpha");
        assert_eq!(list[0].description.as_deref(), Some("a-desc"));
        assert_eq!(list[1].name, "beta");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_group_dispatch_mode_and_resolve() {
        let mgr = GroupManager::new();
        // 创建带调度模式的分组
        let g1 = mgr
            .create_with_dispatch(
                "g1".into(),
                None,
                Some("balanced".into()),
                Some(true),
            )
            .unwrap();
        assert_eq!(g1.load_balancing_mode.as_deref(), Some("balanced"));
        assert_eq!(g1.invert_priority, Some(true));

        let (mode, invert) = mgr.resolve_load_balancing(Some("g1"));
        assert_eq!(mode.as_deref(), Some("balanced"));
        assert_eq!(invert, Some(true));

        // 更新调度模式
        let updated = mgr
            .update_dispatch_mode("g1", Some("priority".into()), false, Some(false), false)
            .unwrap();
        assert_eq!(updated.load_balancing_mode.as_deref(), Some("priority"));
        assert_eq!(updated.invert_priority, Some(false));

        // 重置为跟随全局
        let reset = mgr
            .update_dispatch_mode("g1", None, true, None, true)
            .unwrap();
        assert_eq!(reset.load_balancing_mode, None);
        assert_eq!(reset.invert_priority, None);

        let (mode_reset, invert_reset) = mgr.resolve_load_balancing(Some("g1"));
        assert_eq!(mode_reset, None);
        assert_eq!(invert_reset, None);

        // 不支持的模式报错
        assert!(mgr
            .update_dispatch_mode("g1", Some("invalid_mode".into()), false, None, false)
            .is_err());
        assert!(mgr
            .create_with_dispatch("g2".into(), None, Some("invalid_mode".into()), None)
            .is_err());
    }

    #[test]
    fn test_resolve_load_balancing_pipe_joined_scope_and_default_fallback() {
        let mgr = GroupManager::new();
        mgr.create_with_dispatch(
            "default".into(),
            None,
            Some("priority".into()),
            Some(false),
        )
        .unwrap();
        mgr.create_with_dispatch("teamA".into(), None, Some("balanced".into()), None)
            .unwrap();
        mgr.create_with_dispatch("teamB".into(), None, None, Some(true))
            .unwrap();

        // 非 default 分组优先于 default，未显式设置的字段回退到 default
        let (mode, invert) = mgr.resolve_load_balancing(Some("default|teamA"));
        assert_eq!(mode.as_deref(), Some("balanced"));
        assert_eq!(invert, Some(false));

        // 多个非 default 分组按确定性顺序分别取首个显式值
        let (mode_ab, invert_ab) = mgr.resolve_load_balancing(Some("default|teamA|teamB"));
        assert_eq!(mode_ab.as_deref(), Some("balanced"));
        assert_eq!(invert_ab, Some(true));

        // 仅 default 时使用 default 显式配置
        let (mode_def, invert_def) = mgr.resolve_load_balancing(Some("default"));
        assert_eq!(mode_def.as_deref(), Some("priority"));
        assert_eq!(invert_def, Some(false));

        // 未注册任何显式配置时返回 (None, None)
        let empty_mgr = GroupManager::new();
        assert_eq!(
            empty_mgr.resolve_load_balancing(Some("default|teamA")),
            (None, None)
        );
    }

    #[test]
    fn test_validate_group_name_rejects_pipe_and_reserved_none() {
        assert!(validate_group_name("a|b").is_err());
        assert!(validate_group_name("__none__").is_err());
        assert!(validate_group_name("  __NONE__  ").is_err());
        assert_eq!(validate_group_name("  teamA  ").unwrap(), "teamA");

        let mgr = GroupManager::new();
        assert!(mgr.create("a|b".into(), None).is_err());
        assert!(mgr.create("__none__".into(), None).is_err());
        assert!(mgr.create("__NoNe__".into(), None).is_err());

        mgr.create("valid".into(), None).unwrap();
        assert!(mgr.rename("valid", "a|b").is_err());
        assert!(mgr.rename("valid", "__none__").is_err());
        assert!(mgr.rename("valid", "__NONE__").is_err());
        assert!(mgr.exists("valid"));
    }

    #[test]
    fn test_default_group_protected_against_rename_and_delete() {
        let mgr = GroupManager::new();
        mgr.create("default".into(), Some("built-in".into()))
            .unwrap();
        mgr.create("teamA".into(), None).unwrap();

        assert!(mgr.rename("default", "renamed").is_err());
        assert!(mgr.rename("teamA", "default").is_err());
        assert!(!mgr.delete("default"));
        assert!(!mgr.delete("  default  "));
        assert!(mgr.exists("default"));
    }

    #[test]
    fn test_ensure_registered_adds_valid_non_default_groups() {
        let mgr = GroupManager::new();
        mgr.create("existing".into(), Some("keep-note".into()))
            .unwrap();
        let added = mgr.ensure_registered(["default", "existing", "teamA", "  teamB  ", "bad|name", "__none__"]);
        assert_eq!(added, 2);
        assert!(!mgr.exists("default"));
        assert!(mgr.exists("teamA"));
        assert!(mgr.exists("teamB"));
        assert!(!mgr.exists("bad|name"));
        assert_eq!(
            mgr.get("existing").unwrap().description.as_deref(),
            Some("keep-note")
        );
    }
}
