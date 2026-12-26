//! Anthropic 定义的工具（Anthropic-defined tools）适配
//!
//! `bash_20250124`、`computer_20251124`、`text_editor_20250728`、`memory_20250818` 这类工具
//! 在请求里只写 `type`（及少量环境配置字段如屏幕分辨率、`enable_zoom`、`max_characters`），
//! 不带 `input_schema`——schema 由官方 API 在服务端固定。Kiro 没有这套约定，原样转发过去
//! 就是一个空 schema 的函数，模型根本不知道能填什么，这些工具等于完全失效。
//!
//! 这里按官方文档给出它们各自的入参 schema 与说明，并按版本与配置字段细分差异。
//! 工具由客户端执行，所以名字和参数名保持与客户端一致，模型产出的 `tool_use` 可以原样交给客户端。

use super::types::Tool;

/// 一次工具适配的结果：发给上游的描述与 schema。
pub(crate) struct TypedToolSpec {
    pub description: String,
    pub schema: serde_json::Value,
}

/// 识别本网关未实现的服务端托管工具 `type`。
///
/// 这类工具在官方 API 中由 Anthropic 云端执行并返回 `server_tool_use` + `*_tool_result`，
/// 客户端本地没有执行器；若以普通空 schema 函数透传给 Kiro，模型一旦调用会吐出裸 `tool_use`
/// 导致下游 SDK 报错并暴露底层非官方实现，因此必须在入口显式拦截（400 `invalid_request_error`）。
pub(crate) fn unsupported_server_tool_type(tool_type: &str) -> Option<&'static str> {
    let t = tool_type.trim();
    if t.starts_with("code_execution") {
        Some("code_execution")
    } else if t.starts_with("tool_search_tool") {
        Some("tool_search_tool")
    } else if t == "mcp_toolset" || t.starts_with("mcp_") {
        Some("mcp_toolset")
    } else if t.starts_with("advisor") {
        Some("advisor")
    } else {
        None
    }
}

/// 按完整 [`Tool`] 配置匹配 Anthropic 定义的客户端执行工具。
pub(crate) fn typed_tool_spec_for_tool(tool: &Tool) -> Option<TypedToolSpec> {
    let tool_type = tool.tool_type.as_deref()?.trim();
    if tool_type.is_empty() {
        return None;
    }

    if tool_type.starts_with("bash_") {
        return Some(bash_spec());
    }

    if tool_type.starts_with("text_editor_")
        || tool_type.starts_with("str_replace_based_edit_tool")
        || tool_type == "str_replace_editor"
    {
        return Some(text_editor_spec(tool_type, tool.max_characters));
    }

    if tool_type.starts_with("computer_") || tool_type.starts_with("computer_toolset") {
        return Some(computer_spec(
            tool_type,
            tool.display_width_px,
            tool.display_height_px,
            tool.display_number,
            tool.enable_zoom,
        ));
    }

    if tool_type.starts_with("memory_") {
        return Some(memory_spec());
    }

    None
}

/// 按 `type` 字符串匹配默认配置的 Anthropic 定义工具（供无额外配置场景及单测使用）。
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn typed_tool_spec(tool_type: &str) -> Option<TypedToolSpec> {
    let tool = Tool {
        tool_type: Some(tool_type.to_string()),
        ..Default::default()
    };
    typed_tool_spec_for_tool(&tool)
}

fn bash_spec() -> TypedToolSpec {
    TypedToolSpec {
        description: "Run a shell command on the user's machine and return its output. \
            The shell session persists across calls unless `restart` is true. \
            The client executes it and replies with the result."
            .to_string(),
        schema: serde_json::json!({
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "The bash command to run. Omit when `restart` is true."
                },
                "restart": {
                    "type": "boolean",
                    "description": "Set to true to restart the bash session."
                }
            },
            "required": [],
            "additionalProperties": false
        }),
    }
}

/// 旧版 `text_editor_20241022` / `text_editor_20250124` 支持 `undo_edit`；
/// `text_editor_20250429`、`text_editor_20250728` 及 `str_replace_based_edit_tool` 已移除 `undo_edit`。
fn text_editor_supports_undo(tool_type: &str) -> bool {
    matches!(
        tool_type,
        "text_editor_20241022" | "text_editor_20250124" | "str_replace_editor"
    )
}

fn text_editor_spec(tool_type: &str, max_characters: Option<u32>) -> TypedToolSpec {
    let supports_undo = text_editor_supports_undo(tool_type);
    let commands = if supports_undo {
        serde_json::json!(["view", "create", "str_replace", "insert", "undo_edit"])
    } else {
        serde_json::json!(["view", "create", "str_replace", "insert"])
    };

    let mut description = if supports_undo {
        "View and modify files on the user's machine. \
         Operations: `view` (show a file or directory), `create` (write a new file), \
         `str_replace` (replace an exact unique string), `insert` (insert text after a line), \
         `undo_edit` (revert the last edit made to a file). \
         The client executes it and replies with the result."
            .to_string()
    } else {
        "View and modify files on the user's machine. \
         Operations: `view` (show a file or directory), `create` (write a new file), \
         `str_replace` (replace an exact unique string), `insert` (insert text after a line). \
         The client executes it and replies with the result."
            .to_string()
    };

    if let Some(limit) = max_characters.filter(|&n| n > 0) {
        description.push_str(&format!(
            " File `view` output is truncated to {limit} characters; use `view_range` to inspect large files in sections."
        ));
    }

    TypedToolSpec {
        description,
        schema: serde_json::json!({
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "enum": commands,
                    "description": "The operation to perform."
                },
                "path": {
                    "type": "string",
                    "description": "Absolute path to the file or directory."
                },
                "file_text": {
                    "type": "string",
                    "description": "`create` only: the full contents of the new file."
                },
                "old_str": {
                    "type": "string",
                    "description": "`str_replace` only: the exact text to replace. Must occur uniquely in the file."
                },
                "new_str": {
                    "type": "string",
                    "description": "`str_replace` / `insert` only: the replacement text, or the text to insert."
                },
                "insert_line": {
                    "type": "number",
                    "description": "`insert` only: the line number after which to insert `new_str` (0 inserts at the top)."
                },
                "view_range": {
                    "type": "array",
                    "items": { "type": "number" },
                    "description": "`view` only: [start_line, end_line], 1-indexed; end_line -1 means end of file."
                }
            },
            "required": ["command", "path"],
            "additionalProperties": false
        }),
    }
}

fn computer_spec(
    tool_type: &str,
    display_width_px: Option<u32>,
    display_height_px: Option<u32>,
    display_number: Option<i32>,
    enable_zoom: Option<bool>,
) -> TypedToolSpec {
    let is_legacy_20241022 = tool_type == "computer_20241022";
    let zoom_enabled = !is_legacy_20241022
        && (enable_zoom == Some(true) || tool_type.starts_with("computer_toolset"));

    let mut description = String::from(
        "Control the user's desktop screen with mouse and keyboard. \
         The client executes the action and replies with tool output or a screenshot.",
    );
    if let (Some(w), Some(h)) = (
        display_width_px.filter(|&w| w > 0),
        display_height_px.filter(|&h| h > 0),
    ) {
        match display_number {
            Some(num) => description.push_str(&format!(
                " The screen resolution is {w}x{h} pixels (display #{num}); keep all [x, y] coordinates within 0 <= x < {w} and 0 <= y < {h}."
            )),
            None => description.push_str(&format!(
                " The screen resolution is {w}x{h} pixels; keep all [x, y] coordinates within 0 <= x < {w} and 0 <= y < {h}."
            )),
        }
    }
    if zoom_enabled {
        description.push_str(
            " Use `zoom` with `region: [x0, y0, x1, y1]` to inspect a cropped region at full resolution.",
        );
    }

    let mut actions: Vec<&str> = if is_legacy_20241022 {
        vec![
            "key",
            "type",
            "mouse_move",
            "left_click",
            "left_click_drag",
            "right_click",
            "middle_click",
            "double_click",
            "screenshot",
            "cursor_position",
        ]
    } else {
        vec![
            "key",
            "type",
            "mouse_move",
            "left_click",
            "left_click_drag",
            "right_click",
            "middle_click",
            "double_click",
            "triple_click",
            "scroll",
            "left_mouse_down",
            "left_mouse_up",
            "hold_key",
            "wait",
            "screenshot",
            "cursor_position",
        ]
    };
    if zoom_enabled {
        actions.push("zoom");
    }

    let mut properties = serde_json::Map::new();
    properties.insert(
        "action".to_string(),
        serde_json::json!({
            "type": "string",
            "enum": actions,
            "description": "The GUI action to perform."
        }),
    );
    properties.insert(
        "coordinate".to_string(),
        serde_json::json!({
            "type": "array",
            "items": { "type": "number" },
            "description": "[x, y] pixel coordinate for click, move, drag target, or scroll position."
        }),
    );
    properties.insert(
        "text".to_string(),
        serde_json::json!({
            "type": "string",
            "description": "Text to type, or key / key combination to press or hold."
        }),
    );
    if !is_legacy_20241022 {
        properties.insert(
            "start_coordinate".to_string(),
            serde_json::json!({
                "type": "array",
                "items": { "type": "number" },
                "description": "`left_click_drag` only: optional [x, y] starting pixel coordinate."
            }),
        );
        properties.insert(
            "scroll_direction".to_string(),
            serde_json::json!({
                "type": "string",
                "enum": ["up", "down", "left", "right"],
                "description": "`scroll` only: direction to scroll."
            }),
        );
        properties.insert(
            "scroll_amount".to_string(),
            serde_json::json!({
                "type": "number",
                "description": "`scroll` only: number of scroll clicks."
            }),
        );
        properties.insert(
            "duration".to_string(),
            serde_json::json!({
                "type": "number",
                "description": "`hold_key` / `wait` only: duration in seconds."
            }),
        );
    }
    if zoom_enabled {
        properties.insert(
            "region".to_string(),
            serde_json::json!({
                "type": "array",
                "items": { "type": "number" },
                "description": "`zoom` only: [x0, y0, x1, y1] bounding box in screen pixel coordinates."
            }),
        );
    }

    TypedToolSpec {
        description,
        schema: serde_json::Value::Object({
            let mut root = serde_json::Map::new();
            root.insert("type".to_string(), serde_json::json!("object"));
            root.insert(
                "properties".to_string(),
                serde_json::Value::Object(properties),
            );
            root.insert("required".to_string(), serde_json::json!(["action"]));
            root.insert("additionalProperties".to_string(), serde_json::json!(false));
            root
        }),
    }
}

fn memory_spec() -> TypedToolSpec {
    TypedToolSpec {
        description: "Store and retrieve persistent memory files across conversations under `/memories`. \
            Operations: `view` (list `/memories` directory or read a file), `create` (create or overwrite a file), \
            `str_replace` (replace unique text in a file), `insert` (insert `insert_text` after `insert_line`), \
            `delete` (remove a file or directory), `rename` (move or rename `old_path` to `new_path`). \
            All paths must start with `/memories`. The client executes it and replies with the result."
            .to_string(),
        schema: serde_json::json!({
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "enum": ["view", "create", "str_replace", "insert", "delete", "rename"],
                    "description": "The memory file operation to perform."
                },
                "path": {
                    "type": "string",
                    "description": "Path inside `/memories` (required for `view`, `create`, `str_replace`, `insert`, `delete`)."
                },
                "view_range": {
                    "type": "array",
                    "items": { "type": "number" },
                    "description": "`view` only: optional [start_line, end_line], 1-indexed."
                },
                "file_text": {
                    "type": "string",
                    "description": "`create` only: full text content to write to `path`."
                },
                "old_str": {
                    "type": "string",
                    "description": "`str_replace` only: exact existing substring in `path` to replace."
                },
                "new_str": {
                    "type": "string",
                    "description": "`str_replace` only: replacement text."
                },
                "insert_line": {
                    "type": "number",
                    "description": "`insert` only: line number after which to insert `insert_text` (0 inserts at the top)."
                },
                "insert_text": {
                    "type": "string",
                    "description": "`insert` only: text to insert."
                },
                "old_path": {
                    "type": "string",
                    "description": "`rename` only: source path inside `/memories`."
                },
                "new_path": {
                    "type": "string",
                    "description": "`rename` only: destination path inside `/memories`."
                }
            },
            "required": ["command"],
            "additionalProperties": false
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_schema_allows_restart_without_command() {
        let spec = typed_tool_spec("bash_20250124").unwrap();
        assert_eq!(spec.schema["required"], serde_json::json!([]));
        assert!(spec.schema["properties"]["command"].is_object());
        assert!(spec.schema["properties"]["restart"].is_object());
    }

    #[test]
    fn text_editor_modern_versions_omit_undo_while_legacy_keeps_undo() {
        let current = typed_tool_spec("text_editor_20250728").unwrap();
        let april = typed_tool_spec("text_editor_20250429").unwrap();
        assert_eq!(current.schema, april.schema);
        let current_cmds = current.schema["properties"]["command"]["enum"]
            .as_array()
            .unwrap();
        assert!(current_cmds.contains(&serde_json::json!("str_replace")));
        assert!(!current_cmds.contains(&serde_json::json!("undo_edit")));

        let legacy = typed_tool_spec("text_editor_20250124").unwrap();
        let legacy_cmds = legacy.schema["properties"]["command"]["enum"]
            .as_array()
            .unwrap();
        assert!(legacy_cmds.contains(&serde_json::json!("undo_edit")));

        let with_limit = typed_tool_spec_for_tool(&Tool {
            tool_type: Some("text_editor_20250728".to_string()),
            name: "str_replace_based_edit_tool".to_string(),
            max_characters: Some(10_000),
            ..Default::default()
        })
        .unwrap();
        assert!(with_limit.description.contains("10000"));
    }

    #[test]
    fn computer_schema_injects_resolution_and_zoom_when_enabled() {
        let spec = typed_tool_spec("computer_20250124").unwrap();
        assert_eq!(spec.schema["required"], serde_json::json!(["action"]));
        assert!(spec.schema["properties"]["start_coordinate"].is_object());
        assert!(spec.schema["properties"].get("region").is_none());

        let zoomed = typed_tool_spec_for_tool(&Tool {
            tool_type: Some("computer_20251124".to_string()),
            name: "computer".to_string(),
            display_width_px: Some(1280),
            display_height_px: Some(800),
            display_number: Some(1),
            enable_zoom: Some(true),
            ..Default::default()
        })
        .unwrap();
        assert!(zoomed.description.contains("1280x800"));
        assert!(zoomed.description.contains("display #1"));
        assert!(
            zoomed.schema["properties"]["action"]["enum"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("zoom"))
        );
        assert!(zoomed.schema["properties"]["region"].is_object());
    }

    #[test]
    fn memory_20250818_schema_covers_all_six_commands() {
        let spec = typed_tool_spec("memory_20250818").unwrap();
        assert_eq!(spec.schema["required"], serde_json::json!(["command"]));
        let cmds = spec.schema["properties"]["command"]["enum"]
            .as_array()
            .unwrap();
        for expected in ["view", "create", "str_replace", "insert", "delete", "rename"] {
            assert!(cmds.contains(&serde_json::json!(expected)), "missing {expected}");
        }
        for field in [
            "path",
            "view_range",
            "file_text",
            "old_str",
            "new_str",
            "insert_line",
            "insert_text",
            "old_path",
            "new_path",
        ] {
            assert!(spec.schema["properties"][field].is_object(), "missing {field}");
        }
    }

    #[test]
    fn web_search_and_plain_types_are_not_typed_tools() {
        // web_search 走自己的搜索通道，不在这里处理
        assert!(typed_tool_spec("web_search_20250305").is_none());
        assert!(typed_tool_spec("custom").is_none());
    }

    #[test]
    fn unsupported_server_tool_types_are_detected() {
        assert_eq!(
            unsupported_server_tool_type("code_execution_20250825"),
            Some("code_execution")
        );
        assert_eq!(
            unsupported_server_tool_type("tool_search_tool_bm25_20251119"),
            Some("tool_search_tool")
        );
        assert_eq!(
            unsupported_server_tool_type("mcp_toolset"),
            Some("mcp_toolset")
        );
        assert_eq!(
            unsupported_server_tool_type("advisor_20260301"),
            Some("advisor")
        );
        assert_eq!(unsupported_server_tool_type("web_search_20250305"), None);
        assert_eq!(unsupported_server_tool_type("memory_20250818"), None);
        assert_eq!(unsupported_server_tool_type("custom"), None);
    }
}
