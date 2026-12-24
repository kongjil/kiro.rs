//! PDF 文字层提取
//!
//! Kiro 上游只接受文本和图片，没有文档通道。客户端发来的 `document` 块如果是
//! PDF，直接转发只能得到一句「加载失败」，模型看不到文件内容，却常常顺着
//! 上下文编出一份并不存在的摘要——这是最坑人的一类降智。
//!
//! 这里在代理内部把 PDF 的文字层抽出来当普通文本转发：
//! - 解析流对象，支持 `FlateDecode`（绝大多数 PDF）、`ASCIIHexDecode`、
//!   `ASCII85Decode` 与未压缩流；
//! - 按内容流里的 `Tj` / `TJ` / `'` / `"` 取字符串，`Td` / `TD` / `T*` / `ET`
//!   断行；
//! - 有 `ToUnicode` CMap 时按 CMap 解码（中文等 CID 字体必须靠它）；
//! - 提取结果做可读性检查，扫描件（纯图片、无文字层）或乱码一律判定为失败，
//!   由调用方给出「内容没有读到」的明确提示，而不是把垃圾塞给模型。

use std::collections::HashMap;
use std::io::Read;

/// 单个 PDF 最多抽取的字符数，超出截断（防止一份超长 PDF 撑爆上游上下文）。
const MAX_TEXT_CHARS: usize = 200_000;
/// 单个 PDF 流解压后的最大字节数（8 MiB），防止单流解压炸弹 OOM。
const MAX_SINGLE_STREAM_BYTES: usize = 8 * 1024 * 1024;
/// 单个 PDF 所有流累计解码后的最大字节数（32 MiB），防止多流叠加炸弹 OOM。
const MAX_TOTAL_DECODED_BYTES: usize = 32 * 1024 * 1024;

/// 抽取 PDF 文字层。返回 `None` 表示没有可用的文字层（扫描件、或编码无法还原）。
pub(crate) fn extract_pdf_text(data: &[u8]) -> Option<String> {
    let streams = decoded_streams(data);
    let cmap = parse_cmap(&streams);
    let mut chunks = Vec::new();

    for stream in &streams {
        if stream.is_empty() || !looks_like_content_stream(stream) {
            continue;
        }
        let text = collect_text(stream, cmap.as_ref());
        if !text.trim().is_empty() {
            chunks.push(text);
        }
    }

    let joined = normalize_text(&chunks.join("\n\n"));
    if !is_readable(&joined) {
        return None;
    }
    Some(truncate_chars(&joined, MAX_TEXT_CHARS))
}

fn is_pdf_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x0c | 0x00)
}

/// 定位当前流所属对象的字典切片，避免把前序对象的 `/FlateDecode` 误算到后续未压缩流上。
fn extract_stream_dict(before_stream: &[u8]) -> &[u8] {
    let obj_body_start = before_stream
        .windows(3)
        .enumerate()
        .rev()
        .find(|&(i, window)| {
            window == b"obj"
                && (i < 3 || &before_stream[i - 3..i] != b"end")
                && (i == 0 || is_pdf_ws(before_stream[i - 1]))
                && before_stream
                    .get(i + 3)
                    .is_none_or(|&next| is_pdf_ws(next) || next == b'<')
        })
        .map(|(i, _)| i + 3)
        .or_else(|| {
            before_stream
                .windows(3)
                .rposition(|window| window == b"obj")
                .map(|i| i + 3)
        })
        .unwrap_or(0);

    let obj_header = &before_stream[obj_body_start..];
    if let Some(close_pos) = obj_header.windows(2).rposition(|w| w == b">>") {
        let mut depth = 1usize;
        let mut idx = close_pos;
        while idx >= 2 {
            idx -= 1;
            if &obj_header[idx - 1..=idx] == b">>" {
                depth += 1;
                idx -= 1;
            } else if &obj_header[idx - 1..=idx] == b"<<" {
                depth -= 1;
                if depth == 0 {
                    return &obj_header[idx - 1..];
                }
                idx -= 1;
            }
        }
    }
    obj_header
        .windows(2)
        .rposition(|window| window == b"<<")
        .map(|i| &obj_header[i..])
        .unwrap_or(obj_header)
}

/// 把可能解压失败的流统一成可读字节序列。
fn decoded_streams(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut remaining_budget = MAX_TOTAL_DECODED_BYTES;
    while let Some(pos) = find(&data[cursor..], b"stream") {
        if remaining_budget == 0 {
            break;
        }
        let stream_kw = cursor + pos;
        // `endstream` 里也含 `stream`，跳过它。
        if stream_kw >= 3 && &data[stream_kw - 3..stream_kw] == b"end" {
            cursor = stream_kw + 6;
            continue;
        }

        // 数据起点：`stream` 后跟 \r\n、\n 或单独 \r。
        let mut start = stream_kw + 6;
        if data.get(start) == Some(&b'\r') {
            start += 1;
        }
        if data.get(start) == Some(&b'\n') {
            start += 1;
        }
        let Some(len_pos) = find(&data[start..], b"endstream") else {
            break;
        };
        let end = start + len_pos;
        let dict = extract_stream_dict(&data[..stream_kw.min(data.len())]);

        let raw = &data[start..end];
        let stream_limit = MAX_SINGLE_STREAM_BYTES.min(remaining_budget);
        if let Some(decoded) = decode_stream(raw, dict, stream_limit) {
            remaining_budget = remaining_budget.saturating_sub(decoded.len());
            out.push(decoded);
        }
        cursor = end + 9;
    }
    out
}

fn decode_stream(raw: &[u8], dict: &[u8], limit: usize) -> Option<Vec<u8>> {
    if limit == 0 {
        return None;
    }
    let has_flate = contains(dict, b"FlateDecode");
    let has_ascii_hex = contains(dict, b"ASCIIHexDecode");
    let has_ascii85 = contains(dict, b"ASCII85Decode");

    // 先解外层文本编码（ASCIIHexDecode / ASCII85Decode），再解 FlateDecode，兼容链式 Filter 数组。
    let stage1: std::borrow::Cow<'_, [u8]> = if has_ascii_hex {
        std::borrow::Cow::Owned(decode_ascii_hex(raw, limit))
    } else if has_ascii85 {
        std::borrow::Cow::Owned(decode_ascii85(raw, limit))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };

    if has_flate {
        let mut out = Vec::new();
        let decoder = flate2::read::ZlibDecoder::new(stage1.as_ref());
        if decoder.take(limit as u64).read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(out);
        }
        // 少数生成器写的是无 zlib 头的裸 deflate。
        let mut out = Vec::new();
        let decoder = flate2::read::DeflateDecoder::new(stage1.as_ref());
        if decoder.take(limit as u64).read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(out);
        }
        return None;
    }

    if has_ascii_hex || has_ascii85 {
        return Some(stage1.into_owned());
    }

    // 其他过滤器（图片的 DCTDecode、字体子集等）交给可读性检查过滤。
    Some(raw[..raw.len().min(limit)].to_vec())
}

fn decode_ascii_hex(raw: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut high: Option<u8> = None;
    for byte in raw {
        if out.len() >= limit {
            break;
        }
        let value = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            b'>' => break,
            _ => continue,
        };
        match high.take() {
            Some(h) => out.push(h << 4 | value),
            None => high = Some(value),
        }
    }
    out
}

fn decode_ascii85(raw: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut group = Vec::with_capacity(5);
    for &byte in raw {
        if out.len() >= limit {
            group.clear();
            break;
        }
        match byte {
            b'z' if group.is_empty() => {
                let take_n = 4.min(limit - out.len());
                out.extend_from_slice(&[0, 0, 0, 0][..take_n]);
            }
            b'~' => break,
            b'!'..=b'u' => {
                group.push(byte - b'!');
                if group.len() == 5 {
                    let take_n = 4.min(limit - out.len());
                    push_ascii85_group(&mut out, &group[..], take_n);
                    group.clear();
                }
            }
            _ => {}
        }
    }
    if !group.is_empty() && out.len() < limit {
        let written = group.len().saturating_sub(1).min(limit - out.len());
        group.resize(5, 84);
        push_ascii85_group(&mut out, &group[..], written);
    }
    out
}

fn push_ascii85_group(out: &mut Vec<u8>, group: &[u8], written: usize) {
    let mut value = 0u32;
    for &digit in group {
        value = value.wrapping_mul(85).wrapping_add(u32::from(digit));
    }
    let bytes = value.to_be_bytes();
    out.extend_from_slice(&bytes[..written.min(4)]);
}

fn looks_like_content_stream(stream: &[u8]) -> bool {
    contains(stream, b"BT") && (contains(stream, b"Tj") || contains(stream, b"TJ"))
}

// === ToUnicode CMap ===

/// 单份 PDF 解析允许累积的最大 CMap 映射条目总数，防止恶意多条 bfrange 触发内存放大 DoS。
const MAX_CMAP_ENTRIES: usize = 65_536;

struct CMap {
    /// 源字节码 -> Unicode 字符串
    map: HashMap<u32, String>,
    /// 源字节码是否为双字节（CID 字体）
    two_byte: bool,
}

fn parse_cmap(streams: &[Vec<u8>]) -> Option<CMap> {
    let mut map = HashMap::new();
    let mut two_byte = false;

    for stream in streams {
        if map.len() >= MAX_CMAP_ENTRIES {
            break;
        }
        if !contains(stream, b"beginbfchar") && !contains(stream, b"beginbfrange") {
            continue;
        }
        let text = String::from_utf8_lossy(stream);

        let mut rest = text.as_ref();
        while let Some(start) = rest.find("beginbfchar") {
            if map.len() >= MAX_CMAP_ENTRIES {
                break;
            }
            rest = &rest[start + "beginbfchar".len()..];
            let Some(end) = rest.find("endbfchar") else {
                break;
            };
            let budget = MAX_CMAP_ENTRIES.saturating_sub(map.len());
            for (src, dst) in parse_bfchar_pairs_bounded(&rest[..end], budget) {
                if map.len() >= MAX_CMAP_ENTRIES {
                    break;
                }
                two_byte |= src > 0xFF;
                map.entry(src).or_insert(dst);
            }
            rest = &rest[end + "endbfchar".len()..];
        }

        let mut rest = text.as_ref();
        while let Some(start) = rest.find("beginbfrange") {
            if map.len() >= MAX_CMAP_ENTRIES {
                break;
            }
            rest = &rest[start + "beginbfrange".len()..];
            let Some(end) = rest.find("endbfrange") else {
                break;
            };
            let budget = MAX_CMAP_ENTRIES.saturating_sub(map.len());
            for (src, dst) in parse_bfrange_triples_bounded(&rest[..end], budget) {
                if map.len() >= MAX_CMAP_ENTRIES {
                    break;
                }
                two_byte |= src > 0xFF;
                map.entry(src).or_insert(dst);
            }
            rest = &rest[end + "endbfrange".len()..];
        }
    }

    (!map.is_empty()).then_some(CMap { map, two_byte })
}

#[cfg(test)]
fn parse_bfchar_pairs(body: &str) -> Vec<(u32, String)> {
    parse_bfchar_pairs_bounded(body, MAX_CMAP_ENTRIES)
}

fn parse_bfchar_pairs_bounded(body: &str, max_entries: usize) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut tokens = body.split_whitespace().peekable();
    while out.len() < max_entries {
        let Some(token) = tokens.next() else {
            break;
        };
        let Some(code) = hex_code(token) else {
            continue;
        };
        let Some(dest) = tokens.next() else {
            break;
        };
        if let Some(name) = hex_string_text(dest) {
            out.push((code, name));
        }
    }
    out
}

#[cfg(test)]
fn parse_bfrange_triples(body: &str) -> Vec<(u32, String)> {
    parse_bfrange_triples_bounded(body, MAX_CMAP_ENTRIES)
}

fn parse_bfrange_triples_bounded(body: &str, max_entries: usize) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut tokens = body.split_whitespace().peekable();
    while out.len() < max_entries {
        let Some(token) = tokens.next() else {
            break;
        };
        let Some(low) = hex_code(token) else {
            continue;
        };
        let Some(high) = tokens.next().and_then(hex_code) else {
            break;
        };
        // 第三种写法可能是 `<dst>`，也可能是 `[<a> <b> ...]`
        let Some(array_start) = tokens.peek().copied() else {
            break;
        };
        if array_start.starts_with('[') {
            // 展开数组，逐个对应 low..=high（标准 PDF CMap 中最后一个元素通常与 `]` 紧连，如 `<0042>]`）
            let mut code = low;
            while let Some(item) = tokens.next() {
                let ends_array = item.ends_with(']');
                let cleaned = item.trim_start_matches('[').trim_end_matches(']');
                if !cleaned.is_empty()
                    && code <= high
                    && out.len() < max_entries
                    && let Some(text) = hex_string_text(cleaned)
                {
                    out.push((code, text));
                    code = code.saturating_add(1);
                }
                if ends_array {
                    break;
                }
            }
            continue;
        }

        tokens.next();
        let Some(mut base) = hex_string_bytes(array_start) else {
            continue;
        };
        if high < low || high > low.saturating_add(65_535) {
            continue;
        }
        for code in low..=high {
            if out.len() >= max_entries {
                break;
            }
            let text = String::from_utf16_lossy(
                &base
                    .chunks(2)
                    .map(|pair| {
                        if pair.len() == 2 {
                            u16::from_be_bytes([pair[0], pair[1]])
                        } else {
                            u16::from(pair[0])
                        }
                    })
                    .collect::<Vec<_>>(),
            );
            out.push((code, text));
            // 按大端多字节序列递增并向前进位（例如 <00FE> -> <00FF> -> <0100>）
            for b in base.iter_mut().rev() {
                let (next, carry) = b.overflowing_add(1);
                *b = next;
                if !carry {
                    break;
                }
            }
        }
    }
    out
}

fn hex_code(token: &str) -> Option<u32> {
    let inner = token.strip_prefix('<')?.strip_suffix('>')?;
    if inner.is_empty() {
        return None;
    }
    let bytes = hex_bytes(inner)?;
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    Some(bytes.iter().fold(0u32, |acc, b| acc << 8 | u32::from(*b)))
}

fn hex_string_text(token: &str) -> Option<String> {
    let bytes = hex_string_bytes(token)?;
    Some(utf16_or_latin1(&bytes))
}

fn hex_string_bytes(token: &str) -> Option<Vec<u8>> {
    let inner = token.strip_prefix('<')?.strip_suffix('>')?;
    hex_bytes(inner)
}

fn hex_bytes(inner: &str) -> Option<Vec<u8>> {
    let mut digits = inner
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect::<Vec<_>>();
    if !digits.len().is_multiple_of(2) {
        digits.push(b'0');
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    let mut index = 0;
    while index + 1 < digits.len() {
        let high = (digits[index] as char).to_digit(16)?;
        let low = (digits[index + 1] as char).to_digit(16)?;
        out.push((high as u8) << 4 | low as u8);
        index += 2;
    }
    Some(out)
}

fn utf16_or_latin1(bytes: &[u8]) -> String {
    // PDF ToUnicode CMap（ISO 32000-1 §9.10.3）中的偶数长度目标串恒为 UTF-16BE
    //（如 `<0041>` 为 `'A'`，`<00660069>` 为 `"fi"`，`<4F60>` 为 `'你'`）；仅单字节等非标准简写回退 Latin-1。
    if bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
        let units = bytes
            .chunks(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        return String::from_utf16_lossy(&units);
    }
    bytes.iter().map(|b| *b as char).collect()
}

// === 内容流取字 ===

fn collect_text(stream: &[u8], cmap: Option<&CMap>) -> String {
    let mut out = String::new();
    let mut index = 0usize;
    let mut pending: Option<Vec<u8>> = None;
    // `[ ... ] TJ` 里每段字符串本身就是一次显示
    let mut in_array = false;

    while index < stream.len() {
        match stream[index] {
            b'(' => {
                let (bytes, next) = read_literal_string(stream, index + 1);
                emit(&mut out, &bytes, cmap, &mut pending, in_array);
                index = next;
            }
            b'<' if stream.get(index + 1) != Some(&b'<') => {
                let (bytes, next) = read_hex_string(stream, index + 1);
                emit(&mut out, &bytes, cmap, &mut pending, in_array);
                index = next;
            }
            b'%' => {
                while index < stream.len() && stream[index] != b'\n' {
                    index += 1;
                }
            }
            b'[' => {
                in_array = true;
                index += 1;
            }
            b']' => {
                in_array = false;
                index += 1;
            }
            _ => {
                if is_operator_char(stream[index]) {
                    let start = index;
                    while index < stream.len() && is_operator_char(stream[index]) {
                        index += 1;
                    }
                    apply_operator(&stream[start..index], &mut out, &mut pending, cmap);
                    continue;
                }
                index += 1;
            }
        }
    }

    // 结尾残留的字符串按显示处理
    if let Some(bytes) = pending.take() {
        out.push_str(&decode_string(&bytes, cmap));
    }
    out
}

fn is_operator_char(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'*' | b'\'' | b'"')
}

fn apply_operator(
    op: &[u8],
    out: &mut String,
    pending: &mut Option<Vec<u8>>,
    cmap: Option<&CMap>,
) {
    match op {
        b"Tj" | b"'" | b"\"" | b"TJ" => {
            if let Some(bytes) = pending.take() {
                out.push_str(&decode_string(&bytes, cmap));
            }
            if matches!(op, b"'" | b"\"") {
                out.push('\n');
            }
        }
        b"Td" | b"TD" | b"T*" | b"ET" => {
            out.push('\n');
        }
        _ => {}
    }
}

/// 把刚读到的字符串落到输出：数组里立即显示，否则先挂起等 `Tj`。
fn emit(
    out: &mut String,
    bytes: &[u8],
    cmap: Option<&CMap>,
    pending: &mut Option<Vec<u8>>,
    in_array: bool,
) {
    if in_array {
        out.push_str(&decode_string(bytes, cmap));
        return;
    }
    if let Some(previous) = pending.take() {
        out.push_str(&decode_string(&previous, cmap));
    }
    *pending = Some(bytes.to_vec());
}

fn read_literal_string(stream: &[u8], mut index: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut depth = 1usize;
    while index < stream.len() {
        let byte = stream[index];
        index += 1;
        match byte {
            b'\\' => {
                let Some(&escaped) = stream.get(index) else {
                    break;
                };
                index += 1;
                match escaped {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'\n' => {}
                    b'\r' => {
                        if stream.get(index) == Some(&b'\n') {
                            index += 1;
                        }
                    }
                    b'0'..=b'7' => {
                        let mut value = u16::from(escaped - b'0');
                        let mut taken = 0;
                        while taken < 2 {
                            match stream.get(index) {
                                Some(digit @ b'0'..=b'7') => {
                                    value = value * 8 + u16::from(digit - b'0');
                                    index += 1;
                                    taken += 1;
                                }
                                _ => break,
                            }
                        }
                        out.push(value as u8);
                    }
                    other => out.push(other),
                }
            }
            b'(' => {
                depth += 1;
                out.push(byte);
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                out.push(byte);
            }
            _ => out.push(byte),
        }
    }
    (out, index)
}

fn read_hex_string(stream: &[u8], mut index: usize) -> (Vec<u8>, usize) {
    let mut digits = Vec::new();
    while index < stream.len() && stream[index] != b'>' {
        if !stream[index].is_ascii_whitespace() {
            digits.push(stream[index]);
        }
        index += 1;
    }
    if index < stream.len() {
        index += 1;
    }
    (hex_bytes(&String::from_utf8_lossy(&digits)).unwrap_or_default(), index)
}

fn decode_string(bytes: &[u8], cmap: Option<&CMap>) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units = bytes[2..]
            .chunks(2)
            .map(|pair| {
                if pair.len() == 2 {
                    u16::from_be_bytes([pair[0], pair[1]])
                } else {
                    u16::from(pair[0])
                }
            })
            .collect::<Vec<_>>();
        return String::from_utf16_lossy(&units);
    }

    let Some(cmap) = cmap else {
        return bytes.iter().map(|b| *b as char).collect();
    };

    let mut out = String::new();
    if cmap.two_byte {
        for pair in bytes.chunks(2) {
            let code = if pair.len() == 2 {
                u32::from(u16::from_be_bytes([pair[0], pair[1]]))
            } else {
                u32::from(pair[0])
            };
            match cmap.map.get(&code) {
                Some(text) => out.push_str(text),
                None => out.push_str(&String::from_utf16_lossy(&[code as u16])),
            }
        }
    } else {
        for byte in bytes {
            match cmap.map.get(&u32::from(*byte)) {
                Some(text) => out.push_str(text),
                None => out.push(*byte as char),
            }
        }
    }
    out
}

// === 结果整理 ===

fn normalize_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank_lines = 0;
    for line in text.lines() {
        let trimmed = line.trim_end();
        let cleaned: String = trimmed
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .collect();
        if cleaned.trim().is_empty() {
            blank_lines += 1;
            if blank_lines > 1 {
                continue;
            }
        } else {
            blank_lines = 0;
        }
        out.push_str(cleaned.trim_end());
        out.push('\n');
    }
    out.trim().to_string()
}

/// 判定抽取结果是否真的可读：太短、或奇怪字符占比过高都认为没抽出来。
fn is_readable(text: &str) -> bool {
    let total = text.chars().count();
    if total < 4 {
        return false;
    }
    let meaningful = text
        .chars()
        .filter(|c| {
            c.is_ascii_graphic()
                || c.is_ascii_whitespace()
                || (!c.is_control() && !c.is_ascii() && *c != '\u{FFFD}')
        })
        .count();
    let replacement = text.chars().filter(|c| *c == '\u{FFFD}').count();
    meaningful * 100 >= total * 90 && replacement * 100 < total
}

fn truncate_chars(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut out: String = text.chars().take(limit).collect();
    out.push_str("\n\n[document truncated: the PDF is longer than the readable limit]");
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 用未压缩的内容流拼一份最小 PDF。
    fn pdf_with(content: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        out.extend_from_slice(
            format!(
                "2 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
                content.len(),
                content
            )
            .as_bytes(),
        );
        out.extend_from_slice(b"%%EOF\n");
        out
    }

    #[test]
    fn extracts_plain_text_operators() {
        let pdf = pdf_with("BT /F1 12 Tf 72 720 Td (Hello PDF) Tj ET");
        assert_eq!(extract_pdf_text(&pdf).as_deref(), Some("Hello PDF"));
    }

    #[test]
    fn joins_arrays_and_breaks_lines_between_text_blocks() {
        let content = "BT (First line, ) Tj [(with) -250 (an array)] TJ ET \
                       BT 0 -14 Td (Second paragraph that is long enough to pass the readability check.) Tj ET";
        let pdf = pdf_with(content);
        let text = extract_pdf_text(&pdf).unwrap();
        assert!(text.contains("First line, withan array"), "{text}");
        assert!(text.contains("Second paragraph"), "{text}");
        assert!(text.lines().count() >= 2, "{text}");
    }

    #[test]
    fn decodes_flate_compressed_streams() {
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;

        let content = "BT (Compressed text is extracted just fine.) Tj ET";
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        pdf.extend_from_slice(b"2 0 obj\n<< /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        assert_eq!(
            extract_pdf_text(&pdf).as_deref(),
            Some("Compressed text is extracted just fine.")
        );
    }

    #[test]
    fn decodes_cid_text_through_to_unicode_cmap() {
        // 1 字节码 -> Unicode 的 CMap，模拟中文嵌入字体的 ToUnicode 表
        let cmap = "/CIDInit /ProcSet findresource begin\n\
                    1 begincodespacerange <00> <FF> endcodespacerange\n\
                    4 beginbfchar\n\
                    <01> <4F60>\n\
                    <02> <597D>\n\
                    <03> <4E16>\n\
                    <04> <754C>\n\
                    endbfchar\n\
                    end";
        let content = "BT <01020304> Tj ET";
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        pdf.extend_from_slice(
            format!(
                "3 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
                cmap.len(),
                cmap
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
                content.len(),
                content
            )
            .as_bytes(),
        );
        let text = extract_pdf_text(&pdf).unwrap();
        assert!(text.contains("你好世界"), "{text}");
    }

    #[test]
    fn hex_strings_and_literal_escapes_survive() {
        let content = "BT (A \\(quoted\\) line with enough text to pass.) Tj <48656C6C6F> Tj ET";
        let pdf = pdf_with(content);
        let text = extract_pdf_text(&pdf).unwrap();
        assert!(text.contains("A (quoted) line"), "{text}");
        assert!(text.contains("Hello"), "{text}");
    }

    #[test]
    fn image_only_pdf_has_no_text_layer() {
        // 扫描件：只有图片流，没有任何 BT/Tj
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n5 0 obj\n<< /Filter /DCTDecode >>\nstream\n");
        pdf.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        assert_eq!(extract_pdf_text(&pdf), None);
    }

    #[test]
    fn ascii_hex_filter_is_decoded() {
        let content = "BT (Hex filter content that is long enough.) Tj ET";
        let encoded: String = content.bytes().map(|b| format!("{b:02X}")).collect();
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n6 0 obj\n<< /Filter /ASCIIHexDecode >>\nstream\n");
        pdf.extend_from_slice(encoded.as_bytes());
        pdf.extend_from_slice(b">\nendstream\nendobj\n");
        assert!(
            extract_pdf_text(&pdf)
                .unwrap()
                .contains("Hex filter content")
        );
    }

    #[test]
    fn truncation_marks_the_cut() {
        let long = "x".repeat(MAX_TEXT_CHARS + 100);
        let pdf = pdf_with(&format!("BT ({long}) Tj ET"));
        let text = extract_pdf_text(&pdf).unwrap();
        assert!(text.contains("document truncated"), "{}", &text[..40]);
    }

    #[test]
    fn zlib_bomb_decompression_is_bounded_per_stream_and_cumulatively() {
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;

        // 构造一个 16 MiB 全零字节的 Zlib 压缩炸弹（压缩后仅十几 KB）
        let raw_zeros = vec![0u8; 16 * 1024 * 1024];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&raw_zeros).unwrap();
        let bomb = encoder.finish().unwrap();
        assert!(bomb.len() < 64 * 1024, "compressed bomb should be tiny");

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        for obj_id in 1..=6 {
            pdf.extend_from_slice(
                format!("{obj_id} 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n", bomb.len())
                    .as_bytes(),
            );
            pdf.extend_from_slice(&bomb);
            pdf.extend_from_slice(b"\nendstream\nendobj\n");
        }
        pdf.extend_from_slice(b"%%EOF\n");

        let streams = decoded_streams(&pdf);
        for s in &streams {
            assert!(
                s.len() <= MAX_SINGLE_STREAM_BYTES,
                "single stream {} exceeded cap {}",
                s.len(),
                MAX_SINGLE_STREAM_BYTES
            );
        }
        let total_decoded: usize = streams.iter().map(Vec::len).sum();
        assert_eq!(total_decoded, MAX_TOTAL_DECODED_BYTES);
        assert_eq!(extract_pdf_text(&pdf), None);
    }

    #[test]
    fn uncompressed_stream_after_flate_object_is_not_misclassified() {
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;

        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(b"BT (First compressed stream paragraph.) Tj ET")
            .unwrap();
        let compressed = encoder.finish().unwrap();

        let plain = "BT (Second uncompressed stream paragraph is preserved.) Tj ET";

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        pdf.extend_from_slice(b"1 0 obj\n<< /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf.extend_from_slice(
            format!(
                "2 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n%%EOF\n",
                plain.len(),
                plain
            )
            .as_bytes(),
        );

        let text = extract_pdf_text(&pdf).expect("both streams should be extracted");
        assert!(text.contains("First compressed stream paragraph."), "{text}");
        assert!(
            text.contains("Second uncompressed stream paragraph is preserved."),
            "{text}"
        );
    }

    #[test]
    fn bfrange_carries_across_multibyte_big_endian_target_sequences() {
        let triples = parse_bfrange_triples("<0001> <0003> <00FE>");
        assert_eq!(
            triples,
            vec![
                (1, "\u{00FE}".to_string()),
                (2, "\u{00FF}".to_string()),
                (3, "\u{0100}".to_string()),
            ]
        );

        let cmap = "/CIDInit /ProcSet findresource begin\n\
                    1 begincodespacerange <0000> <FFFF> endcodespacerange\n\
                    1 beginbfrange\n\
                    <0101> <0104> <00FE>\n\
                    endbfrange\n\
                    end";
        let content = "BT <0101010201030104> Tj ET";
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        pdf.extend_from_slice(
            format!(
                "3 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
                cmap.len(),
                cmap
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n%%EOF\n",
                content.len(),
                content
            )
            .as_bytes(),
        );

        let text = extract_pdf_text(&pdf).expect("CMap bfrange text should be extracted");
        assert_eq!(text, "\u{00FE}\u{00FF}\u{0100}\u{0101}");
    }

    #[test]
    fn bfrange_array_preserves_final_entry_attached_to_closing_bracket() {
        let triples = parse_bfrange_triples("<0001> <0003> [<0041> <0042> <0043>]");
        assert_eq!(
            triples,
            vec![
                (1, "A".to_string()),
                (2, "B".to_string()),
                (3, "C".to_string()),
            ]
        );

        let single = parse_bfrange_triples("<0010> <0010> [<005A>]");
        assert_eq!(single, vec![(0x10, "Z".to_string())]);

        let bfchar = parse_bfchar_pairs("<01> <0048>\n<02> <00660069>");
        assert_eq!(bfchar, vec![(1, "H".to_string()), (2, "fi".to_string())]);
    }

    #[test]
    fn cmap_enforces_global_cap_rejects_oversized_hex_and_merges_multiple_streams() {
        assert_eq!(hex_code("<0102030405>"), None);
        assert_eq!(hex_code("<01020304>"), Some(0x01020304));

        // 连续多条超宽 bfrange 必须受全局 MAX_CMAP_ENTRIES 封顶，不能 OOM
        let bomb = "beginbfrange\n\
                    <0000> <FFFF> <0041>\n\
                    <10000> <1FFFF> <0041>\n\
                    <20000> <2FFFF> <0041>\n\
                    endbfrange";
        let cmap = parse_cmap(&[bomb.as_bytes().to_vec()]).unwrap();
        assert_eq!(cmap.map.len(), MAX_CMAP_ENTRIES);

        // 多个 CMap 流应合并非冲突条目（首个胜出），支持多字体 PDF
        let cmap1 = b"beginbfchar <0101> <0041> endbfchar".to_vec();
        let cmap2 = b"beginbfchar <0101> <0058> <0102> <0042> endbfchar".to_vec();
        let merged = parse_cmap(&[cmap1, cmap2]).unwrap();
        assert_eq!(merged.map.get(&0x0101).map(String::as_str), Some("A"));
        assert_eq!(merged.map.get(&0x0102).map(String::as_str), Some("B"));
    }

    #[test]
    fn decode_stream_handles_chained_asciihex_and_flatedecode() {
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;

        let plain = b"BT (Hello chained filter) Tj ET";
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(plain).unwrap();
        let compressed = enc.finish().unwrap();
        let hex_encoded: String = compressed.iter().map(|b| format!("{b:02X}")).collect();
        let raw = format!("{hex_encoded}>");

        let decoded = decode_stream(
            raw.as_bytes(),
            b"<< /Filter [/ASCIIHexDecode /FlateDecode] >>",
            4096,
        )
        .expect("chained ASCIIHex + FlateDecode must succeed");
        assert_eq!(decoded, plain);
    }
}
