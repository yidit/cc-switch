//! JSON5/JSONC 选择性补丁器（Pi 的 `models.json`）。
//!
//! 与 [`super::json::JsonPatch`] 的区别只在解析和序列化：这里用 `json_five` 的
//! round-trip 文档改写，**保留注释、尾逗号和原始排版**，只动补丁点名的键。
//!
//! 补丁以「完整语义副本」为底：先取文件现有的完整 JSON 值，按操作改这份副本，再交给
//! [`JsoncDocument`] 合并回去。合并只重写实际变化的节点，其余字节原样保留。文件不存在或只有
//! 空白时按空对象起步（补丁点名的键会新建）；有内容但解析不了仍报错，绝不退回空文档
//! （和 JSON 补丁一致，避免解析失败后清空用户配置）。

use std::path::Path;

use serde_json::{Map, Value};

use super::{KeyPath, LivePatch, LiveWriteError};

/// 一条补丁操作。路径按对象键逐级走；数组操作按对象里的 `id` 字段或整值相等匹配。
#[derive(Debug, Clone, PartialEq)]
pub enum Json5Op {
    /// 写入一个键：父对象缺失时逐级创建。
    Set(KeyPath, Value),
    /// 删掉一个键；父对象缺失时什么都不做。
    Remove(KeyPath),
    /// 数组里删掉 `id` 字段命中 `ids` 的对象。
    RemoveArrayEntries(KeyPath, Vec<String>),
    /// 数组里删掉与 `values` 中某项完全相等的条目。
    RemoveArrayValues(KeyPath, Vec<Value>),
    /// 数组里先删掉 `id` 命中的旧条目，再把这些条目追加到末尾。
    UpsertArrayEntries(KeyPath, Vec<Value>),
    /// 把条目按给的下标插回数组（越界时追加到末尾）。
    InsertArrayEntries(KeyPath, Vec<(usize, Value)>),
    /// 当前值等于 `expected` 时才改写成 `replacement`（`None` 表示删除该键）。用于退出代理时
    /// 按写入快照还原：用户在外面改过的值保留。
    RestoreIf(KeyPath, String, Option<String>),
}

/// 一组按顺序执行的操作。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Json5Patch {
    pub ops: Vec<Json5Op>,
}

impl Json5Patch {
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

impl LivePatch for Json5Patch {
    fn apply(&self, path: &Path, pre: Option<&[u8]>) -> Result<Vec<u8>, LiveWriteError> {
        // 文件不存在、或只有空白（含 BOM）时从空对象起步：补丁点名的键会新建出来。文件里
        // 有真实内容但解析不了仍然报错，不退回空文档。
        let decoded = pre
            .map(|bytes| super::decode_utf8(path, bytes))
            .transpose()?;
        let text = match decoded {
            Some(decoded) => {
                let trimmed = decoded.trim_start_matches('\u{feff}');
                if trimmed.trim().is_empty() {
                    "{}"
                } else {
                    trimmed
                }
            }
            None => "{}",
        };
        let mut document = crate::jsonc_document::JsoncDocument::parse(text).map_err(|error| {
            LiveWriteError::Parse {
                path: path.to_path_buf(),
                line: 1,
                column: 1,
                message: error.to_string(),
            }
        })?;
        let original = document.value().clone();
        let mut desired = original.clone();
        apply_ops(path, &mut desired, &self.ops)?;
        if desired == original {
            // 没变化：原有文件按原字节返回；本来就没有文件时补一个空对象，免得留下空文件。
            return Ok(match pre {
                Some(bytes) => bytes.to_vec(),
                None => b"{}\n".to_vec(),
            });
        }
        document
            .apply(&desired)
            .map_err(|error| LiveWriteError::Parse {
                path: path.to_path_buf(),
                line: 1,
                column: 1,
                message: error.to_string(),
            })?;
        let source = document
            .validated_source()
            .map_err(|error| LiveWriteError::Parse {
                path: path.to_path_buf(),
                line: 1,
                column: 1,
                message: error.to_string(),
            })?;
        Ok(source.into_bytes())
    }
}

fn apply_ops(path: &Path, doc: &mut Value, ops: &[Json5Op]) -> Result<(), LiveWriteError> {
    for op in ops {
        match op {
            Json5Op::Set(key_path, value) => {
                let (parent, key) = split(key_path);
                let map = ensure_object_mut(path, doc, parent)?;
                map.insert(key.clone(), value.clone());
            }
            Json5Op::Remove(key_path) => {
                let (parent, key) = split(key_path);
                if let Some(map) = object_at_mut(path, doc, parent)? {
                    map.shift_remove(key);
                }
            }
            Json5Op::RemoveArrayEntries(key_path, ids) => {
                let Some(list) = array_at_mut(path, doc, key_path)? else {
                    continue;
                };
                list.retain(|entry| {
                    entry
                        .get("id")
                        .and_then(Value::as_str)
                        .is_none_or(|id| !ids.iter().any(|doomed| doomed == id))
                });
            }
            Json5Op::RemoveArrayValues(key_path, values) => {
                let Some(list) = array_at_mut(path, doc, key_path)? else {
                    continue;
                };
                list.retain(|entry| !values.iter().any(|doomed| doomed == entry));
            }
            Json5Op::UpsertArrayEntries(key_path, entries) => {
                let list = ensure_array_mut(path, doc, key_path)?;
                for entry in entries {
                    let id = entry.get("id").and_then(Value::as_str);
                    // 同 id 的已有条目原位替换（保留位置，JsoncDocument 只重写变了的值）；
                    // 没有就追加到末尾。
                    let existing = id.and_then(|id| {
                        list.iter_mut()
                            .find(|current| current.get("id").and_then(Value::as_str) == Some(id))
                    });
                    match existing {
                        Some(current) => *current = entry.clone(),
                        None => list.push(entry.clone()),
                    }
                }
            }
            Json5Op::InsertArrayEntries(key_path, entries) => {
                let list = ensure_array_mut(path, doc, key_path)?;
                // 按原下标从小到大插回，空格子留到后面补；下标越界时追加到末尾。
                for (index, entry) in entries {
                    let at = (*index).min(list.len());
                    list.insert(at, entry.clone());
                }
            }
            Json5Op::RestoreIf(key_path, expected, replacement) => {
                let (parent, key) = split(key_path);
                let Some(map) = object_at_mut(path, doc, parent)? else {
                    continue;
                };
                if map.get(key).and_then(Value::as_str) != Some(expected.as_str()) {
                    continue;
                }
                match replacement {
                    Some(value) => {
                        map.insert(key.clone(), Value::String(value.clone()));
                    }
                    None => {
                        map.shift_remove(key);
                    }
                }
            }
        }
    }
    Ok(())
}

fn split(key_path: &KeyPath) -> (&[String], &String) {
    key_path
        .split_last()
        .expect("patch paths must name a key, not the document root")
}

fn shape_error(path: &Path, segments: &[String]) -> LiveWriteError {
    LiveWriteError::Shape {
        path: path.to_path_buf(),
        key_path: KeyPath(segments.to_vec()),
        expected: "对象",
    }
}

fn object_at_mut<'a>(
    path: &Path,
    doc: &'a mut Value,
    segments: &[String],
) -> Result<Option<&'a mut Map<String, Value>>, LiveWriteError> {
    let mut current = doc;
    for (depth, segment) in segments.iter().enumerate() {
        let map = current
            .as_object_mut()
            .ok_or_else(|| shape_error(path, &segments[..depth]))?;
        match map.get_mut(segment) {
            Some(next) => current = next,
            None => return Ok(None),
        }
    }
    current
        .as_object_mut()
        .map(Some)
        .ok_or_else(|| shape_error(path, segments))
}

fn ensure_object_mut<'a>(
    path: &Path,
    doc: &'a mut Value,
    segments: &[String],
) -> Result<&'a mut Map<String, Value>, LiveWriteError> {
    let mut current = doc;
    for (depth, segment) in segments.iter().enumerate() {
        let map = current
            .as_object_mut()
            .ok_or_else(|| shape_error(path, &segments[..depth]))?;
        current = map
            .entry(segment.clone())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    current
        .as_object_mut()
        .ok_or_else(|| shape_error(path, segments))
}

fn array_at_mut<'a>(
    path: &Path,
    doc: &'a mut Value,
    key_path: &KeyPath,
) -> Result<Option<&'a mut Vec<Value>>, LiveWriteError> {
    let mut current = doc;
    for (depth, segment) in key_path.0.iter().enumerate() {
        let map = current
            .as_object_mut()
            .ok_or_else(|| shape_error(path, &key_path.0[..depth]))?;
        match map.get_mut(segment) {
            Some(next) => current = next,
            None => return Ok(None),
        }
    }
    current
        .as_array_mut()
        .map(Some)
        .ok_or_else(|| LiveWriteError::Shape {
            path: path.to_path_buf(),
            key_path: key_path.clone(),
            expected: "数组",
        })
}

fn ensure_array_mut<'a>(
    path: &Path,
    doc: &'a mut Value,
    key_path: &KeyPath,
) -> Result<&'a mut Vec<Value>, LiveWriteError> {
    let (parent, key) = split(key_path);
    let map = ensure_object_mut(path, doc, parent)?;
    let slot = map
        .entry(key.clone())
        .or_insert_with(|| Value::Array(Vec::new()));
    slot.as_array_mut().ok_or_else(|| LiveWriteError::Shape {
        path: path.to_path_buf(),
        key_path: key_path.clone(),
        expected: "数组",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn apply(patch: &Json5Patch, pre: &str) -> String {
        String::from_utf8(
            patch
                .apply(Path::new("models.json"), Some(pre.as_bytes()))
                .expect("apply"),
        )
        .expect("utf8")
    }

    const MODELS: &str = r#"{
  // Pi 的显式供应商
  "providers": {
    /* 路由那家 */
    "relay": {
      "name": "Relay",
      "baseUrl": "https://relay.test/v1",
      "apiKey": "sk-old",
      "api": "openai-completions",
      "models": [
        { "id": "model-a", "name": "A" },
      ],
    },
    "other": { "baseUrl": "https://other.test", "apiKey": "$OTHER_KEY" },
  },
}"#;

    #[test]
    fn sets_keys_and_keeps_comments_and_trailing_commas() {
        let patch = Json5Patch {
            ops: vec![
                Json5Op::Set(
                    KeyPath::new(&["providers", "relay", "baseUrl"]),
                    json!("http://127.0.0.1:15721/pi"),
                ),
                Json5Op::Set(
                    KeyPath::new(&["providers", "relay", "apiKey"]),
                    json!("PROXY_MANAGED"),
                ),
            ],
        };
        let out = apply(&patch, MODELS);
        assert!(out.contains("// Pi 的显式供应商"), "{out}");
        assert!(out.contains("/* 路由那家 */"), "{out}");
        assert!(
            out.contains("\"baseUrl\": \"http://127.0.0.1:15721/pi\""),
            "{out}"
        );
        assert!(out.contains("\"apiKey\": \"PROXY_MANAGED\""), "{out}");
        assert!(out.contains("\"apiKey\": \"$OTHER_KEY\""), "{out}");
        assert!(out.contains("      ],\n"), "尾逗号保留: {out}");
    }

    #[test]
    fn restore_only_when_the_current_value_is_the_written_one() {
        let patch = Json5Patch {
            ops: vec![Json5Op::RestoreIf(
                KeyPath::new(&["providers", "relay", "baseUrl"]),
                "http://127.0.0.1:15721/pi".to_string(),
                Some("https://relay.test/v1".to_string()),
            )],
        };
        let edited = MODELS.replace("https://relay.test/v1", "http://127.0.0.1:15721/pi");
        assert!(apply(&patch, &edited).contains("https://relay.test/v1"));
        // 用户在外面改过：保留现值
        assert!(apply(&patch, MODELS).contains("https://relay.test/v1"));
        let changed = edited.replace("http://127.0.0.1:15721/pi", "https://user.test");
        let out = apply(&patch, &changed);
        assert!(out.contains("https://user.test"), "{out}");
        assert!(!out.contains("http://127.0.0.1:15721/pi"), "{out}");
    }

    #[test]
    fn upserts_stack_models_by_id_in_place_and_appends_new_ones_last() {
        let patch = Json5Patch {
            ops: vec![Json5Op::UpsertArrayEntries(
                KeyPath::new(&["providers", "relay", "models"]),
                vec![
                    json!({ "id": "ccs-kimi--k3", "name": "K3（Kimi）" }),
                    json!({ "id": "model-a", "name": "A2" }),
                ],
            )],
        };
        let out = apply(&patch, MODELS);
        let value: Value = json5::from_str(&out).expect("json5");
        let models = value["providers"]["relay"]["models"].as_array().unwrap();
        assert_eq!(models.len(), 2);
        assert_eq!(models[0]["id"], "model-a");
        assert_eq!(models[0]["name"], "A2");
        assert_eq!(models[1]["id"], "ccs-kimi--k3");

        // 再把 model-a 的显示名改回去、加一个新的聚合模型：已有条目不动位置，新的追加在末尾
        let patch = Json5Patch {
            ops: vec![Json5Op::UpsertArrayEntries(
                KeyPath::new(&["providers", "relay", "models"]),
                vec![
                    json!({ "id": "model-a", "name": "A" }),
                    json!({ "id": "ccs-glm--5", "name": "GLM 5（GLM）" }),
                ],
            )],
        };
        let value: Value = json5::from_str(&apply(&patch, &out)).expect("json5");
        let models = value["providers"]["relay"]["models"].as_array().unwrap();
        let ids: Vec<&str> = models
            .iter()
            .map(|model| model["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["model-a", "ccs-kimi--k3", "ccs-glm--5"]);
        assert_eq!(models[0]["name"], "A");
    }

    #[test]
    fn removes_appended_entries_by_value_and_ignores_missing_ones() {
        let appended = json!({ "id": "ccs-kimi--k3", "name": "K3（Kimi）" });
        let with_appended = MODELS.replace(
            "        { \"id\": \"model-a\", \"name\": \"A\" },",
            &format!(
                "        {{ \"id\": \"model-a\", \"name\": \"A\" }},\n        {},",
                serde_json::to_string(&appended).unwrap()
            ),
        );
        let patch = Json5Patch {
            ops: vec![Json5Op::RemoveArrayValues(
                KeyPath::new(&["providers", "relay", "models"]),
                vec![appended.clone(), json!({ "id": "never-written" })],
            )],
        };
        let out = apply(&patch, &with_appended);
        let value: Value = json5::from_str(&out).expect("json5");
        let models = value["providers"]["relay"]["models"].as_array().unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0]["id"], "model-a");
    }

    #[test]
    fn unchanged_documents_are_returned_byte_for_byte() {
        let patch = Json5Patch {
            ops: vec![Json5Op::Set(
                KeyPath::new(&["providers", "relay", "baseUrl"]),
                json!("https://relay.test/v1"),
            )],
        };
        assert_eq!(apply(&patch, MODELS), MODELS);
    }

    #[test]
    fn missing_files_start_from_an_empty_object() {
        // 文件不存在时按空对象起步：补丁点名的键新建出来，别的键不凭空出现
        let patch = Json5Patch {
            ops: vec![Json5Op::Set(
                KeyPath::new(&["providers", "relay", "baseUrl"]),
                json!("http://127.0.0.1:15721/pi"),
            )],
        };
        let out = String::from_utf8(
            patch
                .apply(Path::new("models.json"), None)
                .expect("create from empty"),
        )
        .expect("utf8");
        assert_eq!(
            json5::from_str::<Value>(&out).unwrap(),
            json!({ "providers": { "relay": { "baseUrl": "http://127.0.0.1:15721/pi" } } })
        );
    }

    #[test]
    fn blank_files_start_from_an_empty_object() {
        // 只有空白 / BOM 的文件等价于不存在
        let patch = Json5Patch {
            ops: vec![Json5Op::Set(
                KeyPath::new(&["providers", "relay", "baseUrl"]),
                json!("http://127.0.0.1:15721/pi"),
            )],
        };
        for pre in ["", "  \n", "\u{feff}", "\u{feff}\r\n"] {
            let out = String::from_utf8(
                patch
                    .apply(Path::new("models.json"), Some(pre.as_bytes()))
                    .expect("create from blank"),
            )
            .expect("utf8");
            assert!(
                json5::from_str::<Value>(&out)
                    .unwrap()
                    .pointer("/providers/relay/baseUrl")
                    .is_some(),
                "{pre:?} → {out}"
            );
        }
    }

    #[test]
    fn broken_files_are_refused_instead_of_clearing_the_config() {
        // 有内容但解析不了：报错，绝不退回空文档
        let error = Json5Patch::default()
            .apply(Path::new("models.json"), Some(b"{not-json"))
            .expect_err("broken file");
        assert!(matches!(error, LiveWriteError::Parse { .. }), "{error:?}");
    }

    #[test]
    fn a_non_object_provider_node_is_refused() {
        let patch = Json5Patch {
            ops: vec![Json5Op::Set(
                KeyPath::new(&["providers", "relay", "baseUrl"]),
                json!("x"),
            )],
        };
        let error = patch
            .apply(
                Path::new("models.json"),
                Some(br#"{"providers": {"relay": "oops"}}"#),
            )
            .expect_err("must refuse");
        assert!(matches!(error, LiveWriteError::Shape { .. }), "{error:?}");
    }
}
