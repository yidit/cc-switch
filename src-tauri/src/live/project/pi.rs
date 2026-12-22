//! Pi 的代理投影：把 `models.json` 里**路由那一家**的 `baseUrl` 和 `apiKey` 改写到本地代理。
//!
//! Pi 的 `models.json` 是累加式的：`providers.<key>` 里的每个显式供应商都由 Pi 自己按各自的
//! 地址和 Key 发请求，直连时 CC Switch 只增删节点（`services::provider::pi`），不改其中的地址
//! 和 Key。路由 / 聚合模式下改用「透明改写」：只把代理路由的那一家（Stack 模式下是默认那家）
//! 的地址指到本地代理、Key 换成令牌，其余供应商保持直连，路由 / 故障转移 / 聚合模型都只作用
//! 于这家；退出时按快照还原，用户在外面改过的值保留。
//!
//! 不改 `settings.json`（Pi 管理默认供应商和模型）和 `auth.json`（OAuth 登录）。
//!
//! 代理入口是 `/pi/p/<token>/<相对路径>`。Pi 在 `baseUrl` 后面按 `api` 拼路径（如
//! `openai-completions` 拼 `/chat/completions`），所以写进 `baseUrl` 的是
//! `<代理地址>/pi/p/<token><原 baseUrl 的路径>`；代理从路径里取回 token 和相对端点，代理路由
//! 那一家换成自己的真实地址和 Key 转发。令牌是稳定散列（同一台 CC Switch、同一供应商不变），
//! 契约摘要因此不随重启变化。

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::live::patch::json5::{Json5Op, Json5Patch};
use crate::live::patch::KeyPath;
use crate::mode::state::{PiOverlay, PiProviderOverlay};
use crate::provider::Provider;

/// 本地代理上 Pi 的入口前缀：`<代理地址>/pi/p/<token>/<相对路径>`。
pub const PROXY_PREFIX: &str = "/pi";

/// 这家 Pi 供应商在代理模式下的令牌。稳定散列，同一台 CC Switch、同一供应商不变。
pub fn proxy_token(provider_id: &str) -> String {
    let digest = Sha256::digest(format!("pi-overlay:{provider_id}").as_bytes());
    digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// 这家能不能当路由目标 / Stack 成员。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unrouted {
    /// 节点里没有 `apiKey`：Pi 用 `auth.json` 的 OAuth 登录，代理没有这份凭据。
    NoKey,
    /// 节点里有自定义 `headers`：代理不复制它们，改了地址会丢掉上游要求的头。
    CustomHeaders,
    /// 节点没有供应商级 `baseUrl`，只在模型上写了地址：没法用一个地址覆盖整家。
    ModelBaseUrl,
    /// 协议不是代理能转发的四种之一（Bedrock、Mistral 等由 Pi 自己的 SDK 实现）。
    UnsupportedApi,
    /// 节点或字段不是字符串 / 不是合法地址：不改写。
    Invalid,
}

impl Unrouted {
    /// 给前端 / 日志看的简短原因。
    pub fn code(self) -> &'static str {
        match self {
            Self::NoKey => "noKey",
            Self::CustomHeaders => "customHeaders",
            Self::ModelBaseUrl => "modelBaseUrl",
            Self::UnsupportedApi => "unsupportedApi",
            Self::Invalid => "invalid",
        }
    }
}

/// 代理能转发的 Pi 协议。
pub const SUPPORTED_APIS: [&str; 4] = [
    "openai-completions",
    "openai-responses",
    "anthropic-messages",
    "google-generative-ai",
];

/// 节点用的协议。没写时按 Pi 的内置默认 `openai-completions`。
pub fn row_api(node: &Value) -> &str {
    node.get("api")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|api| !api.is_empty())
        .unwrap_or("openai-completions")
}

/// 供应商行（数据库里的）的协议。
pub fn provider_api(provider: &Provider) -> &str {
    row_api(&provider.settings_config)
}

/// 供应商行在代理模式下能不能当路由目标 / Stack 成员。
pub fn unrouted_reason(provider: &Provider) -> Option<Unrouted> {
    unrouted_reason_of(&provider.settings_config)
}

/// 同 [`unrouted_reason`]，直接看节点。
pub fn unrouted_reason_of(node: &Value) -> Option<Unrouted> {
    let Some(object) = node.as_object() else {
        return Some(Unrouted::Invalid);
    };
    let Some(api_key) = object.get("apiKey").and_then(Value::as_str) else {
        return Some(Unrouted::NoKey);
    };
    if api_key.chars().any(char::is_control) {
        return Some(Unrouted::Invalid);
    }
    if object
        .get("headers")
        .and_then(Value::as_object)
        .is_some_and(|headers| !headers.is_empty())
    {
        return Some(Unrouted::CustomHeaders);
    }
    if !SUPPORTED_APIS.contains(&row_api(node)) {
        return Some(Unrouted::UnsupportedApi);
    }
    let Some(base_url) = object.get("baseUrl").and_then(Value::as_str) else {
        return Some(Unrouted::ModelBaseUrl);
    };
    if valid_base_url(base_url) {
        None
    } else {
        Some(Unrouted::Invalid)
    }
}

fn valid_base_url(base_url: &str) -> bool {
    let trimmed = base_url.trim();
    !trimmed.is_empty()
        && !trimmed.chars().any(char::is_control)
        && url::Url::parse(trimmed).is_ok()
}

/// `baseUrl` 的路径部分：`https://api.example/v1` → `/v1`，`https://api.example` → `""`。
/// 末尾 `/` 去掉，`/` 开头；路径里的百分号编码原样保留。
pub fn url_path(base_url: &str) -> String {
    let Ok(url) = url::Url::parse(base_url.trim()) else {
        return String::new();
    };
    let path = url.path().trim_end_matches('/');
    if path.is_empty() || path == "/" {
        String::new()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// 一个节点的模型 id：`models[].id`（字符串）。
pub fn model_ids_of_node(node: &Value) -> Vec<String> {
    node.get("models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|model| model.get("id").and_then(Value::as_str))
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .collect()
}

/// 一个模型条目在 Stack 里的上游模型名：模型级 `api` / `baseUrl` 覆盖存在时，请求会去那个
/// 地址、用那个协议，和路由那家的上游不同，代理转不了，不发布。
pub fn stack_publishable(model: &Value) -> bool {
    model.get("api").is_none() && model.get("baseUrl").is_none()
}

/// 生成一家的代理改写：写进 `baseUrl` / `apiKey` 的值、快照和补丁操作。
///
/// `appended` 是要追加到模型表末尾的聚合模型；`previous_appended` 是上次写进去的（先删）；
/// `previous` 是这家上一次的写入记录（没有就是第一次改写）。
///
/// 进入代理后再次重写（换路由、改聚合名单、启动时重新接上）时，节点里已经是 CC Switch
/// 写进去的代理地址和令牌：这时按记录里的原值算，不把代理地址当成原地址（否则会出现双重
/// `/pi/p/` 前缀，退出时也还原不回用户原来的地址）。用户在外面改过的值以文件现状为准。
/// 返回 `None` 表示这家不能路由（见 [`Unrouted`]）。
///
/// `node_in_file` 为假时（`models.json` 里还没有这家，比如文件是空的才新建出来）：先整节点
/// 写进去，再按上面的规则改写地址和 Key——只改 `baseUrl` / `apiKey` 的话，`name`、`api`
/// 这些字段都不会出现在文件里。
pub fn plan_provider(
    provider_id: &str,
    node: &Value,
    proxy_url: &str,
    appended: Vec<Value>,
    previous_appended: &[Value],
    previous: Option<&PiProviderOverlay>,
    node_in_file: bool,
) -> Option<(Json5Patch, PiProviderOverlay)> {
    if unrouted_reason_of(node).is_some() {
        return None;
    }
    let object = node.as_object()?;
    let base_url = object.get("baseUrl").and_then(Value::as_str)?;
    let api_key = object.get("apiKey").and_then(Value::as_str)?;
    let token = proxy_token(provider_id);
    // 节点里还是上次写进去的代理地址 / 令牌：用记录的原值。
    let (base_url, previous_base_url) = match previous {
        Some(entry) if base_url == entry.written_base_url => {
            let original = entry
                .previous_base_url
                .clone()
                .unwrap_or_else(|| base_url.to_string());
            (original.clone(), Some(original))
        }
        _ => (base_url.to_string(), Some(base_url.to_string())),
    };
    let previous_api_key = match previous {
        Some(entry) if api_key == entry.written_api_key => entry.previous_api_key.clone(),
        _ => Some(api_key.to_string()),
    };
    let written_base_url = format!(
        "{}{PROXY_PREFIX}/p/{token}{}",
        proxy_url.trim_end_matches('/'),
        url_path(&base_url)
    );
    let mut ops = Vec::new();
    if !node_in_file {
        // 文件里还没有这家：整节点写进去（之后的 Set 会覆盖地址和 Key），
        // 供应商级的 name / api 等字段不能丢。
        ops.push(Json5Op::Set(
            KeyPath::new(&["providers", provider_id]),
            node.clone(),
        ));
    }
    ops.push(Json5Op::Set(
        KeyPath::new(&["providers", provider_id, "baseUrl"]),
        Value::String(written_base_url.clone()),
    ));
    ops.push(Json5Op::Set(
        KeyPath::new(&["providers", provider_id, "apiKey"]),
        Value::String(token.clone()),
    ));
    // 模型表以数据库里的行为准：代理模式下编辑（增删模型、改思考档位）只写了库，文件里还是
    // 上一版的表；这里整表写回去，下次列表同步才不会用旧表盖掉数据库。整表写入而不是逐个
    // 合并：模型可能被删掉，逐个合并删不了；表没变时 `JsoncDocument` 不重写这一段，字节不变。
    // 节点来自文件时可能还带着上次追加的聚合模型，先按值剔掉，写回去的只是这家自己的表。
    let node_models = model_entries_of(node).map(|models| {
        models
            .into_iter()
            .filter(|model| !previous_appended.contains(model))
            .collect::<Vec<_>>()
    });
    if let Some(models) = &node_models {
        ops.push(Json5Op::Set(
            KeyPath::new(&["providers", provider_id, "models"]),
            Value::Array(models.clone()),
        ));
    } else if !previous_appended.is_empty() {
        // 节点没有 `models` 键：文件里追加过的条目还在，按值删掉。
        ops.push(Json5Op::RemoveArrayValues(
            KeyPath::new(&["providers", provider_id, "models"]),
            previous_appended.to_vec(),
        ));
    }
    // 聚合模型追加在最后。
    if !appended.is_empty() {
        ops.push(Json5Op::UpsertArrayEntries(
            KeyPath::new(&["providers", provider_id, "models"]),
            appended.clone(),
        ));
    }
    let overlay = PiProviderOverlay {
        token,
        written_base_url,
        previous_base_url,
        written_api_key: proxy_token(provider_id),
        previous_api_key,
        appended_models: appended,
    };
    Some((Json5Patch { ops }, overlay))
}

/// 节点自己的模型表（`models[]`）。没有这个键时是 `None`，不写。
fn model_entries_of(node: &Value) -> Option<Vec<Value>> {
    node.get("models").and_then(Value::as_array).cloned()
}

/// 按 `models.json` 现有内容算出整份代理补丁。`routes` 是各家要追加的聚合模型（只有默认那家
/// 会有）。`previous` 是上一次的写入记录，用来先清掉上次追加的聚合条目。
pub fn plan_all(
    providers: &Map<String, Value>,
    proxy_url: &str,
    previous: &PiOverlay,
    routes: &BTreeMap<String, Vec<Value>>,
) -> (Json5Patch, PiOverlay) {
    let mut ops = Vec::new();
    let mut overlay = PiOverlay::default();
    for (provider_id, node) in providers {
        let appended = routes.get(provider_id).cloned().unwrap_or_default();
        let previous_appended = previous
            .providers
            .get(provider_id)
            .map(|entry| entry.appended_models.clone())
            .unwrap_or_default();
        // 不在这次改写名单里的供应商（非默认那家、不能路由的）原样留着；上次改写过、这次
        // 不该再改写的由退出流程先行还原（见 `restore_all`），这里只处理名单内。
        if !routes.contains_key(provider_id) {
            continue;
        }
        if let Some((patch, entry)) = plan_provider(
            provider_id,
            node,
            proxy_url,
            appended,
            &previous_appended,
            previous.providers.get(provider_id),
            true,
        ) {
            ops.extend(patch.ops);
            overlay.providers.insert(provider_id.clone(), entry);
        }
    }
    (Json5Patch { ops }, overlay)
}

/// 退出代理时还原整份文件：只还原当前值仍是 CC Switch 写进去的字段，追加的聚合条目按值删除。
pub fn restore_all(previous: &PiOverlay) -> Json5Patch {
    let mut ops = Vec::new();
    for (provider_id, overlay) in &previous.providers {
        ops.push(Json5Op::RestoreIf(
            KeyPath::new(&["providers", provider_id, "baseUrl"]),
            overlay.written_base_url.clone(),
            overlay.previous_base_url.clone(),
        ));
        ops.push(Json5Op::RestoreIf(
            KeyPath::new(&["providers", provider_id, "apiKey"]),
            overlay.written_api_key.clone(),
            overlay.previous_api_key.clone(),
        ));
        if !overlay.appended_models.is_empty() {
            ops.push(Json5Op::RemoveArrayValues(
                KeyPath::new(&["providers", provider_id, "models"]),
                overlay.appended_models.clone(),
            ));
        }
    }
    Json5Patch { ops }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(base_url: &str, api_key: &str) -> Value {
        json!({
            "name": "Relay",
            "baseUrl": base_url,
            "apiKey": api_key,
            "api": "openai-completions",
            "models": [{ "id": "model-a" }],
        })
    }

    #[test]
    fn paths_come_from_the_original_base_url() {
        assert_eq!(url_path("https://api.example/v1"), "/v1");
        assert_eq!(url_path("https://api.example/v1/"), "/v1");
        assert_eq!(url_path("https://api.example"), "");
        assert_eq!(url_path("https://api.example/"), "");
        assert_eq!(url_path("https://api.example/a/b?x=1"), "/a/b");
    }

    #[test]
    fn a_relay_is_rewritten_to_the_local_route() {
        let (patch, overlay) = plan_provider(
            "relay",
            &node("https://relay.test/v1", "sk-old"),
            "http://127.0.0.1:15721",
            Vec::new(),
            &[],
            None,
            true,
        )
        .expect("routable");
        let token = proxy_token("relay");
        assert_eq!(
            overlay.written_base_url,
            format!("http://127.0.0.1:15721/pi/p/{token}/v1")
        );
        assert_eq!(
            overlay.previous_base_url.as_deref(),
            Some("https://relay.test/v1")
        );
        assert_eq!(overlay.previous_api_key.as_deref(), Some("sk-old"));
        assert_eq!(overlay.written_api_key, token);
        assert!(matches!(
            &patch.ops[0],
            Json5Op::Set(path, value)
                if path == &KeyPath::new(&["providers", "relay", "baseUrl"])
                    && value == &Value::String(overlay.written_base_url.clone())
        ));
        // 这家自己的模型表原样写回（代理模式下编辑的模型要能进文件）
        assert!(patch.ops.iter().any(|op| matches!(
            op,
            Json5Op::Set(path, Value::Array(models))
                if path == &KeyPath::new(&["providers", "relay", "models"])
                    && models == &vec![json!({ "id": "model-a" })]
        )));
    }

    #[test]
    fn oauth_custom_header_and_model_level_urls_cannot_route() {
        assert_eq!(
            unrouted_reason_of(&json!({"baseUrl": "https://a.test"})),
            Some(Unrouted::NoKey)
        );
        assert_eq!(
            unrouted_reason_of(&json!({
                "baseUrl": "https://a.test",
                "apiKey": "k",
                "headers": {"x-team": "dev"}
            })),
            Some(Unrouted::CustomHeaders)
        );
        assert_eq!(
            unrouted_reason_of(&json!({
                "apiKey": "k",
                "models": [{"id": "m", "baseUrl": "https://a.test"}]
            })),
            Some(Unrouted::ModelBaseUrl)
        );
        assert!(plan_provider(
            "oauth",
            &json!({"baseUrl": "https://a.test", "models": []}),
            "http://127.0.0.1:1",
            Vec::new(),
            &[],
            None,
            true,
        )
        .is_none());
    }

    #[test]
    fn stack_models_replace_the_previous_appended_ones() {
        let previous = vec![json!({"id": "ccs-kimi--k3", "name": "K3（Kimi）"})];
        let next = vec![json!({"id": "ccs-glm--5", "name": "GLM 5（GLM）"})];
        // 节点自带模型表：整表写回这家自己的模型（不含上次追加的），再追加这一次的
        let (patch, overlay) = plan_provider(
            "relay",
            &node("https://relay.test", "sk"),
            "http://127.0.0.1:1",
            next.clone(),
            &previous,
            None,
            true,
        )
        .expect("routable");
        assert!(patch.ops.iter().any(|op| matches!(
            op,
            Json5Op::Set(path, Value::Array(models))
                if path == &KeyPath::new(&["providers", "relay", "models"])
                    && models == &vec![json!({ "id": "model-a" })]
        )));
        assert!(patch.ops.iter().any(|op| matches!(
            op,
            Json5Op::UpsertArrayEntries(path, entries)
                if path == &KeyPath::new(&["providers", "relay", "models"]) && entries == &next
        )));
        assert_eq!(overlay.appended_models, next);

        // 节点没有模型表：上次追加的按值删掉
        let bare = json!({
            "baseUrl": "https://relay.test",
            "apiKey": "sk",
            "api": "openai-completions",
        });
        let (patch, _) = plan_provider(
            "relay",
            &bare,
            "http://127.0.0.1:1",
            Vec::new(),
            &previous,
            None,
            true,
        )
        .expect("routable");
        assert!(patch.ops.iter().any(|op| matches!(
            op,
            Json5Op::RemoveArrayValues(path, values)
                if path == &KeyPath::new(&["providers", "relay", "models"]) && values == &previous
        )));
    }

    #[test]
    fn only_named_routes_are_rewritten() {
        let mut providers = Map::new();
        providers.insert("relay".into(), node("https://relay.test/v1", "sk"));
        providers.insert("other".into(), node("https://other.test", "sk2"));
        let routes = BTreeMap::from([("relay".to_string(), Vec::new())]);
        let (patch, overlay) = plan_all(
            &providers,
            "http://127.0.0.1:1",
            &PiOverlay::default(),
            &routes,
        );
        assert!(overlay.providers.contains_key("relay"));
        assert!(!overlay.providers.contains_key("other"));
        assert!(patch
            .ops
            .iter()
            .all(|op| !format!("{op:?}").contains("\"other\"")));
    }

    #[test]
    fn restore_ops_only_touch_the_written_values() {
        let (_, overlay) = plan_provider(
            "relay",
            &node("https://relay.test/v1", "sk-old"),
            "http://127.0.0.1:1",
            Vec::new(),
            &[],
            None,
            true,
        )
        .expect("routable");
        let mut previous = PiOverlay::default();
        previous.providers.insert("relay".into(), overlay);
        let patch = restore_all(&previous);
        assert!(matches!(
            &patch.ops[0],
            Json5Op::RestoreIf(path, _, Some(previous))
                if path == &KeyPath::new(&["providers", "relay", "baseUrl"])
                    && previous == "https://relay.test/v1"
        ));
    }

    #[test]
    fn a_stable_token_per_provider() {
        assert_eq!(proxy_token("relay"), proxy_token("relay"));
        assert_ne!(proxy_token("relay"), proxy_token("other"));
        assert_eq!(proxy_token("relay").len(), 24);
    }

    /// 进入代理后再次重写（换聚合名单、启动时重新接上）：节点里已经是代理地址和令牌，
    /// 不能把它们当成原值再包一层 `/pi/p/`，快照里的原值也要保持用户原来的地址。
    #[test]
    fn rewriting_after_entering_keeps_the_original_values() {
        let proxy = "http://127.0.0.1:15721";
        let (_, previous) = plan_provider(
            "relay",
            &node("https://relay.test/v1", "sk-old"),
            proxy,
            Vec::new(),
            &[],
            None,
            true,
        )
        .expect("routable");
        // 用户在外面改过地址：以文件现状为准，记录新的原值
        let (_, edited) = plan_provider(
            "relay",
            &node("https://moved.test/v1", "sk-new"),
            proxy,
            Vec::new(),
            &[],
            Some(&previous),
            true,
        )
        .expect("routable");
        assert_eq!(
            edited.written_base_url,
            format!("{proxy}/pi/p/{}", token_with_path("relay", "/v1"))
        );
        assert_eq!(
            edited.previous_base_url.as_deref(),
            Some("https://moved.test/v1")
        );
        assert_eq!(edited.previous_api_key.as_deref(), Some("sk-new"));
    }

    fn token_with_path(provider_id: &str, path: &str) -> String {
        format!("{}{path}", proxy_token(provider_id))
    }

    #[test]
    fn rewriting_after_entering_does_not_nest_the_proxy_prefix() {
        let proxy = "http://127.0.0.1:15721";
        let (_, first) = plan_provider(
            "relay",
            &node("https://relay.test/v1", "sk-old"),
            proxy,
            Vec::new(),
            &[],
            None,
            true,
        )
        .expect("routable");
        // 文件里现在就是写进去的代理节点
        let written = node(&first.written_base_url, &first.written_api_key);
        let (_, second) = plan_provider(
            "relay",
            &written,
            proxy,
            Vec::new(),
            &[],
            Some(&first),
            true,
        )
        .expect("routable");
        assert_eq!(second.written_base_url, first.written_base_url);
        assert_eq!(second.written_api_key, first.written_api_key);
        assert_eq!(
            second.previous_base_url.as_deref(),
            Some("https://relay.test/v1")
        );
        assert_eq!(second.previous_api_key.as_deref(), Some("sk-old"));
        assert!(!second.written_base_url.matches("/pi/p/").count().gt(&1));
    }
}
