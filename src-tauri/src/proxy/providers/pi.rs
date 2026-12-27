//! Pi 适配器：路由模式下把 Pi 发往本地代理 `/pi/...` 的请求转给路由那一家。
//!
//! Pi 的 `models.json` 里每家供应商各写一种协议（`api`）：`openai-completions`、
//! `openai-responses`、`anthropic-messages`、`google-generative-ai`。代理这里不做格式转换：
//! 客户端按原协议发、上游按同一协议收，代理只换地址、换认证头。
//!
//! 地址和认证头的规则按 `api` 分：
//! - `openai-completions` / `openai-responses`：`Authorization: Bearer <Key>`；
//! - `anthropic-messages`：`x-api-key: <Key>` + `anthropic-version`（由转发层补）；
//! - `google-generative-ai`：`x-goog-api-key: <Key>`。
//!
//! `apiKey` 里可能是 `$ENV` 引用：转发前按 Pi 的规则展开（见
//! [`crate::pi_config::resolve_usage_api_key`]）；`!command` 和未设置的变量都没有可用的 Key，
//! 直接报配置错误，不发请求。
//!
//! 节点里的自定义 `headers` 由转发层按实际转发那一家补到上游请求上（[`upstream_headers`]），
//! 规则同直连：`$ENV` 展开，`!command` 不执行；传输类头和其他协议的认证头不发送。

use serde_json::Value;

use crate::live::project::pi::provider_api;
use crate::provider::Provider;
use crate::proxy::error::ProxyError;

use super::{AuthInfo, AuthStrategy, ProviderAdapter};

pub struct PiAdapter;

impl PiAdapter {
    pub fn new() -> Self {
        Self
    }

    fn strategy(api: &str) -> AuthStrategy {
        match api {
            "anthropic-messages" => AuthStrategy::Anthropic,
            "google-generative-ai" => AuthStrategy::Google,
            _ => AuthStrategy::Bearer,
        }
    }

    /// 行里的 `apiKey` 展开后的值；`!command`、未设置的变量或空值返回 `None`。
    fn api_key(provider: &Provider) -> Option<String> {
        let raw = provider
            .settings_config
            .get("apiKey")
            .and_then(serde_json::Value::as_str)?;
        let key = crate::pi_config::resolve_usage_api_key(raw);
        (!key.trim().is_empty() && !raw.trim_start().starts_with('!')).then_some(key)
    }
}

impl Default for PiAdapter {
    fn default() -> Self {
        Self::new()
    }
}

/// 行里用户配的请求头（`models.json` 节点的 `headers`）。直连时 Pi 自己发出去，路由模式下
/// 由转发层按实际转发那一家补上，同名的盖过适配器发的（比如用户自己填的 `authorization`，
/// 直连时也是用户的为准）。
///
/// 值按 Pi 的规则展开 `$ENV` 引用；`!command`、未设置的变量或空值取不出可用的值，跳过。
/// 传输类头和其他协议的认证头不发（见 [`header_applies_to_upstream`]）。
pub fn upstream_headers(provider: &Provider) -> Vec<(http::HeaderName, http::HeaderValue)> {
    let api = provider_api(provider);
    let Some(headers) = provider
        .settings_config
        .get("headers")
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    headers
        .iter()
        .filter_map(|(raw_name, raw_value)| {
            let name = row_header_name(raw_name)?;
            if !header_applies_to_upstream(&name, api) {
                log::debug!("[Pi] Ignoring protected custom header: {}", name.as_str());
                return None;
            }
            let raw_value = raw_value.as_str()?;
            let resolved = crate::pi_config::resolve_usage_api_key(raw_value);
            let resolved = resolved.trim();
            if resolved.is_empty() {
                return None;
            }
            let Ok(value) = http::HeaderValue::from_str(resolved) else {
                log::warn!(
                    "[Pi] Ignoring invalid custom header value for {}",
                    name.as_str()
                );
                return None;
            };
            Some((name, value))
        })
        .collect()
}

/// 行里配的请求头名（小写）：摘掉 Pi 随代理请求带来的这些头时用。
pub fn row_header_names(provider: &Provider) -> Vec<http::HeaderName> {
    provider
        .settings_config
        .get("headers")
        .and_then(Value::as_object)
        // `keys()` 迭代出的是 `&String`，这里包一层转成 `&str` 再交给 `row_header_name`。
        .map(|headers| {
            headers
                .keys()
                .filter_map(|name| row_header_name(name))
                .collect()
        })
        .unwrap_or_default()
}

fn row_header_name(raw_name: &str) -> Option<http::HeaderName> {
    let name = raw_name.trim().to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    http::HeaderName::from_bytes(name.as_bytes()).ok()
}

/// 行里的这个自定义请求头能不能发到上游：传输类头和其他协议的认证头不行；认证头里只放行
/// 这家协议自己用的那个（直连时用户填了它，Pi 也是用户的为准）。
pub fn header_applies_to_upstream(name: &http::HeaderName, api: &str) -> bool {
    if !crate::proxy::forwarder::is_protected_header_name(name.as_str()) {
        return true;
    }
    name.as_str() == auth_header_name(api)
}

fn auth_header_name(api: &str) -> &'static str {
    match api {
        "anthropic-messages" => "x-api-key",
        "google-generative-ai" => "x-goog-api-key",
        _ => "authorization",
    }
}

impl ProviderAdapter for PiAdapter {
    fn name(&self) -> &'static str {
        "Pi"
    }

    fn extract_base_url(&self, provider: &Provider) -> Result<String, ProxyError> {
        provider
            .settings_config
            .get("baseUrl")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(|url| url.trim_end_matches('/').to_string())
            .ok_or_else(|| {
                ProxyError::ConfigError(format!(
                    "Pi 供应商「{}」没有 baseUrl，不能走本地路由",
                    provider.id
                ))
            })
    }

    fn extract_auth(&self, provider: &Provider) -> Option<AuthInfo> {
        let key = Self::api_key(provider)?;
        Some(AuthInfo::new(key, Self::strategy(provider_api(provider))))
    }

    fn build_url(&self, base_url: &str, endpoint: &str) -> String {
        format!(
            "{}/{}",
            base_url.trim_end_matches('/'),
            endpoint.trim_start_matches('/')
        )
    }

    fn get_auth_headers(
        &self,
        auth: &AuthInfo,
    ) -> Result<Vec<(http::HeaderName, http::HeaderValue)>, ProxyError> {
        use super::adapter::auth_header_value as hv;
        let mut headers = Vec::new();
        match auth.strategy {
            AuthStrategy::Anthropic => headers.push((
                http::HeaderName::from_static("x-api-key"),
                hv(&auth.api_key)?,
            )),
            AuthStrategy::Google => headers.push((
                http::HeaderName::from_static("x-goog-api-key"),
                hv(&auth.api_key)?,
            )),
            _ => headers.push((
                http::header::AUTHORIZATION,
                hv(&format!("Bearer {}", auth.api_key))?,
            )),
        }
        // Anthropic 的 `/v1/messages` 缺版本头会直接 400；客户端发的版本头转发层会透传，
        // 缺失时补默认值。
        if auth.strategy == AuthStrategy::Anthropic {
            headers.push((
                http::HeaderName::from_static("anthropic-version"),
                http::HeaderValue::from_static("2023-06-01"),
            ));
        }
        Ok(headers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn provider(config: serde_json::Value) -> Provider {
        Provider::with_id("relay".to_string(), "Relay".to_string(), config, None)
    }

    #[test]
    fn bearer_for_openai_apis() {
        for api in ["openai-completions", "openai-responses"] {
            let row = provider(json!({
                "baseUrl": "https://relay.test/v1",
                "apiKey": "sk-test",
                "api": api
            }));
            let adapter = PiAdapter::new();
            assert_eq!(
                adapter.extract_base_url(&row).unwrap(),
                "https://relay.test/v1"
            );
            let auth = adapter.extract_auth(&row).expect("auth");
            assert_eq!(auth.strategy, AuthStrategy::Bearer);
            assert_eq!(auth.api_key, "sk-test");
            let headers = adapter.get_auth_headers(&auth).unwrap();
            assert_eq!(headers[0].0, http::header::AUTHORIZATION);
            assert_eq!(headers[0].1, "Bearer sk-test");
        }
    }

    #[test]
    fn anthropic_and_google_use_their_own_headers() {
        let adapter = PiAdapter::new();
        let anthropic = provider(json!({
            "baseUrl": "https://relay.test",
            "apiKey": "sk-anth",
            "api": "anthropic-messages"
        }));
        let auth = adapter.extract_auth(&anthropic).expect("auth");
        assert_eq!(auth.strategy, AuthStrategy::Anthropic);
        let headers = adapter.get_auth_headers(&auth).unwrap();
        assert_eq!(headers[0].0.as_str(), "x-api-key");
        assert_eq!(headers[0].1, "sk-anth");

        let google = provider(json!({
            "baseUrl": "https://relay.test/v1beta",
            "apiKey": "AIza",
            "api": "google-generative-ai"
        }));
        let auth = adapter.extract_auth(&google).expect("auth");
        assert_eq!(auth.strategy, AuthStrategy::Google);
        let headers = adapter.get_auth_headers(&auth).unwrap();
        assert_eq!(headers[0].0.as_str(), "x-goog-api-key");
        assert_eq!(headers[0].1, "AIza");
    }

    #[test]
    fn base_url_comes_from_the_provider_node() {
        let adapter = PiAdapter::new();
        assert!(adapter
            .extract_base_url(&provider(json!({"apiKey": "k"})))
            .is_err());
        assert_eq!(
            adapter.build_url("https://relay.test/v1/", "/chat/completions"),
            "https://relay.test/v1/chat/completions"
        );
    }

    #[test]
    fn environment_references_are_resolved_and_commands_are_refused() {
        std::env::set_var("CC_SWITCH_PI_TEST_KEY", "sk-env");
        let adapter = PiAdapter::new();
        let from_env = provider(json!({
            "baseUrl": "https://relay.test",
            "apiKey": "${CC_SWITCH_PI_TEST_KEY}",
            "api": "openai-completions"
        }));
        assert_eq!(
            adapter.extract_auth(&from_env).expect("auth").api_key,
            "sk-env"
        );
        std::env::remove_var("CC_SWITCH_PI_TEST_KEY");

        let missing = provider(json!({
            "baseUrl": "https://relay.test",
            "apiKey": "$CC_SWITCH_PI_TEST_MISSING",
            "api": "openai-completions"
        }));
        assert!(adapter.extract_auth(&missing).is_none());

        let command = provider(json!({
            "baseUrl": "https://relay.test",
            "apiKey": "!secret-tool",
            "api": "openai-completions"
        }));
        assert!(adapter.extract_auth(&command).is_none());
    }

    #[test]
    fn row_headers_follow_the_same_rules_as_pi() {
        std::env::set_var("CC_SWITCH_PI_TEST_TEAM", "dev");
        let row = provider(json!({
            "baseUrl": "https://relay.test",
            "apiKey": "sk",
            "api": "openai-completions",
            "headers": {
                "X-Team": "$CC_SWITCH_PI_TEST_TEAM",
                "HTTP-Referer": "https://app.example",
                "x-empty": "   ",
                "x-command": "!secret-tool",
                "x-missing": "$CC_SWITCH_PI_TEST_MISSING",
                "Content-Type": "text/plain",
                "x-api-key": "other-protocol",
                "Authorization": "Bearer override"
            }
        }));
        let headers: Vec<(String, String)> = upstream_headers(&row)
            .into_iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().unwrap().to_string(),
                )
            })
            .collect();
        // `$ENV` 展开、普通头保留；空值 / 命令 / 未设置的变量跳过；传输类头和其他协议的
        // 认证头不发；协议自己的认证头（openai 系是 authorization）放行。
        assert_eq!(
            headers,
            vec![
                ("x-team".to_string(), "dev".to_string()),
                (
                    "http-referer".to_string(),
                    "https://app.example".to_string()
                ),
                ("authorization".to_string(), "Bearer override".to_string()),
            ]
        );
        std::env::remove_var("CC_SWITCH_PI_TEST_TEAM");
    }

    #[test]
    fn auth_header_is_only_kept_for_its_own_protocol() {
        let name = |raw: &str| http::HeaderName::from_bytes(raw.as_bytes()).unwrap();
        assert!(header_applies_to_upstream(
            &name("authorization"),
            "openai-responses"
        ));
        assert!(!header_applies_to_upstream(
            &name("x-api-key"),
            "openai-completions"
        ));
        assert!(header_applies_to_upstream(
            &name("x-api-key"),
            "anthropic-messages"
        ));
        assert!(!header_applies_to_upstream(
            &name("authorization"),
            "anthropic-messages"
        ));
        assert!(header_applies_to_upstream(
            &name("x-goog-api-key"),
            "google-generative-ai"
        ));
        assert!(header_applies_to_upstream(
            &name("x-team"),
            "openai-completions"
        ));
    }

    #[test]
    fn row_header_names_lists_configured_header_names() {
        let row = provider(json!({
            "baseUrl": "https://relay.test",
            "apiKey": "sk",
            "headers": { "X-Team": "dev", "Authorization": "Bearer override" }
        }));
        let mut names: Vec<String> = row_header_names(&row)
            .into_iter()
            .map(|name| name.as_str().to_string())
            .collect();
        // `serde_json` 开了 `preserve_order`，名字顺序跟着配置走，这里排序后只比较集合。
        names.sort();
        assert_eq!(names, vec!["authorization", "x-team"]);
    }
}
