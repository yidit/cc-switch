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
}
