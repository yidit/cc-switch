//! Pi 路由模式的入口（`/pi/p/<token>/<相对路径>`）。
//!
//! Pi 在路由模式下把 `models.json` 里路由那一家（Stack 模式下是默认那家）的 `baseUrl` 写成
//! `<代理地址>/pi/p/<token><原路径>`（见 `live::project::pi`）。Pi 按这家自己的 `api` 在
//! `baseUrl` 后面拼端点：
//!
//! - `openai-completions`：`/chat/completions`；
//! - `openai-responses`：`/responses`；
//! - `anthropic-messages`：`/v1/messages`；
//! - `google-generative-ai`：`/models/<id>:generateContent` 等。
//!
//! 这里把路径还原成「相对端点」（去掉 token 和原 `baseUrl` 的路径部分），再交给通用的转发链路；
//! 上游地址和真实 Key 由 `PiAdapter` 从路由那一家取。三种 OpenAI / Anthropic 协议的请求体和
//! 响应都原样透传（代理不转格式）；Gemini 的模型在 URI 里，Stack 模型需要改写路径里的模型段。

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde_json::{json, Value};

use crate::app_config::AppType;
use crate::live::project::pi::PROXY_PREFIX;
use crate::mode::stack::{self, Decoded, Resolved, StackTarget};
use crate::proxy::handler_config::{
    UsageParserConfig, CLAUDE_PARSER_CONFIG, CODEX_PARSER_CONFIG, GEMINI_PARSER_CONFIG,
    OPENAI_PARSER_CONFIG,
};
use crate::proxy::handler_context::{extract_gemini_model_from_path, RequestContext};
use crate::proxy::server::ProxyState;
use crate::proxy::{forwarder::ForwardBody, ProxyError};

use super::{
    apply_request_redaction, endpoint_with_query, log_forward_error, process_response,
    read_request_body_limited, MAX_REQUEST_BODY_BYTES,
};

/// 从 `/pi/p/<token>/<rest>` 里取 token 和相对端点。不是这个形状时返回 `None`（由调用方回
/// 400）。`rest` 不以 `/` 开头；token 为空、含 `/` 时也返回 `None`。
pub(crate) fn split_pi_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix(PROXY_PREFIX)?;
    let rest = rest.strip_prefix("/p/")?;
    let (token, tail) = match rest.split_once('/') {
        Some((token, tail)) => (token, tail),
        None => (rest, ""),
    };
    (!token.is_empty() && !token.contains('?')).then_some((token, tail))
}

/// 这条请求按哪个协议处理：从相对端点认出来（Pi 按 `api` 在 `baseUrl` 后拼的端点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PiWire {
    ChatCompletions,
    Responses,
    AnthropicMessages,
    Gemini,
}

impl PiWire {
    fn parser(self) -> &'static UsageParserConfig {
        match self {
            Self::ChatCompletions => &OPENAI_PARSER_CONFIG,
            Self::Responses => &CODEX_PARSER_CONFIG,
            Self::AnthropicMessages => &CLAUDE_PARSER_CONFIG,
            Self::Gemini => &GEMINI_PARSER_CONFIG,
        }
    }

    /// 模型是否在 URI 里（Gemini）。
    fn model_in_path(self) -> bool {
        matches!(self, Self::Gemini)
    }
}

/// 按相对端点（不含 `?`）判断协议。路径前面可能带着原 `baseUrl` 的路径段（写进令牌后面，
/// 比如 `v1/chat/completions`、`anthropic/v1/messages`、`v1beta/models/...`），按后缀认。
pub(crate) fn wire_of(endpoint: &str) -> Option<PiWire> {
    let path = endpoint.split_once('?').map_or(endpoint, |(path, _)| path);
    let path = format!("/{}", path.trim_start_matches('/'));
    if path.ends_with("/chat/completions") {
        Some(PiWire::ChatCompletions)
    } else if path.ends_with("/responses") || path.ends_with("/responses/compact") {
        Some(PiWire::Responses)
    } else if path.ends_with("/v1/messages") || path.ends_with("/messages") {
        Some(PiWire::AnthropicMessages)
    } else if path.ends_with("/models") || path.contains("/models/") {
        Some(PiWire::Gemini)
    } else {
        None
    }
}

/// 相对端点去掉原 `baseUrl` 的路径段，只留 Pi 拼在 `baseUrl` 后面的端点。
///
/// Pi 请求的完整路径 = 原 `baseUrl` + 它拼的端点；写回代理时原路径被放在令牌后面，所以这里
/// 精确去掉这一段，得到的端点交给适配器按路由那家自己的 `baseUrl`（同样含这段路径）拼回去，
/// 上游地址与 Pi 原本要请求的完全一致。不按协议猜版本段：猜错会让 `/v1` 重复或丢失。
pub(crate) fn strip_base_path(rest: &str, base_path: &str) -> String {
    let rest = rest.trim_start_matches('/');
    let base = base_path.trim_matches('/');
    if !base.is_empty() {
        if let Some(stripped) = rest.strip_prefix(base) {
            let stripped = stripped.trim_start_matches('/');
            if !stripped.is_empty() {
                return stripped.to_string();
            }
        }
    }
    rest.to_string()
}

/// 处理 Pi 路由模式的请求。
pub async fn handle_pi(
    State(state): State<ProxyState>,
    uri: axum::http::Uri,
    request: axum::extract::Request,
) -> Result<axum::response::Response, ProxyError> {
    let (parts, req_body) = request.into_parts();
    let method = parts.method.clone();
    let headers = parts.headers;
    let extensions = parts.extensions;
    let body_bytes = read_request_body_limited(req_body, MAX_REQUEST_BODY_BYTES).await?;
    let mut body: Value = if body_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body_bytes)
            .map_err(|e| ProxyError::InvalidRequest(format!("Failed to parse request body: {e}")))?
    };
    let mut body_bytes = body_bytes;

    // `/pi/p/<token>/<rest>`：token 只用来确认形状，真正的上游由代理路由决定（故障转移换家后
    // 同一份契约照常可用）。它对应的原 `baseUrl` 路径要从写入快照里取：故障转移后代理路由已经
    // 换成另一家，而文件里写的还是最初那家的地址（见 `pi_base_path`）。
    let Some((token, rest)) = split_pi_path(uri.path()) else {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": {
                    "type": "invalid_request_error",
                    "message": "Pi requests must use /pi/p/<token>/...",
                }
            })),
        )
            .into_response());
    };
    let Some(wire) = wire_of(rest) else {
        return Ok((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": {
                    "type": "invalid_request_error",
                    "message": format!("Unsupported Pi endpoint: /{rest}"),
                }
            })),
        )
            .into_response());
    };

    let base_path = pi_base_path(token);
    let mut endpoint = strip_base_path(rest, &base_path);

    // Pi 会把路由那一家节点的自定义 `headers` 原样发给本地代理。转发时按实际转发那一家
    // 补上它自己的头（见 `proxy::providers::pi::upstream_headers`），这里先把 Pi 带来的
    // 这一份摘掉：否则故障转移 / 聚合换到别家时，路由那家的头会跟着发到别家的上游。
    let headers = strip_pi_row_headers(&state, token, headers);

    // Stack 模型：OpenAI / Anthropic 协议改请求体的 `model`，Gemini 改路径里的模型段。
    let stack = match resolve_pi_stack_target(&state, wire, &mut endpoint, &mut body) {
        Ok(stack) => stack,
        Err(rejected) => return Ok(*rejected),
    };

    let mut ctx =
        RequestContext::new(&state, &body, &headers, AppType::Pi, "Pi", "pi", stack).await?;
    if wire.model_in_path() {
        ctx = ctx.with_model_from_path(&endpoint);
    }

    let is_stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let forward_endpoint = endpoint_with_query(&uri, &endpoint);

    apply_request_redaction(&mut body, &mut ctx, &mut body_bytes).await?;

    let forwarder = ctx.create_forwarder(&state);
    let mut result = match forwarder
        .forward_with_retry(
            &AppType::Pi,
            method,
            &forward_endpoint,
            ForwardBody::from_parsed(body, body_bytes),
            headers,
            extensions,
            ctx.get_providers(),
        )
        .await
    {
        Ok(result) => result,
        Err(mut err) => {
            if let Some(provider) = err.provider.take() {
                ctx.provider = provider;
            }
            ctx.outbound_model = err.outbound_model.take();
            log_forward_error(&state, &ctx, is_stream, &err.error).await;
            return Err(err.error);
        }
    };

    let connection_guard = result.connection_guard.take();
    ctx.outbound_model = result.outbound_model.take();
    ctx.provider = result.provider;
    let response = result.response;
    process_response(
        response,
        &ctx,
        &state,
        wire.parser(),
        is_stream,
        connection_guard,
    )
    .await
}

/// 请求里 token 对应的那家供应商原 `baseUrl` 的路径部分（写进 `Written.pi` 的快照）。
///
/// 按 token 查而不是按当前代理路由查：故障转移换家后 `proxy_route` 已经不是写入时那一家，
/// 而 `models.json` 里写的仍是它的地址，路径要按它算。读不到状态、或 token 不在快照里时为空。
fn pi_base_path(token: &str) -> String {
    let Some(provider_id) = pi_token_provider_id(token) else {
        return String::new();
    };
    let store = crate::live::engine::DeviceStore::for_device();
    let overlay = crate::mode::state::written(&store, AppType::Pi.as_str())
        .ok()
        .flatten()
        .and_then(|written| written.pi);
    let Some(overlay) = overlay else {
        return String::new();
    };
    overlay
        .providers
        .get(&provider_id)
        .and_then(|entry| entry.previous_base_url.as_deref())
        .map(crate::live::project::pi::url_path)
        .unwrap_or_default()
}

/// 写入快照里这个 token 对应的供应商 key（`models.json` 里路由那一条的节点标识）。
fn pi_token_provider_id(token: &str) -> Option<String> {
    let store = crate::live::engine::DeviceStore::for_device();
    let overlay = crate::mode::state::written(&store, AppType::Pi.as_str())
        .ok()
        .flatten()
        .and_then(|written| written.pi)?;
    overlay
        .providers
        .iter()
        .find(|(_, entry)| entry.token == token)
        .map(|(provider_id, _)| provider_id.clone())
}

/// 把 Pi 从路由那家节点带进请求的自定义 `headers` 摘掉，返回剩下的头。
///
/// 路由那家节点在 `models.json` 里仍保留原来的 `headers`，Pi 发请求时会带上它们；代理在
/// 转发时按实际转发那一家重新补（见 `proxy::providers::pi::upstream_headers`），所以这里
/// 要先摘掉，避免换家后把别家的头带过去。摘不到对应供应商（快照缺失、读库失败）时原样返回，
/// 转发层仍会补上目标那家的头。
fn strip_pi_row_headers(
    state: &ProxyState,
    token: &str,
    mut headers: axum::http::HeaderMap,
) -> axum::http::HeaderMap {
    let Some(provider_id) = pi_token_provider_id(token) else {
        return headers;
    };
    let Ok(Some(provider)) = state.db.get_provider_by_id(&provider_id, &AppType::Pi) else {
        return headers;
    };
    for name in crate::proxy::providers::pi::row_header_names(&provider) {
        headers.remove(&name);
    }
    headers
}

/// Pi 的 Stack 模型：`ccs-pi-<key>--<模型>`。OpenAI / Anthropic 改请求体的 `model`，Gemini
/// 改路径里的模型段（模型在 URI 里）。解不出来按协议返回错误，不回落到默认路由。
fn resolve_pi_stack_target(
    state: &ProxyState,
    wire: PiWire,
    endpoint: &mut String,
    body: &mut Value,
) -> Result<Option<StackTarget>, Box<axum::response::Response>> {
    let model = match wire {
        PiWire::Gemini => extract_gemini_model_from_path(endpoint),
        _ => body
            .get("model")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    let Some(model) = model else {
        return Ok(None);
    };
    if matches!(stack::decode(&AppType::Pi, &model), Decoded::Plain) {
        return Ok(None);
    }
    let resolved = stack::resolve(
        &state.db,
        &crate::live::engine::DeviceStore::for_device(),
        &AppType::Pi,
        &model,
    )
    .map_err(|error| Box::new(ProxyError::DatabaseError(error.to_string()).into_response()))?;
    match resolved {
        Resolved::Plain => Ok(None),
        Resolved::Hit(target) => {
            match wire {
                PiWire::Gemini => {
                    *endpoint = replace_path_model(endpoint, &target.upstream_model);
                }
                _ => {
                    body["model"] = Value::String(target.upstream_model.clone());
                }
            }
            Ok(Some(*target))
        }
        Resolved::Miss(miss) => {
            let message = miss.message(&AppType::Pi, &model);
            log::warn!("[Pi] {message}");
            let body = match wire {
                PiWire::Gemini => {
                    json!({"error": {"code": 400, "message": message, "status": "INVALID_ARGUMENT"}})
                }
                PiWire::AnthropicMessages => json!({
                    "type": "error",
                    "error": { "type": "invalid_request_error", "message": message },
                }),
                _ => json!({
                    "error": {
                        "message": message,
                        "type": "invalid_request_error",
                        "param": "model",
                        "code": "model_not_found",
                    }
                }),
            };
            Err(Box::new(
                (StatusCode::BAD_REQUEST, Json(body)).into_response(),
            ))
        }
    }
}

/// 把路径里 `/models/<模型>[:方法]` 的模型段换成 `model`（Gemini 的 Stack 模型）。
pub(crate) fn replace_path_model(endpoint: &str, model: &str) -> String {
    let (path, query) = match endpoint.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (endpoint, None),
    };
    let segments: Vec<&str> = path.split('/').collect();
    let Some(index) = segments.iter().position(|segment| *segment == "models") else {
        return endpoint.to_string();
    };
    let Some(original) = segments.get(index + 1) else {
        return endpoint.to_string();
    };
    let suffix = original.split_once(':').map(|(_, method)| method);
    let mut replaced: Vec<String> = segments
        .iter()
        .map(|segment| (*segment).to_string())
        .collect();
    replaced[index + 1] = match suffix {
        Some(method) => format!("{model}:{method}"),
        None => model.to_string(),
    };
    let joined = replaced.join("/");
    match query {
        Some(query) => format!("{joined}?{query}"),
        None => joined,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_split_into_token_and_endpoint() {
        assert_eq!(
            split_pi_path("/pi/p/abc123/chat/completions"),
            Some(("abc123", "chat/completions"))
        );
        assert_eq!(
            split_pi_path("/pi/p/abc123/v1/messages"),
            Some(("abc123", "v1/messages"))
        );
        assert_eq!(split_pi_path("/pi/p/abc123"), Some(("abc123", "")));
        assert_eq!(split_pi_path("/pi/abc/chat"), None);
        assert_eq!(split_pi_path("/agy/v1/chat"), None);
        assert_eq!(split_pi_path("/pi/p//chat"), None);
    }

    #[test]
    fn endpoints_map_to_wire_protocols() {
        assert_eq!(wire_of("chat/completions"), Some(PiWire::ChatCompletions));
        assert_eq!(wire_of("/chat/completions"), Some(PiWire::ChatCompletions));
        // 原 baseUrl 带版本段时，相对端点前面会多一段
        assert_eq!(
            wire_of("v1/chat/completions"),
            Some(PiWire::ChatCompletions)
        );
        assert_eq!(wire_of("responses"), Some(PiWire::Responses));
        assert_eq!(wire_of("v1/responses"), Some(PiWire::Responses));
        assert_eq!(wire_of("v1/messages"), Some(PiWire::AnthropicMessages));
        assert_eq!(
            wire_of("anthropic/v1/messages"),
            Some(PiWire::AnthropicMessages)
        );
        assert_eq!(
            wire_of("models/gemini-3:generateContent"),
            Some(PiWire::Gemini)
        );
        assert_eq!(
            wire_of("v1beta/models/gemini-3:generateContent"),
            Some(PiWire::Gemini)
        );
        assert_eq!(wire_of("models"), Some(PiWire::Gemini));
        assert_eq!(wire_of("count_tokens"), None);
        assert_eq!(wire_of("v1/files"), None);
    }

    #[test]
    fn the_forwarded_endpoint_drops_the_original_base_path() {
        // baseUrl 带 /v1：Pi 拼出 v1/chat/completions，上游拼地址时由适配器补回 /v1
        assert_eq!(
            strip_base_path("v1/chat/completions", "/v1"),
            "chat/completions"
        );
        // baseUrl 带一段自定义路径：只去掉这一段，端点自己的 /v1 留着
        assert_eq!(
            strip_base_path("anthropic/v1/messages", "/anthropic"),
            "v1/messages"
        );
        assert_eq!(strip_base_path("v1/messages", ""), "v1/messages");
        assert_eq!(strip_base_path("responses", "/v1"), "responses");
        assert_eq!(strip_base_path("count_tokens", "/v1"), "count_tokens");
    }

    #[test]
    fn stack_models_are_swapped_in_the_path() {
        assert_eq!(
            replace_path_model("models/ccs-pi-kimi--k3:streamGenerateContent?alt=sse", "k3"),
            "models/k3:streamGenerateContent?alt=sse"
        );
        assert_eq!(
            replace_path_model("v1beta/models/ccs-pi-kimi--k3", "k3"),
            "v1beta/models/k3"
        );
    }
}
