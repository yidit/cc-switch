//! Pi 的路由 / 聚合切换：透明改写 `models.json` 里**代理路由那一家**的地址和 Key。
//!
//! 和别的应用不同，Pi 是累加式：`models.json` 里的每家供应商都按各自的地址发请求。路由和聚合
//! 只作用在路由那一家（Stack 模式下是默认那家）：它的 `baseUrl` 指到本地代理、`apiKey` 换成
//! 令牌，其余供应商保持直连。直连模式下 Pi 的 `models.json` 仍由 `services::provider::pi`
//! 按节点增删，这里只负责进入 / 退出代理时的改写与还原。
//!
//! 写入走 `mode::operation`：读写 `models.json` 和落定 `Written.pi` 快照在同一个操作里提交，
//! 崩溃后按 pending 前滚。`models.json` 允许 JSON5/JSONC，补丁用 [`Json5Patch`] 保格式。

use serde_json::{Map, Value};

use crate::app_config::AppType;
use crate::database::Database;
use crate::error::AppError;
use crate::live::engine::{DeviceStore, LiveFile};
use crate::live::patch::json5::Json5Patch;
use crate::live::patch::LivePatch;
use crate::live::project::pi;
use crate::mode::operation::{AppWrite, FileChange, OperationReport};
use crate::mode::state::{PendingTarget, PiOverlay, Written};

fn app() -> &'static str {
    AppType::Pi.as_str()
}

/// `~/.pi/agent/models.json`（目录可被设置或 `PI_CODING_AGENT_DIR` 覆盖）。里面有 Key，按 0600 写。
pub(crate) fn models_file() -> Result<LiveFile, AppError> {
    Ok(LiveFile::private(crate::pi_config::get_pi_models_path()?))
}

/// 读 `models.providers`；文件不存在时是空表（和 `pi_config` 的读取一致）。
pub(crate) fn read_providers() -> Result<Map<String, Value>, AppError> {
    crate::pi_config::read_pi_providers_map()
}

/// 进入 / 重写代理：把 `route_id`（代理路由那一家）改写到本地代理，`stack_models` 是追加到
/// 它模型表末尾的聚合模型。`previous` 是上一次的写入记录：别的供应商（换走的那一家）在同一次
/// 操作里先还原，追加过聚合模型的先清掉。`route_node` 是数据库里这一行的最新内容：代理模式下
/// 文件里是写进去的代理值，编辑后的地址 / Key 以库里的行为准。
///
/// 契约没变时（`unchanged` 判定在调用方）不调用这里；调用方只落定状态。
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_proxy(
    db: &Database,
    op_name: &str,
    route_id: &str,
    proxy_url: &str,
    stack_models: Vec<Value>,
    route_node: Option<&Value>,
    previous: &PiOverlay,
    target: PendingTarget,
) -> Result<OperationReport, AppError> {
    let providers = read_providers()?;
    let node_in_file = providers.contains_key(route_id);
    // 库里的行是新的原始配置：编辑过路由那家时以它为准；文件里没有这家时（文件是空的才新建
    // 出来）也只能从库里取。
    let node = route_node
        .or_else(|| providers.get(route_id))
        .ok_or_else(|| route_missing(route_id))?;
    let previous_entry = previous.providers.get(route_id);
    let previous_stack = previous_entry
        .map(|entry| entry.appended_models.clone())
        .unwrap_or_default();
    let Some((patch, entry)) = pi::plan_provider(
        route_id,
        node,
        proxy_url,
        stack_models,
        &previous_stack,
        previous_entry,
        node_in_file,
    ) else {
        return Err(route_blocked(route_id));
    };
    // 换走的那一家：先按旧记录还原，再改写新的那一家。
    let mut ops = pi::restore_all(previous).ops;
    ops.extend(patch.ops);
    let mut overlay = PiOverlay::default();
    overlay.providers.insert(route_id.to_string(), entry);
    let mut target = target;
    target.written = Some(Written {
        pi: Some(overlay),
        ..target.written.unwrap_or_default()
    });
    run(db, op_name, Some(&Json5Patch { ops }), target)
}

/// 按文件现状和 `previous` 算出改写后的快照（不落盘）。契约摘要用它，和实际的写入一致。
/// `route_node` 同 [`apply_proxy`]：代理模式下被编辑过的行以数据库为准。
pub(crate) fn preview_overlay(
    route_id: &str,
    proxy_url: &str,
    stack_models: Vec<Value>,
    route_node: Option<&Value>,
    previous: &PiOverlay,
) -> Result<crate::mode::state::PiProviderOverlay, AppError> {
    let providers = read_providers()?;
    let node_in_file = providers.contains_key(route_id);
    let node = route_node
        .or_else(|| providers.get(route_id))
        .ok_or_else(|| route_missing(route_id))?;
    let previous_entry = previous.providers.get(route_id);
    let previous_stack = previous_entry
        .map(|entry| entry.appended_models.clone())
        .unwrap_or_default();
    pi::plan_provider(
        route_id,
        node,
        proxy_url,
        stack_models,
        &previous_stack,
        previous_entry,
        node_in_file,
    )
    .map(|(_, entry)| entry)
    .ok_or_else(|| route_blocked(route_id))
}

/// 文件里没有这家、库里也取不到它：不能当路由目标。
fn route_missing(route_id: &str) -> AppError {
    AppError::localized(
        "pi.route.missing",
        format!("Pi 的 models.json 里没有供应商「{route_id}」，无法把它设为路由目标"),
        format!(
            "Pi's models.json has no provider \"{route_id}\", so it cannot be the route target"
        ),
    )
}

/// 不能当路由目标时给用户的说明（同 Pi 供应商卡片上的原因）。
pub(crate) fn route_blocked(route_id: &str) -> AppError {
    AppError::localized(
        "pi.route.blocked",
        format!("「{route_id}」不能当路由目标：只能用直连（见 Pi 供应商卡片上的说明）"),
        format!("\"{route_id}\" cannot be a route target; see the Pi provider card"),
    )
}

/// 退出代理：按写入记录还原。只还原当前值仍是 CC Switch 写进去的字段；记录为空时只落定状态。
pub(crate) fn restore_direct(
    db: &Database,
    op_name: &str,
    previous: &PiOverlay,
    target: PendingTarget,
) -> Result<OperationReport, AppError> {
    let patch = pi::restore_all(previous);
    let mut target = target;
    target.written = Some(Written::default());
    if patch.is_empty() {
        return run(db, op_name, None, target);
    }
    run(db, op_name, Some(&patch), target)
}

/// 用 `patch` 改写 `models.json`，和 `target` 在同一个操作里提交；`patch` 为空时只落定状态、
/// 不读也不写文件。
pub(crate) fn run(
    db: &Database,
    op_name: &str,
    patch: Option<&Json5Patch>,
    target: PendingTarget,
) -> Result<OperationReport, AppError> {
    let write = AppWrite::begin(db, app())?;
    let mut changes: Vec<FileChange<'_>> = Vec::new();
    if let Some(patch) = patch {
        changes.push(FileChange {
            file: models_file()?,
            patch: patch as &dyn LivePatch,
        });
    }
    write.run(op_name, &changes, target)
}

/// 状态文件里 Pi 的写入记录（没有时为默认值）。
pub(crate) fn written_overlay(app: &AppType) -> Result<PiOverlay, AppError> {
    let written = crate::mode::state::written(&DeviceStore::for_device(), app.as_str())?;
    Ok(written.and_then(|written| written.pi).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode::state::op;
    use crate::mode::state::PiProviderOverlay;
    use crate::pi_config::test_support::TestAgentDir;
    use crate::test_support::TestHome;
    use serde_json::json;
    use serial_test::serial;
    use std::fs;
    use std::sync::Arc;

    /// 每个用例独立的 home：`DeviceStore::for_device()` 落在 `~/.cc-switch`，nextest 每个用例
    /// 一个进程，共用真实 home 时 live-state.json 会互相覆盖、并发锁文件（Windows 上文件被占）。
    fn home() -> TestHome {
        TestHome::new()
    }

    fn state() -> crate::store::AppState {
        crate::store::AppState::new(Arc::new(
            Database::memory().expect("create in-memory database"),
        ))
    }

    fn seed_models(text: &str) -> std::path::PathBuf {
        let path = crate::pi_config::get_pi_models_path().expect("models path");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }

    const MODELS: &str = r#"{
  // Pi 的显式供应商
  "providers": {
    "relay": {
      "name": "Relay",
      "baseUrl": "https://relay.test/v1",
      "apiKey": "sk-old",
      "api": "openai-completions",
      "models": [{ "id": "model-a" }],
    },
    "other": { "baseUrl": "https://other.test", "apiKey": "sk-other" },
  },
}"#;

    #[test]
    #[serial]
    fn entering_proxy_rewrites_only_the_route_provider() {
        let _home = home();
        let _agent = TestAgentDir::new();
        let state = state();
        let path = seed_models(MODELS);

        apply_proxy(
            &state.db,
            op::ENTER,
            "relay",
            "http://127.0.0.1:15721",
            Vec::new(),
            None,
            &PiOverlay::default(),
            PendingTarget::default(),
        )
        .expect("enter");

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("// Pi 的显式供应商"), "{text}");
        assert!(text.contains("/pi/p/"), "{text}");
        assert!(!text.contains("https://relay.test"), "{text}");
        // 别的供应商保持直连
        assert!(text.contains("https://other.test"), "{text}");
        assert!(text.contains("sk-other"), "{text}");

        let written =
            crate::mode::state::written(&crate::live::engine::DeviceStore::for_device(), "pi")
                .unwrap()
                .unwrap();
        let overlay = written.pi.expect("overlay");
        assert!(overlay.providers.contains_key("relay"));
    }

    #[test]
    #[serial]
    fn leaving_proxy_restores_only_values_cc_switch_wrote() {
        let _home = home();
        let _agent = TestAgentDir::new();
        let state = state();
        let path = seed_models(MODELS);
        let store = crate::live::engine::DeviceStore::for_device();

        apply_proxy(
            &state.db,
            op::ENTER,
            "relay",
            "http://127.0.0.1:15721",
            Vec::new(),
            None,
            &PiOverlay::default(),
            PendingTarget::default(),
        )
        .expect("enter");
        let written = crate::mode::state::written(&store, "pi").unwrap().unwrap();
        let overlay = written.pi.clone().expect("overlay");

        restore_direct(&state.db, op::EXIT, &overlay, PendingTarget::default()).expect("exit");
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("https://relay.test/v1"), "{text}");
        assert!(text.contains("sk-old"), "{text}");
        assert!(text.contains("// Pi 的显式供应商"), "{text}");
    }

    #[test]
    #[serial]
    fn external_edits_survive_leaving_proxy() {
        let _home = home();
        let _agent = TestAgentDir::new();
        let state = state();
        let path = seed_models(MODELS);
        let store = crate::live::engine::DeviceStore::for_device();

        apply_proxy(
            &state.db,
            op::ENTER,
            "relay",
            "http://127.0.0.1:15721",
            Vec::new(),
            None,
            &PiOverlay::default(),
            PendingTarget::default(),
        )
        .expect("enter");
        let written = crate::mode::state::written(&store, "pi").unwrap().unwrap();
        let overlay = written.pi.clone().expect("overlay");
        // 用户在外面把地址改成了别处
        let edited = fs::read_to_string(&path).unwrap().replace(
            "http://127.0.0.1:15721/pi/p/",
            "http://elsewhere.test/pi/p/",
        );
        fs::write(&path, edited).unwrap();

        restore_direct(&state.db, op::EXIT, &overlay, PendingTarget::default()).expect("exit");
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("http://elsewhere.test/pi/p/"), "{text}");
        // Key 仍是 CC Switch 写的令牌，照常还原
        assert!(text.contains("sk-old"), "{text}");
    }

    #[test]
    #[serial]
    fn stack_models_are_appended_and_removed_with_the_contract() {
        let _home = home();
        let _agent = TestAgentDir::new();
        let state = state();
        let path = seed_models(MODELS);
        let store = crate::live::engine::DeviceStore::for_device();
        let entry = json!({"id": "ccs-kimi--k3", "name": "K3（Kimi）"});

        apply_proxy(
            &state.db,
            op::ENTER,
            "relay",
            "http://127.0.0.1:15721",
            vec![entry.clone()],
            None,
            &PiOverlay::default(),
            PendingTarget::default(),
        )
        .expect("enter");
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("ccs-kimi--k3"), "{text}");

        let written = crate::mode::state::written(&store, "pi").unwrap().unwrap();
        let overlay = written.pi.clone().expect("overlay");
        // 重写时（路由模式）聚合模型被清掉
        apply_proxy(
            &state.db,
            op::STACK,
            "relay",
            "http://127.0.0.1:15721",
            Vec::new(),
            None,
            &overlay,
            PendingTarget::default(),
        )
        .expect("rewrite");
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("ccs-kimi--k3"), "{text}");
        assert!(!text.contains("https://relay.test"), "{text}");
        // 重写不会把上一版的代理地址再包一层，快照里的原值仍是用户原来的地址
        let rewritten = crate::mode::state::written(&store, "pi").unwrap().unwrap();
        let entry = &rewritten.pi.expect("overlay").providers["relay"];
        assert_eq!(
            entry.previous_base_url.as_deref(),
            Some("https://relay.test/v1")
        );
        assert_eq!(entry.previous_api_key.as_deref(), Some("sk-old"));
        assert_eq!(entry.written_base_url.matches("/pi/p/").count(), 1);
    }

    #[test]
    #[serial]
    fn a_missing_provider_is_reported_instead_of_clearing_the_file() {
        let _home = home();
        let _agent = TestAgentDir::new();
        let state = state();
        let path = seed_models(MODELS);
        let before = fs::read(&path).unwrap();

        let error = apply_proxy(
            &state.db,
            op::ENTER,
            "missing",
            "http://127.0.0.1:15721",
            Vec::new(),
            None,
            &PiOverlay::default(),
            PendingTarget::default(),
        )
        .expect_err("missing provider");
        assert!(error.to_string().contains("missing"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    #[serial]
    fn an_oauth_provider_is_rejected_as_a_route() {
        let _home = home();
        let _agent = TestAgentDir::new();
        let state = state();
        let path = seed_models(r#"{"providers": {"anthropic": {"baseUrl": "https://a.test"}}}"#);
        let error = apply_proxy(
            &state.db,
            op::ENTER,
            "anthropic",
            "http://127.0.0.1:15721",
            Vec::new(),
            None,
            &PiOverlay::default(),
            PendingTarget::default(),
        )
        .expect_err("oauth provider");
        assert!(error.to_string().contains("anthropic"), "{error}");
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains("https://a.test"));
    }

    #[test]
    #[serial]
    fn the_overlay_round_trips_through_the_state_file() {
        use crate::mode::state::PiOverlay as Overlay;
        let _home = home();
        let _agent = TestAgentDir::new();
        let store = crate::live::engine::DeviceStore::for_device();
        let mut overlay = Overlay::default();
        overlay.providers.insert(
            "relay".into(),
            PiProviderOverlay {
                token: "t".into(),
                written_base_url: "http://127.0.0.1:1/pi/p/t/v1".into(),
                previous_base_url: Some("https://relay.test/v1".into()),
                written_api_key: "t".into(),
                previous_api_key: Some("sk-old".into()),
                appended_models: vec![json!({"id": "ccs-x--y"})],
            },
        );
        crate::mode::state::update(&store, |live| {
            live.apps.entry("pi".to_string()).or_default().written = Some(Written {
                pi: Some(overlay.clone()),
                ..Written::default()
            });
        })
        .unwrap();
        let written = crate::mode::state::written(&store, "pi").unwrap().unwrap();
        assert_eq!(written.pi, Some(overlay));
        assert!(written.tables.is_empty());
    }

    /// 文件里还没有这家、数据库里有（比如 `models.json` 是空的）：整节点写进去再改写地址，
    /// `name` / `api` 这些字段不能丢。
    #[test]
    #[serial]
    fn a_provider_missing_from_an_empty_file_is_created_from_the_row() {
        let _home = home();
        let _agent = TestAgentDir::new();
        let state = state();
        let path = seed_models("");
        let row = json!({
            "name": "Relay",
            "baseUrl": "https://relay.test/v1",
            "apiKey": "sk-old",
            "api": "openai-completions",
            "models": [{ "id": "model-a" }],
        });

        apply_proxy(
            &state.db,
            op::ENTER,
            "relay",
            "http://127.0.0.1:15721",
            Vec::new(),
            Some(&row),
            &PiOverlay::default(),
            PendingTarget::default(),
        )
        .expect("enter");

        let document: Value = json5::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let node = &document["providers"]["relay"];
        assert_eq!(node["name"], "Relay");
        assert_eq!(node["api"], "openai-completions");
        assert_eq!(node["models"], json!([{ "id": "model-a" }]));
        assert!(node["baseUrl"].as_str().unwrap().contains("/pi/p/"));
        assert!(!fs::read_to_string(&path)
            .unwrap()
            .contains("https://relay.test"));
    }
}
