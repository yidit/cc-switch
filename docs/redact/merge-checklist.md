# 上游同步检查清单

每次把上游（`upstream/main` 的发布标签）合并进 `main` 与 `feat/redact` 后，按本清单逐项确认，
再做推送。清单只列本 fork 与上游的差异面，不重复上游自己的 CI。

## 1. 合并范围

- [ ] 先用 `git merge --no-commit --no-ff <tag>` 预演，记录冲突文件再决定解决方式。
- [ ] 冲突解决后确认无残留：`grep -rn "^<<<<<<< \|^>>>>>>> " src src-tauri`。
- [ ] `git diff <tag> feat/redact --stat` 里的每个文件都应属于下面列出的有意改动。

## 2. 文件完整性

`comm -23 <(git ls-tree -r --name-only <tag> | sort) <(git ls-tree -r --name-only feat/redact | sort)`
的结果只能是被有意删除的文件：

- 更新器（两个分支都删）：`src-tauri/src/app_update.rs`、
  `src-tauri/src/linux_rpm_update.rs`（v4.0.59 新增，只被更新器调用）、`src/lib/updater.ts`、
  `src/contexts/UpdateContext.tsx`、`src/components/AutoUpdatePrompt.tsx`、
  `scripts/rewrite-updater-manifest.mjs`、`.github/actions/prepare-tauri-signing-key/action.yml`、
  `tests/components/AutoUpdatePrompt.test.tsx`、`tests/contexts/UpdateContext.autoUpdate.test.tsx`。
- 隐私过滤（只有 `feat/redact` 删，功能由 `redact/` 取代）：`src-tauri/src/proxy/privacy_filter/**`、
  `src/components/settings/PrivacyFilterConfigPanel.tsx`。

出现其它缺失文件说明合并丢了上游内容。

## 3. 脱敏：请求侧

- [ ] `grep -n "ForwardBody::from_parsed" src-tauri/src/proxy/handlers.rs` 与
      `grep -n "apply_request_redaction(&mut body" src-tauri/src/proxy/handlers.rs` 数量一致，
      且每处脱敏都排在对应的 `from_parsed` 之前。
      例外：`agy_upstream_model_list_with` 的 `from_parsed(Value::Null, Bytes::new())`
      是空 body 的 GET 模型列表，没有内容可脱敏，不配 `apply_request_redaction`。
      除它以外，`from_parsed` 比脱敏调用多一处就说明漏了。
- [ ] 每处脱敏调用都有匹配的 `let mut body_bytes`（脱敏命中后要刷新重放字节）。
- [ ] 上游新增的转发入口（新 handler、新 endpoint）必须补一处脱敏调用；
      数量对不上就要先确认是不是漏了。

## 4. 脱敏：响应侧

- [ ] `grep -n "restore_transformed_response" src-tauri/src/proxy/handlers.rs`：
      上游新增的每个格式转换分支，在返回前都要包一层。
- [ ] `handle_streaming` 仍用 `redact::proxy::restore_stream` 包住上游透传流。
- [ ] 上游新增的响应写出路径若不经过 `process_response`，确认是否需要还原。

## 5. 与上游保持一致的部分（不要改）

- [ ] `response_processor.rs` 里的 `create_logged_passthrough_stream_*` 与上游逐字一致，
      脱敏一律在外层包一层适配器（`redact/proxy.rs::restore_stream`）。
- [ ] `git diff <tag> feat/redact -- src-tauri/src/proxy/response_processor.rs` 只应有 3 处差异：
      流式响应移除 `Content-Length`、流式外层还原、非流式整体还原。
- [ ] fork 自己的逻辑只放在 `redact/` 里，不往上游文件里塞实现。

## 6. 更新器移除

- [ ] `grep -rn "app_update\|tauri_plugin_updater\|check_for_updates\|UpdateContext\|INSTALL_UPDATE_ID\|auto_update_enabled" src src-tauri`
      为空。
- [ ] `src-tauri/tauri.conf.json` 保持 `"createUpdaterArtifacts": false`。
- [ ] `Cargo.toml`、`Cargo.lock`、`pnpm-lock.yaml` 中没有 `tauri-plugin-updater`。

## 7. 版本与依赖

- [ ] `package.json`、`src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json`、`Cargo.lock`
      里的版本号一致（`Cargo.lock` 看 `[[package]] name = "cc-switch"`）。
- [ ] `wsl -e bash -lc 'cd src-tauri && cargo metadata --offline'` 通过；
      该命令会重写 `Cargo.lock`，跑完确认行尾仍是 CRLF（`file Cargo.lock`）。

## 8. 本地验证

本机 WSL 缺 GTK/WebKit，跑不了完整 `cargo check`/`clippy`，本地只能做这些：

- [ ] `wsl -e bash -lc 'cd src-tauri && cargo fmt --all -- --check'`
- [ ] `corepack pnpm exec tsc --noEmit`
- [ ] `corepack pnpm run format:check`、`corepack pnpm run knip`
- [ ] `corepack pnpm exec vitest run --reporter=dot`；失败项单独重跑，
      富余机器上仍超时的才算真失败（此前见过纯负载导致的 5s 超时）。

## 9. CI

- [ ] Linux 与 Windows 的 Clippy（`-D warnings`）与 nextest 通过。
- [ ] macOS 若因 runner 被取消（零步骤、`abandoned`）导致 gate 失败，按约定不重试。
