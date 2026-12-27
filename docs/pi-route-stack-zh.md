# Pi 路由与聚合（方案 B：透明改写 models.json）

只做 Pi。直连时保持 Pi 原本的累加式配置；路由 / 聚合时把 `~/.pi/agent/models.json` 里**代理路由那一家**
（聚合模式下是默认那家）的 `baseUrl` / `apiKey` 透明改写为本地代理地址和令牌，退出时按快照还原。
`settings.json` 和 `auth.json` 不碰，数据库始终保留原始配置。

## 语义

- **只改写路由那一家**：Pi 的每家显式供应商各用各的地址。路由、故障转移和聚合模型都只作用于路由那一家，
  其余供应商继续直连。
- **代理入口**：`<代理地址>/pi/p/<token>/<原 baseUrl 的路径>`。Pi 按这家的 `api` 在 `baseUrl` 后拼端点：
  `openai-completions` → `/chat/completions`，`openai-responses` → `/responses`，
  `anthropic-messages` → `/v1/messages`，`google-generative-ai` → `/models/<id>:generateContent`。
  代理从路径里取回 token 和相对端点，再按路由那家换成真实地址和 Key 转发。
- **令牌**：`sha256("pi-overlay:<providerId>")` 的前 12 字节（24 个 hex 字符），同一台机器、同一供应商不变，
  契约摘要因此不随重启变化。
- **自定义请求头**：节点里的 `headers` 照常生效。Pi 发请求时会把路由那家节点的 `headers` 带进本地代理，
  代理先摘掉这一份，转发时按**实际转发那一家**重新补上（故障转移、聚合换到别家时用目标那家的头）。
  规则同直连：值里的 `$ENV` 按 Pi 的规则展开，`!command` 不执行；传输类头（`host`、`content-length`、
  `content-type`、`accept-encoding` 等）和其他协议的认证头不发送，认证头里只放行这家协议自己用的那个
  （`openai-*` 的 `authorization`、`anthropic-messages` 的 `x-api-key`、`google-generative-ai` 的
  `x-goog-api-key`）。
- **聚合模型**：其余成员的模型以 `ccs-pi-<key>--<模型>` 追加到默认那家的 `models[]` 末尾，选择器里显示
  `<模型显示名>（<供应商名>）`。退出 / 切走时按值删除。
- **同协议**：只有和默认那家 `api` 相同的供应商能聚合，也才能进故障转移队列；代理不做格式转换。
- **重启**：Pi 只在启动时读 `models.json`，进入 / 退出路由和聚合都要重启 Pi。
- **文件不存在 / 为空**：`models.json` 不存在或只有空白时，第一次进入路由 / 聚合会按空对象新建，
  路由那一家直接从数据库里写出。有内容但解析不了时照常报错、不碰文件。
- **代理期间直接改文件**：路由那一家在文件里已经是代理地址，CC Switch 以数据库里的行为准。
  代理期间直接编辑 `models.json` 里这家（或追加模型）会在下一次列表同步时被数据库内容覆盖；
  需要改请在 CC Switch 的供应商卡片里改，保存时会按新行重写代理契约。

## 不能当路由目标 / 聚合成员的卡（`live::project::pi::unrouted_reason`）

| 原因 | 判定 | 卡片文案 key |
| --- | --- | --- |
| `noKey` | 节点没有 `apiKey`（用的是 Pi 的 `/login`） | `providerCard.reason.piNoKey` |
| `modelBaseUrl` | 节点没有供应商级 `baseUrl`，只在模型上写了地址 | `providerCard.reason.piModelBaseUrl` |
| `unsupportedApi` | `api` 不在代理支持的四种协议里（Bedrock、Mistral 等） | `providerCard.reason.piUnsupportedApi` |
| `invalid` | 节点或字段不是字符串 / 不是合法地址 | `providerCard.reason.piInvalid` |

`apiKey` 为 `$ENV` 时转发前按 Pi 的规则展开；`!command` 和未设置的变量按没有 Key 处理。

## 后端实现

- `live/project/pi.rs`：投影与快照（`plan_provider` / `plan_all` / `restore_all` / `proxy_token` /
  `unrouted_reason` / `url_path` / `stack_publishable`）。
- `live/patch/json5.rs`：JSON5/JSONC 保格式补丁器（`Json5Op` 七种操作，只重写变化节点，保留注释和尾逗号）。
- `services/provider/pi_direct.rs`：进入 / 重写 / 退出代理的写入（走 `mode::operation`）。
- `mode/state.rs::PiOverlay` / `PiProviderOverlay`：写入快照（`Written.pi`），退出时只还原当前值仍等于
  `written` 的字段。
- `mode/controller.rs`：`write_proxy` / `write_direct` 的 Pi 分支，`check_stack_member` 与
  `set_stack_member_locked` 的协议校验。
- `mode/stack.rs`：`ccs-pi-<key>--<模型>` 编解码、`pi_models` / `pi_published` / `pi_appended_models` /
  `pi_unpublished_reason`。
- `proxy/providers/pi.rs`：`PiAdapter`（四种协议的上游地址、认证头和 URL）；`upstream_headers` 读节点里的
  `headers` 并按规则过滤。
- `proxy/handlers/pi.rs`：`/pi/p/<token>/<rest>` 入口，摘掉 Pi 带进来的路由那家自定义请求头，聚合模型改请求体的
  `model`（Gemini 改路径里的模型段），未命中按协议返回错误信封。
- `proxy/server.rs`：`/pi/p/*path` 路由；`services/proxy.rs` 的接管状态含 `pi`。

## 前端实现

- `providerCard` 增加 Pi 只能直连的原因文案、聚合说明 `stackDefaultHelpPi`。
- `presentation.ts`：`piWireProtocol`、`otherWireProtocol` 支持 Pi、`blockedFromRouting` 含 Pi；
  `SwitchModeInput.additiveDirect` 让 Pi 的直连视图复用累加式卡片（「已添加 / 可添加」「启用 / 移除」），
  路由 / 聚合视图仍用切换式卡片。
- `ProviderList.tsx`：`switchMode` 下给 Pi 传 `additiveDirect`。
- `SwitchModePanel.tsx`：三档模式；直连时页头显示 `models.json` 里启用了几家（`mode.status.piDirectCount`）。
- `ModeDialog.tsx`：`CLIENT_FILE.pi`、Pi 专属说明（只改写路由那一条、重启提示、聚合模型说明），
  协议比较支持 Pi。
- `useModeActions.ts` / `routeSwitchNotification.ts`：Pi 加入需要重启的应用。
- `RoutingSection.tsx`：按 `ROUTE_MODE_APP_IDS` 动态取供应商列表，不再硬编码应用。

## 与文档旧约定的关系

`pi-frontend-uiux-guidelines-zh.md` 4.9、`pi-native-contract-zh.md`「明确不做」和
`pi-live-provider-sync-requirements-zh.md` 原先写明 Pi 不做路由和故障转移；本方案按产品决定放开，旧条目已
相应更新（仍不做的部分：网关状态、请求头合成、协议转换、默认供应商 / 默认模型写入）。
