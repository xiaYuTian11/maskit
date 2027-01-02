/**
 * Data Maskit API 类型定义
 * 与 panel.py / event_store.py 真实返回结构对齐（改动后端字段时同步更新）
 */

// ========== 代理状态（/api/status） ==========
export interface UpstreamStatus {
  name: string
  port: number
  listening: boolean
  url: string
  target: string
}

export interface ConnectionPolicy {
  reuse: 'default' | 'never'
  idle_ttl_s: number | null
  connect_timeout_s: number
  tls_handshake_timeout_s: number
}

export interface TransportCapabilities {
  supported?: boolean
  deadlines?: boolean
  http1_reuse_policy?: boolean
  observation?: boolean
  observation_reason?: string | null
  stream_cancellation?: boolean
  stream_cancellation_reason?: string | null
  version?: string
  reason?: string
}

export interface TransportEvidence {
  phase?: string
  reason?: string | null
  server_conn_id?: string | null
  reused?: boolean | null
  idle_s?: number | null
  connect_ms?: number | null
  tls_ms?: number | null
  protocol?: string
  via_proxy?: boolean | null
  evidence?: string
  evidence_complete?: boolean | null
  request_written?: boolean | null
}

export interface UpstreamConfig {
  name: string
  port: number
  target: string
  base_path?: string
  paths?: string[]
  api_key_header?: string
  extra_headers?: Record<string, string>
  use_proxy?: boolean
  takeover?: boolean
  connection_policy?: ConnectionPolicy | null
}

export interface EgressProxy {
  enabled: boolean
  url: string
}

export interface SubscriptionProfileConfig {
  enabled: boolean
  mitm_hosts: string[]
  inference_paths?: string[]
  control_paths?: string[]
  preserve_accept_encoding?: boolean
  skip_enum_clean?: boolean
}

export interface SubscriptionProxyConfig {
  enabled: boolean
  port: number
  egress_mode: 'auto' | 'custom' | 'direct'
  egress_url: string
  profiles: Record<string, SubscriptionProfileConfig>
  risk_acks?: Record<string, { version: number; at: number }>
}

export interface SubscriptionCliFileStatus {
  path: string
  exists: boolean
  managed: boolean
  has_backup: boolean
}

export interface SubscriptionCliStatus {
  cli: string
  native_binary: string
  target_dir: string
  installed: boolean
  existing_any: boolean
  has_backup: boolean
  files: Record<string, SubscriptionCliFileStatus>
  registry_recorded: boolean
  wrapper_in_path: boolean
  precedes_native: boolean
  native_shim_dir?: string
  native_in_system_path?: boolean
  launch_kind?: 'exe' | 'cmd' | 'js' | ''
  wrapper_tampered?: boolean
  target_missing?: boolean
  ps_execution_policy_blocked?: boolean
}

export interface SubscriptionProfileDescriptor {
  id: string
  name: string
  vendor: string
  protocol: string
  cli: string
  command_hint: string
  summary_zh: string
  summary_en: string
  enabled: boolean
  active: boolean
  mitm_hosts: string[]
  default_mitm_hosts: string[]
  inference_paths?: string[]
  control_paths?: string[]
  ws_paths?: string[]
  verify_args?: string[]
  inject_all_proxy?: boolean
  env_preview?: Record<string, string>
  snippets?: Record<string, string>
  has_cli_adapter: boolean
  cli_status: SubscriptionCliStatus | null
}

export interface SubscriptionStatusResponse {
  ok: boolean
  subscription_proxy: SubscriptionProxyConfig
  profiles?: SubscriptionProfileDescriptor[]
  wrappers?: Record<string, SubscriptionCliStatus>
  /** 订阅通道是否正在监听（独立于主通道，供订阅页展示） */
  listening: boolean
  /** 当前运行环境是否支持本机订阅通道。Docker / 远程访问下为 false */
  supported: boolean
  /** 不支持时的原因码（如 remote_mode / container），支持时为空串 */
  unsupported_reason: string
  /** 兼容字段：早期前端按 5802 命名，值为订阅端口是否在监听 */
  listening_5802: boolean
  /** 订阅通道独立进程是否存活（与主通道 proxy_running 正交） */
  subscription_running: boolean
  /** 订阅通道最近一次失败原因（空串 = 无错误）。订阅页用它展示 channelError */
  last_error: string
  proxy_running: boolean
  fallback_mode: string
  effective_egress: string
  egress_source: string
  /** 最近一次出口代理 TCP 探测。直连或尚未探测时为 null。 */
  egress_reachable: boolean | null
  /** 出口 TCP 探活暂时失败但本地监听仍保持在线（upstream 模式未退化为直连） */
  egress_degraded?: boolean
  ca_cert_exists: boolean
  combined_ca_path: string
  combined_ca_exists: boolean
  combined_ca_sha256: string
  remote_mode: boolean
  container_local_mode?: boolean
  platform?: string
  cli_status: SubscriptionCliStatus
  env_preview: Record<string, string>
  snippets: {
    powershell: string
    cmd: string
    bash: string
  }
  risk_ack_version: number
}

export interface SubscriptionPrepareResponse {
  ok: boolean
  proxy_url?: string
  combined_ca?: { path: string; sha256: string; size: number }
  env?: Record<string, string>
  orca_env?: Record<string, string>
  snippets?: {
    powershell: string
    cmd: string
    bash: string
  }
  error?: string
}

export interface SubscriptionWrapperRequest {
  action: 'install' | 'uninstall'
  cli?: string
  target_dir?: string
  confirm: true
  overwrite_existing?: boolean
  risk_ack_version?: number
}

export interface SubscriptionWrapperResponse {
  ok: boolean
  action?: 'install' | 'uninstall'
  cli_status?: SubscriptionCliStatus
  restored?: string[]
  removed?: string[]
  skipped?: string[]
  error?: string
  files?: string[]
}

export interface SubscriptionToggleRequest {
  profile_id: string
  enabled: boolean
  confirm: true
  overwrite_existing?: boolean
  target_dir?: string
  risk_ack_version?: number
}

export interface SubscriptionToggleResponse {
  ok: boolean
  profile_id?: string
  enabled?: boolean
  wrapper_state?: string
  cli_status?: SubscriptionCliStatus | null
  combined_ca?: { path: string; sha256: string; size: number } | null
  proxy_restarted?: boolean
  proxy_running?: boolean
  subscription_proxy?: SubscriptionProxyConfig
  profiles?: SubscriptionProfileDescriptor[]
  error?: string
  files?: string[]
}

export interface ProxyStatus {
  version: string
  panel_pid: number
  proxy_running: boolean
  proxy_starting?: boolean
  proxy_stopping?: boolean
  proxy_pid: number | null
  passthrough: boolean
  /** 当前兜底形态："" / "passthrough" / "error" */
  fallback_mode: string
  upstream: string
  capture_mode: 'reverse' | 'explicit' | 'local'
  proxy_port: number
  proxy_url: string
  upstreams: UpstreamConfig[]
  upstream_ports: UpstreamStatus[]
  admin: boolean
  ca_cert_exists: boolean
  uptime: number
  /** 引擎侧 time.time()（epoch 秒）——格式化必须用 dayjs.unix，直接 dayjs() 会当毫秒 */
  auto_recovered_at: number | null
  auto_recover_fail: string
  data_root: string
  db_size_mib: number
  autostart: boolean
  filter_enabled: boolean
  fail_closed: boolean
  response_scan: boolean
  /** 敏感词统计是否记录明文（默认 true）。关闭后 daily_words 只存打码形态 */
  record_plaintext_words: boolean
  /** 更新检查是否纳入 Beta 预发布版本（默认 false）。更新偏好，与代理启停无关 */
  update_include_beta?: boolean
  /** 订阅通道是否在配置里启用（用户意图，不代表进程已就绪） */
  subscription_enabled?: boolean
  /** 订阅通道独立进程是否存活。**与 proxy_running 正交**：主通道正常、订阅失败时
   *  这里为 false 且 subscription_last_error 有值；总启停仍只由顶栏控制 */
  subscription_running?: boolean
  /** 订阅通道监听端口（默认 5803；旧显式通道仍为 5802） */
  subscription_port?: number
  subscription_port_listening?: boolean
  /** 订阅通道最近一次失败原因（空串 = 无错误），不影响主代理 */
  subscription_last_error?: string
  /** 订阅出口探活暂时不可达，但监听保持在线且未退化为直连 */
  subscription_egress_degraded?: boolean
  /** 浏览器扩展令牌失配正在持续发生（近 90s 有扩展 Origin 的 403 拒绝），相关请求正在直通 */
  ext_token_reject_active?: boolean
  stream_response: boolean
  stream_exclude_hosts: string[]
  stop_mode: 'error' | 'passthrough' | 'block'
  egress_proxy: EgressProxy
  egress_proxy_users: string[]
  debug: boolean
  start_minimized: boolean
  auto_start_proxy: boolean
  audit: Record<string, unknown>
  /**
   * 语义实体识别（NER）状态：enabled 是开关，available/initialized 是实际可用性。
   *
   * `skips` 是「开启了但这段没做识别」的原因计数（`too_long` / `budget_exhausted` /
   * `infer_failed` / `deadline` / `init_failed` / `model_missing`）。纯整数、不含原文。
   * 不透出它的话，「开了 NER，长文本全跳过」在界面上完全看不出（审计 M7）。
   */
  ner?: {
    enabled: boolean
    /** 实际生效的后端（请求的后端尚未安装时会回退到可用后端） */
    backend?: string
    /** 配置里选中的后端 */
    requested_backend?: string
    /** 请求的后端不可用时的可读原因（空字符串 = 两者一致） */
    backend_fallback?: string
    backends?: Array<{ id: string; name: string; installed: boolean; dir?: string; files?: string[]; download?: string; download_kind?: string; download_files?: Array<{ name: string; url: string; size: number; sha256: string }>; desc?: string; desc_en?: string; languages?: string; languages_en?: string; name_en?: string; size?: string; recommended?: boolean }>
    /** 按需模型下载状态：active=true 时前端可据此加快轮询显示进度 */
    install?: {
      active: boolean
      backend: string
      phase: string
      bytes: number
      total: number
      started_at: number
      finished_at: number
      ok: boolean | null
      error: string
    }
    available: boolean
    initialized: boolean
    reason: string
    skips?: Record<string, number>
    /**
     * 单请求语义识别预算上限（秒，P0-a）：这是**配置值**。
     * 引擎侧实际生效值（环境变量可硬覆盖）见 `/api/engine/metrics` 的 `ner.req_budget_s`。
     */
    req_budget_s?: number
    /** `MASKIT_NER_REQ_BUDGET_S` 是否已设置（设置后配置项改不动，界面必须提示） */
    budget_env_override?: boolean
    /** 缓存冷热计数（本进程视角；代理链路真值在 engine-runtime.json） */
    cache?: { hit?: number; miss?: number; hit_rate?: number | null }
    /**
     * 治理器实际生效值（批次 8）：并发、预算容量与**单位**、可用核数、ONNX 线程数。
     * 单位是 `cpu_ms_per_s`（CPU 毫秒/秒），不是墙钟——旧口径按墙钟计，同样的
     * 数字实际能吃掉近两倍 CPU。用户问「为什么 CPU 跑满」时先看 `cpu_cores`
     * 与本机核数是否对得上（容器里旧版会按宿主核数配）。
     */
    governor?: {
      concurrency?: number
      budget_ms_per_s?: number
      budget_unit?: string
      cpu_cores?: number
      cpu_threads?: number
      bucket_tokens_ms?: number
      skipped_throttled?: number
      skipped_sem_timeout?: number
      wait_ms_total?: number
      wait_ms_max?: number
    }
  }
  /**
   * 敏感词表生效口径：`configured`/`regex_words` 来自配置，`engine_count`/`issues`
   * 来自**引擎进程**经 engine-runtime.json 外发的真值。
   *
   * 为什么要分开：2026-09-30 事故里整张词表因一个 `re:` 词编译失败而静默失效，
   * 面板只看配置的话显示一切正常，用户却什么都脱敏不了。
   * `issues` 是「词 -> 原因」，词本身是用户自己的配置内容，不含请求原文。
   */
  words?: {
    configured: number
    regex_words: number
    engine_count: number | null
    issues: Record<string, string>
    engine_stale: boolean
  }
  needs_ca: boolean
  wizard_recommended: boolean
  /** 持久化在数据目录的 UI 引导已读状态（桌面端 / WebUI / Docker 共用，不再随 Origin 重置） */
  ui_hints?: {
    whats_new_seen_version?: string
    whats_new_seen_features?: string[]
    onboarding_completed?: boolean
  }
  last_error: string
  /** 局域网访问：config 里的用户意图 */
  lan_access?: boolean
  /** 本进程实际绑定地址。与 lan_access 不一致 = 开关改了但还没重启 */
  panel_host?: string
  /** 局域网访问地址（仅远程模式下有值），供设置页展示 */
  lan_urls?: string[]
  /** MASKIT_PANEL_TOKEN 太短/非 ASCII 被忽略（面板改用随机 token），前端弹一次性提醒 */
  panel_token_env_rejected?: boolean
  subscription_egress?: string
}

// ========== 事件（/api/logs） ==========
export type EventType =
  | 'MASK'
  | 'RESTORE'
  | 'PASS'
  | 'BYPASS'
  | 'SKIP'
  | 'BLOCK'
  | 'ERR'
  | 'SCAN_WARN'
  | 'CANCEL'
  | 'DNS_ERROR'
  /** 出口复检命中但按「用户第一准则」照常放行（引擎 2026-12-14 起独立成类）。 */
  | 'EGRESS_NOTE'

/** slim 列表中的 items（无 original 明文） */
export interface SlimItem {
  label: string
  preview: string
}

/** 详情回源（/api/logs/detail）中的完整 item */
export interface EventItem extends SlimItem {
  original?: string
  tok?: string
  sha256?: string
  length?: number
  /** RESTORE：本轮回复里是否还原出了该占位符。 */
  restored?: boolean
  /**
   * RESTORE：模型回显了该占位符但未能还原（引擎查不到原文映射）。
   * 与 `restored=false` 且无此标记的「模型压根没提」是两回事。
   */
  unresolved?: boolean
}

export interface ShieldEvent {
  transport?: TransportEvidence
  failure_phase?: string
  upstream_may_have_executed?: boolean
  ner_init_ms?: number
  ner_infer_ms?: number
  ner_budget_wait_ms?: number
  ner_calls?: number
  ner_windows?: number
  ner_cache_hits?: number
  ner_cache_misses?: number
  /** 批推理失败后自动逐窗重跑的次数（默认 batch=1 时恒为 0） */
  ner_batch_fallback?: number
  id: number
  /** epoch 秒 */
  ts: number
  type: EventType
  sid: string
  host: string
  method: string
  path: string
  status?: string
  http_status?: number
  count: number
  restored: number
  /**
   * 本机签发过、但映射已丢（复用表淘汰 / 会话被扫 / 重启后未预热回来）的占位符数
   * （仅 RESTORE 事件）。这一类才是**真的要排查**的还原失败。
   */
  unresolved?: number
  /** 未还原占位符样本（引擎侧外发；仅未还原时存在，用于区分模型改写与映射丢失） */
  unresolved_samples?: string[]
  /**
   * 非本机签发的占位符形态字符串数（仅 RESTORE 事件）：客户端历史携带的外来 token、
   * 对话里写的文档示例、模型自己编的。本机无论如何都还原不了它们，
   * **不计入「还原失败」与告警**，否则面板数字会长期虚高。
   */
  foreign?: number
  /** 外来/示例占位符样本（引擎侧外发；仅存在时才有，供详情弹窗定位） */
  foreign_samples?: string[]
  /**
   * 靠宽松兜底修回来的占位符数（仅 RESTORE 事件）。模型把 {{}} 剥掉或写残时，
   * _LOOSE_PLACEHOLDER_RX 捞回来的那些。是成功路径，但值得看见——
   * 它说明模型在改写输出格式，是「哪天彻底还原不回来」的前兆。
   */
  degraded?: number
  /** B-4（2026-10-25）：warn 三态本轮放行的值与类型。设成 warn 就是明文出网，
   *  必须看得见，否则和关掉规则没区别，却还留着「我设了 warn」的误解。 */
  warned?: number
  warned_labels?: string[]
  /** B-1：known 正向打码命中数（让「无锚点却被遮」可归因） */
  known_hits?: number
  /** B-2：出口复检因超预算被跳过（跳过必须留痕） */
  egress_skipped?: boolean
  egress_skip_reason?: string
  /**
   * 本轮语义识别（NER）是否发生降级：true = 有字符串叶子没走语义识别。
   * **只在降级时后端才写这个键**（正常一轮没有它）；原因与条数见 ner_skip_reasons。
   * MASK 与 RESTORE 两条事件都带（详情弹窗按 _detailSeq 回源 RESTORE）。
   */
  ner_truncated?: boolean
  /** 降级明细：原因 → 本轮由此原因跳过的叶子数。键见 EventDetailDialog 的 NER_SKIP_LABELS。 */
  ner_skip_reasons?: Record<string, number>
  /**
   * 批次 2 统一检测口径：本次请求的处置结论。四种状态此前在列表里都表现为「0 命中」，
   * 现在分开：已脱敏 / 已扫描未命中 / 主动阻断 / 明确直通（未脱敏）。
   */
  decision?: 'masked' | 'scanned_clean' | 'blocked' | 'flagged' | 'passthrough'
  /**
   * 出口前复检（`egress_verify`）命中的残留项，仅 `decision=flagged` 的 BLOCK 事件才有。
   * 引擎的 `_leaked_values` 只给 label / 长度 / 次数 / 掩码预览，**不含原文**；
   * 详情弹窗按这四项渲染，用户才知道「残留的到底是哪个值」——
   * 只报结论不报证据时，用户无法区分真漏扫与口径差（2026-11-10 实测：47 条 flagged
   * 全部是同一个 NER 误判值，因为看不到明细而只能回放事件库）。
   */
  leaked?: Array<{ label: string; length: number; count: number; preview: string }>
  /** 所配置的检测执行到什么程度；complete 只表示「已执行完」，不保证现实无漏检。 */
  completeness?: 'complete' | 'partial' | 'failed' | 'not_applicable' | 'unknown'
  /** 原因码计数（NER 降级 / 协议契约豁免 / 阻断原因），键见 EventDetailDialog 的标签表。 */
  reason_codes?: Record<string, number>
  /**
   * 协议契约豁免的块数。方向按事件类型区分：
   * MASK = 请求里未扫描的块数；RESTORE = 响应里未还原的块数
   * （签名/密文思考块，改写会让上游逐字校验失败）。属漏检/漏还原路径，故必须可见。
   */
  signed_blocks_skipped?: number
  // @guard G603 键名与引擎 `_leaked_values` 输出逐一对应，改名 = 详情那一列恒显 undefined
  items: SlimItem[] | EventItem[]
  dialog?: string
  dialog_req?: string
  dialog_resp?: string
  req_preview?: string
  resp_preview?: string
  stream_mode?: 'stream' | 'whole' | 'ws'
  stream_actual?: 'stream' | 'whole' | 'stream_error'
  /**
   * A-7：本次的 503/错误是**谁**造成的。upstream = 上游/中转返回的（Maskit 只是
   * 如实记录）；engine = 本机 fail-closed 拦的；fallback = 代理已停时兜底层占位回的；
   * egress = 出口前复检拦截；ocr = 图片/文档扫描未完成而阻断；
   * ext_timeout / ext_unreachable = 浏览器扩展链路阻断（引擎可达但超时 / 引擎不可用）。
   */
  block_source?: 'upstream' | 'engine' | 'fallback' | 'egress' | 'ocr'
    | 'ext_timeout' | 'ext_unreachable'
  /** WebSocket（Responses 逐帧链路）的轮次、状态与丢帧记账（仅本机事件可见）。 */
  ws_turn?: number
  ws_status?: string
  dropped_fragments?: number
  ws_dropped_frames?: number
  /** 丢帧/阻断作用域：frame = 单帧被丢弃，连接继续可用。 */
  ws_scope?: string
  /** 队列满被拒（engine_busy）时的现场数据，用于判断"是我并发太高还是机器太小" */
  engine_busy?: boolean
  engine_queue_depth?: number
  engine_queue_bytes?: number
  /** 语义识别因全局速率预算/信号量被跳过时的计数与等待时长 */
  ner_global_throttled?: number
  ner_sem_wait_ms?: number
  /** C-2：本该流式却走整包的原因（content_encoding:gzip / excluded_host / non_sse） */
  stream_degraded_reason?: string
  /** 脱敏池排队时长（毫秒）：只在本条真的排过队（≥1ms）时才带 */
  queue_wait_ms?: number
  /** 响应侧等待脱敏线程池的时长（毫秒）：只在本条等超过阈值（默认 2s）时才带 */
  aux_wait_ms?: number
  /**
   * 上游连续静默的秒数：`reason=upstream_idle` 的证据。
   * 只有「被本机连接空闲看门狗断开」这个结论而没有秒数时，用户分不清它和一次普通取消。
   */
  upstream_idle_s?: number
  mask_ms?: number
  /**
   * 图片 OCR 脱敏（MASK 事件）：本轮真的打码/遮盖了几张图。
   * 0 或缺省 = 这次请求没带图片。它不是占位符命中，所以单独列。
   */
  vision_masked?: number
  /** 其中**整图遮盖**的张数（定位不全但已确认敏感，已涂灰）：请求照常放行 */
  vision_covered?: number
  /**
   * 本轮有几个**条带没扫成**、只做了条带遮盖（长图按片降级的产物）。
   * 非零 = 这张图里有内容没经过 OCR，必须让用户看得见。
   */
  vision_degraded_tiles?: number
  /** 被换成"图片已省略"说明图的张数（彻底失败，像素零保留） */
  vision_placeholder?: number
  /** 图片链路总耗时（毫秒）。与 mask_ms 区分：后者含文本脱敏，排障时要能拆开看 */
  vision_ms?: number
  first_byte_ms?: number
  upstream_ms?: number
  total_ms?: number
  /** 本次请求估算费用（USD，后端按 model×usage×价格表估算，仅 RESTORE 事件带） */
  cost_usd?: number
  model?: string
  client_app?: string | number
  upstream?: string
  /**
   * 入口维度：`proxy`=CLI 代理链路，`ext`=浏览器扩展链路。
   * **老数据/导入事件该列为空，读取时按 `proxy` 解读**（不要渲染成"—"）。
   */
  ingress?: 'proxy' | 'ext'
  reason?: string
  /**
   * 失败归因的责任方（CANCEL / ERR）：client / dns / proxy / engine / upstream。
   * 取值与判定见 engine/transparent.py 的 `_FAILURE_OWNERS` 与 `_flow_failure_owner`。
   * 列表的状态列靠它把「客户端断开 / 域名解析失败 / 出口代理失败 / 上游错误」分开显示 ——
   * 没有它就只能看到一个「—」。
   */
  failure_owner?: string
  /** 异常类名（ERR）：如 ReadTimeout / ConnectionResetError，便于按类型聚合。 */
  error_type?: string
  msg?: string
  seq: number
}

export interface LogsResponse {
  events: ShieldEvent[]
  tail: string[]
  retention_days: number
  store: string
  db: string
  sensitive_only: boolean
  total: number
  /** Older engines may not include pagination metadata. */
  has_more?: boolean
  next_since?: number
  /** 游标重置（清空日志/库隔离重建后 id 从 1 重新开始）：丢弃旧游标从 0 重拉 */
  reset?: boolean
  /** 反向游标（§D3.1）：更早处还有符合当前筛选的行 */
  has_older?: boolean
  /** 下一页的 `before_seq`（本页最旧一条的 seq）；未反向翻页时为 0 */
  before_cursor?: number
  /** 当前**实际生效**的日志写入模式（§D1）：summary/detailed/trace */
  log_mode?: LogMode
  /** 限时排障窗口的截止时间戳（秒）；0 表示未开启 */
  trace_until?: number
}

/** 日志写入模式（§D1）：summary=最小记录；detailed=本地详细；trace=限时排障 */
export type LogMode = 'summary' | 'detailed' | 'trace'

/** /api/logs/mode */
export interface LogModeState {
  ok: boolean
  /** 持久模式（summary/detailed） */
  mode: 'summary' | 'detailed'
  /** 实际生效模式（排障窗口内为 trace） */
  effective: LogMode
  trace_active: boolean
  trace_until: number
}

export interface LogDetailResponse {
  ok: boolean
  event?: ShieldEvent
  error?: string
}

// ========== 今日统计（/api/stats/today） ==========
/**
 * 前缀保真度：MASK 事件三个诊断字段的聚合（engine/event_store._prefix_payload）。
 *
 * 回答「上游 Prompt Cache 命中率归零，是我们改了请求字节还是上游自己 miss」——
 * clean_rate 是请求体一个字节都没被改动的比例（分母 masks），reuse_rate 是
 * **在改写过的请求里**沿用复用表旧 token 的比例（分母 rewritten —— 零改写透传的
 * 请求没签发票据，算进来只会稀释），avg_first_diff 是回写后与客户端原始字节首个
 * 差异位置的平均值。
 */
export interface PrefixStats {
  /** 区间内 MASK 事件数（分母） */
  masks: number
  /** 其中回写过请求体的次数 */
  rewritten: number
  /** body_rewritten=false 的次数（零改写透传） */
  clean: number
  /** 零改写透传占比（0~1） */
  clean_rate: number
  /** 命中占位符沿用复用表旧 token 的次数 */
  suffix_reused: number
  /** 占位符复用占比（0~1，分母是 rewritten）；区间内无回写请求时为 null */
  reuse_rate: number | null
  /** 首个差异字节均值；样本全被上限挡掉时为 null */
  avg_first_diff: number | null
  /** 计入 avg_first_diff 的样本数（0 表示均值不可用） */
  diff_samples: number
}

export interface TodayStats {
  requests: number
  alerts: number
  /**
   * 真阻断数（`decision=blocked`：请求被拦下、没发出去）与仅记录数
   * （`decision=flagged`：出口复检抓到残留但按「用户第一准则」照常放行）。
   * **不能拿 `by_type.BLOCK.events` 当阻断数**：它把两者混在一起，实测虚高一个
   * 数量级。旧后端可能不返回这两个字段，渲染时回退到原口径。
   */
  blocked?: number
  flagged?: number
  /** MASK 事件数（真实字段 mask_events） */
  mask_events: number
  /** 脱敏词项总数（真实字段 masked_items） */
  masked_items: number
  restored: number
  restore_ok: number
  restore_failed: number
  /**
   * 按 `restore_status` 分组的事件数。除 `restored` / `unresolved` / `no_*` 外，
   * 还含 `foreign`：响应里出现了本机从未签发过的占位符形态字符串（外来 token /
   * 文档示例 / 模型自造）。`foreign` **不计入 `restore_failed` 与 `alerts`**——
   * 本机无论如何都还原不了它们，算成还原失败会让指标长期虚高。
   *
   * 另含 `upstream_failed`（上游返回 4xx/5xx）：此时模型根本没给出回复，
   * 既不是「模型没提占位符」也不是「引擎没干活」，因此同样**不计入告警**，
   * 也不进 `restore_failed`。它把这类事件从 `not_mentioned` 里摘出来，
   * 否则上游故障会持续污染「模型是否复述占位符」的归因指标。
   */
  restore_by_status?: Record<string, number>
  tokens: { prompt: number; completion: number }
  /**
   * 前缀保真度。**null = 本区间没有 MASK 事件样本**（空库 / 老库升级当天），
   * 与「有样本但零改写率为 0」是两回事，渲染时必须分开。
   */
  prefix?: PrefixStats | null
  by_label: Record<string, number>
  top_words: { label: string; word: string; count: number }[]
  /**
   * 词表**按入口分组**的同一份数据（key: `proxy` / `ext`）。分组同屏而非过滤：
   * 浏览器扩展链路的量级远大于 CLI，混算会把邮箱/电话这类高频词刷上榜，
   * 压掉用户真正关心的业务密钥词；分组后各组各取 Top N，两组都可见。
   */
  words_by_ingress?: Record<string, IngressWordGroup>
  [key: string]: unknown
}

/** 单个入口（proxy=CLI 代理链路 / ext=浏览器扩展链路）的词表视图。 */
export interface IngressWordGroup {
  by_label: Record<string, number>
  by_label_words: Record<string, { word: string; count: number }[]>
  top_words: { label: string; word: string; count: number }[]
  /** 该入口下的命中总数（组头计数；与 top_words 的 Top N 截断无关） */
  label_total: number
}

// ========== 配置（/api/config） ==========
export interface MaskRule {
  label: string
  pattern?: string
  enabled?: boolean
  type?: string
  [key: string]: unknown
}

export interface ShieldConfig {
  upstreams: UpstreamConfig[]
  fail_closed: boolean
  filter_enabled: boolean
  response_scan: boolean
  /** 控制面 Origin 校验开关（默认 true）。反代/CDN 回源 Origin 不匹配致面板 403 时可关 */
  origin_check?: boolean
  /**
   * 局域网访问（默认 false）。开启后面板与代理端口绑 0.0.0.0，同一局域网的
   * 其它设备可访问；**需重启引擎生效**。容器/无头部署请用 MASKIT_PANEL_HOST。
   */
  lan_access?: boolean
  /** 敏感词统计是否记录明文（默认 true）。关闭后 daily_words 只存打码形态 */
  record_plaintext_words: boolean
  stream_response: boolean
  stream_exclude_hosts: string[]
  stop_mode: 'error' | 'passthrough' | 'block'
  egress_proxy: EgressProxy
  capture_mode: 'reverse' | 'explicit' | 'local'
  model_prices?: Record<string, { input: number; output: number }>
  price_sync_enabled?: boolean
  price_sync_url?: string
  /** 更新检查源（留空 = 内置源：GitHub 静态 latest.json → GitHub API）。
   *  国内/内网服务器连不上 GitHub 时填镜像或自建中转。 */
  update_check_url?: string
  /** 更新检查纳入预发布（Beta）版本，默认 false。与代理启停无关 */
  update_include_beta?: boolean
  autostart: boolean
  auto_start_proxy: boolean
  /** 托盘闲置释放界面（桌面壳）：窗口隐藏满 N 分钟后销毁 WebView2 释放内存，唤起时自动重建 */
  ui_idle_release?: boolean
  /** 托盘闲置释放界面的等待分钟数（1~120，默认 10） */
  ui_idle_release_minutes?: number
  /** OCR 模型空闲自动释放秒数（默认 600=10分钟，0=常驻不释放；下次图片识别自动重载） */
  ocr_idle_release_s?: number
  /** NER 语义模型空闲自动释放秒数（默认 300=5分钟，0=常驻不释放；下次识别自动重载） */
  ner_idle_release_s?: number
  start_minimized: boolean
  debug: boolean
  log_retention_days?: number
  session_ttl?: number
  /** 本地语义识别（NER）总开关；默认关闭，避免概率模型干扰确定性规则 */
  ner_enabled?: boolean
  /** 语义识别后端：builtin=内置中文模型，astrlink=中英混排/代码/凭据模型 */
  ner_backend?: 'builtin' | 'astrlink'
  /** 语义识别未完整执行时是否阻断出网；默认关闭 */
  ner_require_complete?: boolean
  /**
   * 单请求语义识别预算上限（秒，P0-a）。
   * 环境变量 MASKIT_NER_REQ_BUDGET_S 存在时硬盘覆盖本项（界面会提示）。
   */
  ner_req_budget_s?: number
  /**
   * 自定义姓名字段标签词（U5）。命中的标签会让其后 12 字内的短名免于误报降噪。
   * 留空 = 只用内置词表；每项 ≤12 字、最多 200 项（引擎侧同口径过滤）。
   */
  ner_context_words?: string[]
  diagnostic_unmatched?: boolean
  http2?: boolean
  /** 浏览器扩展链路总开关（默认关）。关闭时三个 /api/ext/* 端点 403 `ext_bridge_disabled` */
  ext_bridge_enabled?: boolean
  /**
   * 扩展访问令牌。**面板只回显，不进任何日志/导出/诊断包**。
   * 轮换即扩展失效（403 invalid_token → 直通、未脱敏）直到用户在扩展设置里更新。
   */
  ext_token?: string
  /** 引擎不可达时扩展侧是否阻断（默认关=直通）。**只管 (B) 类**，(A) 类无开关 */
  ext_block_when_engine_down?: boolean
  /** 扩展链路是否写入本地事件库与统计（默认 true）。只管落库，不管脱敏 */
  ext_record_events?: boolean
  /** 扩展链路是否自动将老版 Office (.doc / .xls) 在内存转码为 .docx / .xlsx 脱敏发送（默认 true） */
  ext_convert_legacy_office?: boolean
  /**
   * 图片 / Office 内嵌图片 / PDF 的本机 OCR 脱敏（默认关）。
   * 代理链路与扩展链路共用这一个开关；开启后扫不了的内容**不放行**：
   * 代理链路与独立图片回 503 blocking，文档内嵌图换占位图或整份阻断。
   */
  multimodal_vision?: boolean
  /**
   * 图片扫描失败时的降级方式（2026-12-15）：
   * - `tile`（默认）：长图逐片扫，坏的片只涂那一条带，其余照常打码；
   * - `whole`：任一失败就整图涂灰（旧行为）；
   * - `placeholder`：任一失败就换成"图片已省略"说明图；
   * - `block`：任一失败就 503（最安全、最不可用，回退用）。
   */
  vision_cover_mode?: 'tile' | 'whole' | 'placeholder' | 'block'
  /** 单片硬超时（秒），默认 15；一片最多等这么久，超了只把这一片涂掉。 */
  vision_tile_timeout_s?: number
  /**
   * 本机 OCR 服务地址（空 = 内置 `http://127.0.0.1:8082/v1/chat/completions`）。
   * 环境变量 `MASKIT_OCR_ENDPOINT` 优先；**只接受环回地址**（非环回会禁用该能力）。
   */
  ocr_endpoint?: string
  /**
   * 是否允许 OCR 端点指向**非环回**地址（默认 `false`）。
   * 打开后：未脱敏的**原图**会被送到该主机。只应在自建网关/本机独显服务时开启。
   */
  ocr_allow_remote?: boolean
  target_domains?: string[]
  api_paths?: string[]
  wizard_done?: boolean
  data_root?: string
  db_size_mib?: number
  sensitive?: Record<string, string[]>
  sensitive_disabled?: string[]
  sensitive_word_disabled?: Record<string, string[]>
  /**
   * 被用户显式标记为「凭据类」的自定义分类名（如「密钥」）。
   * 引擎按它决定原文是否允许落库：命中的分类恒只存打码 preview + 摘要。
   */
  credential_categories?: string[]
  /** 整词匹配开关：开启后该词两侧加边界。 */
  sensitive_word_whole?: string[]
  builtin_rules?: Record<string, boolean>
  secret_prefixes?: string[]
  audit?: Record<string, unknown>
  subscription_proxy?: SubscriptionProxyConfig
  _meta?: {
    builtin_rule_meta: Record<string, unknown>
    transport_capabilities?: TransportCapabilities
    warnings?: string[]
    version: string
  }
  [key: string]: unknown
}

// ========== 审计（/api/audit/*，与 panel.py/event_store.py 真实结构对齐） ==========
export type AuditSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export interface AuditEvent {
  seq: number
  /** epoch 秒 */
  ts: number
  sid?: string
  host?: string
  method?: string
  path?: string
  signal_type: string
  severity: AuditSeverity
  evidence?: string
  probe_id?: string
  request_hash?: string
  response_hash?: string
  /** A-1：本条审计的耗时 / 扫描字节 / 是否被预算截断（老数据为 null） */
  audit_ms?: number | null
  audit_scan_bytes?: number | null
  audit_scan_truncated?: boolean | null
  [key: string]: unknown
}

export interface AuditEventsResponse {
  events: AuditEvent[]
  count: number
}

export interface AuditJob {
  running: boolean
  started_at?: number
  done?: number
  total?: number
  phase?: string
  error?: string
  result?: unknown
  [key: string]: unknown
}
