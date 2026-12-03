# 校园课堂出站审计

学校网络值班人员可以按校区和学段审核课堂服务的出站连接。受信网关提交已经发生的 DNS 响应和 TLS 握手记录，服务根据该连接发生时已生效的策略进行判定。值班人员可核对覆盖情况、处置告警，并为终态判定签发可独立验签和重算的证据包。

仓库中的校区、站点、域名、地址和观测均为本地合成数据。服务只接收网关提交的结构化事实。网关负责采集、执行证书链验证并保护其访问凭据。判定属于审计记录，不直接拦截网络流量。

## 启动

使用 Node.js 22.23.4 和 npm 10.9.9。SQLite 来自 `node:sqlite`，应用没有第三方包。服务只监听 `127.0.0.1`。配置由校区和访问主体列表组成，参见 `fixtures/campus.json`。每个主体的独立随机令牌通过配置指定的环境变量注入。令牌使用 24 至 160 个字母、数字或 `._~-` 字符。HTTP 使用 `Authorization: Bearer <令牌>`。

```sh
npm start -- --config fixtures/campus.json --db var/campus.sqlite --port 8080
npm test
npm run build
npm run acceptance
```

签发服务可通过 `--signing-key` 加载独立配置的 Ed25519 PEM 私钥。离线复核员通过可信渠道独立获得相应公钥，再执行 `node custody/verify.js --package <证据包文件> --public-key <公钥文件>`。复核会校验清单、签名和判定所用证据，并按证据中的历史条件重算。签名证明导出方的声明，原始观测质量取决于网关。账本和签发材料含网络取证信息，应放在受控目录。

`npm run acceptance` 启动真实服务进程，经 HTTP 办理策略审批、提交 TLS 和 DNS、导出并用独立命令复核判定，重启后再次查询账本。

## 校区 API

业务接口均以 `/sites/{site}` 为前缀。写入采用 UTF-8 JSON。读取失败返回错误代码及中文说明。时间为 UTC Unix 毫秒，窗口采用左闭右开。

| 路径 | 操作 |
| --- | --- |
| `GET /health` | 完整路径，无需校区前缀。检查账本可读性。 |
| `GET /policies`、`GET /policies/{id}`、`GET /effective-policy` | 查看版本及当前策略。 |
| `POST /policies` | 操作员提交 `id, base, description, routes`。首版 `base` 为 `null`。 |
| `POST /policies/{id}/assessments` | 操作员提交 `id, from, until`，可选 `cohort`。生成区间中的实际结果和两套策略对照。 |
| `GET /policies/{id}/assessments`、`GET /policies/{id}/assessments/{assessment}` | 查阅影响记录和原始抽样摘要。 |
| `POST /policies/{id}/approvals` | 网络和隐私角色各自提交 `assessmentId, comment`。 |
| `POST /policies/{id}/activate` | 操作员提交 `expectedBase`。只有引用同一最新影响记录的两份审批均有效时才能切换。 |
| `POST /suspensions`、`GET /suspensions` | 按当前规则 `routeId` 暂停服务域名，创建时提交 `id, routeId, durationMs, reason`。 |
| `POST /suspensions/{id}/cancel` | 值班角色或操作员提交 `reason`，提前结束暂停。 |
| `POST /observations`、`GET /observations/{id}` | 网关上报或读取自己的证据。 |
| `POST /observation-batches`、`GET /observation-batches/{id}` | 原子提交 `id, expectedHighest, records`。校验失败整批退回，通过后可按原标识查询收据。 |
| `GET /observation-stream` | 网关读取最高序号、可接收区间、缺口与待核数。 |
| `POST /observation-checkpoints` | 网关提交 `id, fromSequence, throughSequence, from, until` 声明完整账段。序号范围含两端。 |
| `GET /observation-checkpoints`、`GET /observation-checkpoints/{id}` | 网关查询自己的覆盖申报，列表支持 `after, limit`。 |
| `GET /gateways/{gateway}/observations/{id}`、`GET /gateways/{gateway}/checkpoints/{id}` | 校区内授权人员读取网关上报和覆盖。 |
| `GET /decisions`、`GET /gateways/{gateway}/decisions/{id}` | 查看判定。列表可按 `cohort, status, gateway` 筛选。 |
| `GET /coverage?from=…&until=…` | 按网关分别查已申报覆盖时间及分学段的观测、终态和缺证数。 |
| `POST /settlements` | 值班员可主动处理到期的待核连接，接受空对象或 `limit`。服务进程也会定期结算。 |
| `GET /cases`、`GET /cases/{id}`、`GET /cases/{id}/remediation` | 查看告警案件、历史、涉及网关和可用复查证据。 |
| `POST /cases/{id}/dispositions` | 提交 `action, version, note`。先用 `acknowledge` 接手，再以 `resolve` 结案。高风险案件结案提供 `proof` 条目 `{gatewayId, evidenceId}`。 |
| `POST /gateways/{gateway}/decisions/{id}/exports`、`GET /exports/{id}` | 操作员或值班员用 `id, purpose` 为终态签发或领取已保存证据包。 |
| `GET /audit` | 按提交序号查询校区写入记录，从响应的 `next` 继续传 `after`。 |
| `POST /trials` | 操作员提交 `id, policyId, scope, control?, requirements?` 办理 TLS 新策略试行；`scope` 与 `control` 均为 `{gateways, cohorts, hosts}` 三维范围。 |
| `GET /trials`、`GET /trials/{id}` | 列出现行试行及状态；详情含范围、对照、要求、两方签署、扩大与核对记录。`/pilots`、`/rollouts` 为同义路径前缀。 |
| `POST /trials/{id}/requirements` | 网络或隐私审批员设置共同确认的覆盖与可比较性要求；要求变更会使既有签署失效。 |
| `POST /trials/{id}/approvals` | 网络和隐私角色各自提交 `comment`（可带 `requirements`）；两方确认同一要求摘要后试行变为 `approved`。 |
| `POST /trials/{id}/start`、`POST /trials/{id}/abort` | 操作员在两方审批齐备后开始试行，或提交 `reason` 中止。`/stop` 为中止别名。 |
| `POST /trials/{id}/reviews` | 操作员提交 `id, from, until` 及可选 `target, control, requirements`，生成同一时期试行/对照的覆盖与可比较性核对记录；`/comparisons`、`/checks`、`/evaluations`、`/assessments` 为别名。 |
| `GET /trials/{id}/reviews`、`GET /trials/{id}/reviews/{review}` | 查阅核对记录：逐 `(学段,域名)` 配对的检查项、可用/待核/未定计数、覆盖比例、组别变化分段和仍可判断的依据。 |
| `GET /trials/{id}/basis?from=…&until=…` | 只读依据地图：列出每个申报单元在窗口内的覆盖、观测、可用分段，以及尚未被扩大授予覆盖的范围。 |
| `POST /trials/{id}/expansions` | 操作员提交 `id, scope, reviewId` 申请按核对记录扩大；范围必须与核对目标逐维一致且核对已满足。 |
| `GET /trials/{id}/expansions`、`GET /trials/{id}/expansions/{expansion}` | 列出试行下的扩大，或查阅单次扩大的审批、所依据核对与影响范围。 |
| `GET /expansions`、`GET /expansions/{id}` | 跨试行查阅扩大；详情含 `review` 摘要与 `reviewDetail`，供值班查清扩大为何获准、影响哪些课堂。 |
| `POST /expansions/{id}/approvals` | 网络和隐私角色各自提交 `comment, reviewId`；必须引用扩大申请对应的同一份核对记录。嵌套路径 `POST /trials/{id}/expansions/{expansion}/approvals` 同义。 |
| `POST /expansions/{id}/apply` | 操作员在两方扩大审批齐备且试行仍进行时办理生效；`/activate` 及嵌套 `/trials/{id}/expansions/{expansion}/apply` 同义。 |
| `GET /decisions?trial={id}&regime=trial\|regular` | 按试行标识或适用规则组筛选判定；每条判定带 `ruleRegime`、`trialId`、`grantId`、`arm`。 |

判定、案件和案件历史列表使用 `after` 和 `limit`，默认 50 条。列表分页按原登记顺序，筛选使用当前可见状态。每次查询是一次新读取。证据包和策略影响记录是可重复读取的固定记录。授权角色包括操作员、网络审批员、隐私审批员、值班员、只读观察员和网关。网关身份只绑定一个校区和一个网关标识，人工角色的可读写校区由配置限定。

## 证据与判定

- 每条观测包含 `id, kind, sequence, observedAt, cohort`。学段为 `primary`、`middle` 或 `secondary`。DNS 使用 `name, aliases, addresses, ttl`，其中别名链按顺序提供 `{name, ttl}`。TLS 提供 `dnsId, requestedHost, peerAddress, sni, san, fingerprint, notBefore, notAfter, peerVerified, protocol`。示例代码见 `tests/support.js`。
- 每条策略规则提供 `id, host, cohorts, aliasSuffixes, ranges, maxAgeSeconds, minProtocol, pins`。同一学段和精确请求域名只有一条规则，`ranges` 为 IPv4 或 IPv6 CIDR，`pins` 使用 SHA-256 证书指纹。DNS 名称与子域边界、连接地址、证书名称、信任链和事件时点证书有效期分别校验。TTL 与策略期限一并决定 DNS 证据有效期。
- 网关按证据标识和序号保持幂等。首末序号差少于 1024 的新证据可乱序到达，进入账本的新观测须在收件前 24 小时内。批次包含 1 至 32 条观测。批次收据保留提交瞬间的处置结果。
- 有明确策略或 TLS 不合规事实的连接可以立即拒绝。其他连接缺 DNS 时等待 30 秒，补证到达的账本时间须早于截止点。到期的未定连接成为 `indeterminate`，后补证据仍可保存和用于覆盖核对。应用用单调账本时钟排序审批、切换及收件，从而稳定区分同毫秒写入。
- 完整申报表示申报区段的网关序号已齐。没有连接观测的学段标成 `unobserved`。不足或过时的申报和连接待核各自影响不同的报表字段。
- 案件按历史策略、学段、域名和同类原因归并。处置带案件版本，新的异常观测会推进版本。已经结案的案件收到同类异常后重新开启。高风险案件要求本轮所有受影响网关在当前策略下提交晚于接手和最近异常判定的合规复查，且结案时服务不可处于紧急暂停期。
- SQLite 以事务保存事实批次，证据、判定、案件和报告的状态随批次一起生效。重启重放时校验批次序号及摘要链。当前运行方式为单机本地账本，查询投影由已提交批次在内存中重建。

## TLS 新策略试行与扩大

提高 TLS 最低版本的新策略先作为普通策略草稿（`POST /policies`，基线为当前激活版本）存在，但**不激活到全部网关**。操作员为它办理一次独立的试行审批，试行与扩大都复用既有账本、审批、审计和证据签发流程，不借用策略全量激活或另一范围的批准。

- **范围即三维集合**：试行记录的 `scope` 是获准适用新策略的 `{gateways, cohorts, hosts}` 笛卡尔单元；`control` 是仍按当时常规生效策略办理的对照单元。审批响应和审计明确列出网关、学段、域名。不在任何生效试行/扩大授予内的课堂，一律按 `policyAt(observedAt)` 的常规版本判定。
- **共同确认的要求**：审批员通过 `POST /trials/{id}/requirements` 设置 `minCoverageRatio`（窗口内完整申报覆盖时间占比）、`minUsablePerCell`（每 `(学段,域名)` 配对每臂最少终态连接）、`maxUnresolvedRatio`（待核+未定占比上限）、`requirePairedCohortHost`（必须同学段同域名配对）、`requireStableGroup`（窗口内组别不得变化）。两方审批必须针对同一要求摘要；要求一旦变更，旧签署失效并需重新独立审批。试行开始后要求锁定。
- **同期核对**：`POST /trials/{id}/reviews` 用一个左闭右开窗口同时核对试行臂与对照臂。引擎按网关申报计算覆盖毫秒（完整/不完整/不可补/未申报），按判定状态统计可用（`allowed`/`denied`）、`pending`、`indeterminate`，并把窗口在试行开始、中止和每次扩大生效处切段。每个 `(cohort,host)` 配对独立给出检查项与 `eligible`；任一目标配对不满足则 `satisfied=false`，`blockers` 给出如 `coverage`、`control_observations`、`unresolved_ratio`、`paired_cohort_host`、`stable_group` 的原因。`usableBasis` 与 `remainingBasis` 列明即使整体不足仍可用于判断的稳定分段，以及尚未扩大范围（含被扩大消耗的共享对照单元的历史段）还能依据什么。核对记录是固定快照（含 `samplesDigest`），可重复读取。
- **按范围先办扩大**：扩大申请的 `scope` 必须与所引用核对记录的 `target` 逐维摘要一致，且该记录 `satisfied`；因此中学段的证据不能替代小学段，另一网关/域名的证据不能借用。扩大自身需要网络和隐私两方针对同一 `reviewId` 独立审批，再由操作员 `apply` 生效。已满足条件的子范围可单独先办。
- **共享网关与重叠**：同一网关可同时承载两个学段的对照；某次扩大只翻转其声明的单元（如该网关的 `middle`）。扩大生效后，该单元 `observedAt >= appliedAt` 的连接按新规判定并记录 `grantId=扩大标识`；扩大前的对照判定与核对快照保持不变，不会被回写或继续计入旧规对照。另一学段在同一网关上的对照单元不受影响，下一次核对按配对独立判断。
- **事件时点归属与晚到证据**：每条判定在生成时按 `observedAt` 解析规则组，记录 `ruleRegime`（`trial`/`regular`）、`trialId`、`grantId` 和 `arm`（`treatment`/`control`/`unspecified`）。试行中止或扩大之后才抵达的 DNS 补证或 TLS 上报，只要仍在既有 24 小时收件新鲜度和 30 秒补证时限内，就按连接发生时所在组的规则办完；待核连接在补证到达或自动结算时同样以事发时点重算归属。中止后新连接回到当时获准的常规政策；`POST /suspensions` 的紧急暂停仍按域名和事件时点优先于任何规则组。
- **审计与离线核验**：试行创建、要求变更、两方签署、开始、中止、核对生成、扩大申请/签署/生效均进入 `/audit`。`GET /expansions/{id}` 与 `GET /trials/{id}` 可追到扩大所依据的核对、检查结果、审批人和影响课堂。证据包文档新增 `ruleBasis`；试行判定的 `policy` 快照以试行或扩大的两方签署作为审批证据、以开始或扩大生效时间作为生效时间，`custody/verify.js` 按包内历史条件重算并校验判定中的规则组字段，结论输出包含 `ruleRegime` 与 `trialId`。

