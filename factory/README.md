# 规则文件开发说明

这里是规则文件的生成车间，欢迎访问。


## 规则模板

`template/` 目录下为规则模板，`build_confs.py` 脚本运行时会按照模板生成规则文件。

每个规则对应一个模板，不过 `sr_head.txt` 和 `sr_foot.txt` 是例外，这两个文件是所有模板的公共的头部和尾部。


## 手工配置的文件

列表条目语法：`example.com` → `DOMAIN-SUFFIX`；`FULL:www.example.com` → `DOMAIN`；`KEYWORD:google` → `DOMAIN-KEYWORD`。无点条目（如 `apple`、`google`）视为顶级域，按 `DOMAIN-SUFFIX` 处理，不会再生成会吞掉 `apple.com` 的关键词规则。

规则优先级：`manual_reject` / 广告 → `manual_direct` → `manual_proxy` → gfwlist / top500。`audit_sr.py` 会模拟 Shadowrocket 首条命中，若 `manual_direct` 中的域名被非直连规则抢先匹配，构建失败——远程 `ad.rule-set` 的 REJECT 同样在检查范围内（Cats-Team 收录了某 manual_direct 域名时须做出取舍：确属误报加入 `resultant/ad_ignore.list`，否则从 `manual_direct` 移除）。`manual_proxy` 有对应检查，但只查被**非 REJECT** 规则（DIRECT/PROXY 等）抢先的情况——广告/`manual_reject` 的 REJECT 排在 manual_proxy 之前属设计（`manual_proxy` 里本就收录了不少广告域，在 sr_cnip 等无广告配置中仍走 PROXY）。

**manual_direct.txt**

列表，手动编写。记录走直连的域名或 IP。

**manual_proxy.txt**

列表，手动编写。记录走代理的域名或 IP。

**manual_reject.txt**

列表，手动编写。记录需要屏蔽的域名或 IP。

**manual_gfwlist_excludes.txt**

列表，手动编写。记录 gfwlist 误杀的域名或 IP。

**manual_gfwlist.txt**

GFWList 不能无损转换为 SR 规则，所以这里是对 GFWList 的补充。


## 代码及自动生成的文件

**resultant/top500_direct.list**

域名列表，静态备份（2022-05）。原由 `top500.py` 自动生成，因排名数据源失效已不再更新。

**resultant/top500_proxy.list**

域名列表，静态备份（2022-05）。原由 `top500.py` 自动生成，因排名数据源失效已不再更新。

**top500 排名脚本已移除**

`top500.py`（站长之家榜单源失效）与 `top500_manual.py`（moz 榜单需账号）已删除，需要时从 git 历史取回。构建直接使用 `resultant/top500_*.list` 静态文件。

-----------------------------------

**resultant/ad.rule-set**

广告规则集，由 `ad.py` 从 Cats-Team dns.txt 生成；每行含规则类型，conf 通过 `RULE-SET` 引用。文末追加 blackmatrix7 `BlockHttpDNS` 中 Cats-Team 尚未覆盖的 IP / 域名（主要是按 IP 直连的 HTTPDNS）。拉取失败时回退 `template/block_httpdns.list`。

**resultant/cats_team_rewrite.list → AdBlock.module**

`ad_cats_team.py` 从 Cats-Team `adblock.txt`（国际 ABP 列表）转成 URL Rewrite，按**规则形态 + 是否与 DNS 级重复**过滤，不按 MITM 覆盖一刀切（早先「不在 MITM 名单就永不命中」的判断是错的）：

- **仅主机名**规则（`^https?://host`）不需要解密——Shadowrocket 从 SNI/CONNECT 即可取得主机名并 reject，不在 MITM 名单也照样命中；只有当该域名已被 `ad.rule-set` 的 REJECT 拦住时才属重复，丢弃。
- **含路径**规则拿不到路径就无法命中，因此只保留主机在 `[MITM]` 名单内的。

实测 8.45 万条转换结果中约 7.47 万为仅主机名（其中约 7.39 万与 `ad.rule-set` 重复）、0.98 万含路径且不在 MITM 名单（不可命中），过滤后约 840 条，`AdBlock.module` 约 95KB。

App 级精确规则仍以 `template/adblock_rewrite_static.txt`（人工维护，按 App + 路径精确匹配）为主，自动部分的价值在于补上 `ad.rule-set` 未收录的广告域名——只用本模块而不加载 `ad.rule-set` 时，被判定为「重复」而丢弃的那些域名将失去拦截，此时应保留全量。可莉 `blockAds` 里当前 MITM 已覆盖的 Map Local / Body Rewrite 分别放在 `template/adblock_map_local.txt` 与 `template/adblock_body_rewrite.txt`，由 `ad_module.py` 写入 `AdBlock.module`。新增 App 支持时改这些模板，不要指望自动拉取的那部分。

**MITM 必须与规则同步**：`template/adblock_mitm_hosts.txt` 里的 hostname 决定哪些域名能被解密。曾发现 52 个域名有精确规则但不在 MITM 名单（贴吧 `c.tieba.baidu.com`、爱奇艺 `iface.iqiyi.com`、腾讯视频 `vv.video.qq.com`、美团 `wmapi.meituan.com` 等），这些规则全部空转。补齐后静态模板生效数从 166 提到 217（83%）。

加规则前先确认目标域名已在 MITM 名单里，否则规则永远不会命中。例外：`*.apple.com` / `*.icloud.com` 绝不能加 MITM（iOS 证书策略严格），相关规则只能删除。

银行 / 支付域名写在 `template/mitm_exclude_hosts.txt`，构建时以 `-domain,-*.domain` 插到各模块 `[MITM] hostname` 列表前面（Shadowrocket 2.2.76 起排除项需靠前）。雪球 / 富途 / 国泰君安 / WPS 仍由 AdBlock 解密去广告，不进排除名单。

**ad.py**

脚本，从 [Cats-Team AdRules dns.txt](https://github.com/Cats-Team/AdRules/blob/main/dns.txt) 按 **AdGuard DNS 语法** 构建：

| dns.txt | 含义 | 输出 |
|---------|------|------|
| `\|\|domain^` | 域及全部子域 | `ad.rule-set` → `DOMAIN-SUFFIX,domain,REJECT` |
| `\|\|.domain^` | 仅子域（不含根域） | `ad_host` → `*.domain` |
| `127.0.0.1 domain` | 仅精确域（不含子域） | `ad.rule-set` → `DOMAIN,domain,REJECT` |
| `@@...` | 解除对应拦截 | 按文件顺序从集合中移除 |
| `/regex/` | 正则 | 简单 `/^kw\./` → `DOMAIN-KEYWORD` |
| `!` / `#` | 注释 | 跳过 |

此外并入 [Cats-Team AdRules adblock.txt](https://github.com/Cats-Team/AdRules/blob/main/adblock.txt)（ABP 内容规则）：只取**不带 `$选项` 的纯 `||domain^`** 规则（约 7.4 万条）做 DOMAIN-SUFFIX，补 dns.txt 未及之处；带 `$选项`（`third-party`/`script`/`domain=` 等）的有作用域语义，全局化会误伤，一律不取。例外只认不带选项的 `@@||host^`（约 30 条）——带 `$domain=` 的例外只对特定站点放行，不能全局解封。注意 DOMAIN-SUFFIX 格式无法从父后缀中抠出子域：若例外主机被父域后缀盖住（如 `2o7.net` 下的 `alllaw.112.2o7.net`）则仍被拦。

构建后由 `audit_ad_dns.py` 校验 dns.txt 映射（含 adblock 并入结果），由 `audit_sr.py` 校验 Shadowrocket 合规（RULE-SET、pre-matching、MITM %APPEND% 等）。

-----------------------------------

**resultant/gfw.list**

域名列表，由 `gfwlist.py` 自动生成。包含需要走代理的网站：先合并 Loyalsoldier `gfw.txt` 与 `proxy-list.txt`，再剔除 `proxy-list` 误收入、实际可直连的国内域名（对照 [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) 与 `.cn`）。`gfw.txt` 里真正被墙的域名仍保留代理，例如 `google.cn`。拉取 china-list 失败时回退 `template/china_direct.list`。

**resultant/gfw.rule-set**

由 `build_confs.py` 从 `gfw.list` + `manual_gfwlist.txt` 生成的远程规则集（`DOMAIN-SUFFIX` / `DOMAIN` / `DOMAIN-KEYWORD`，策略 `PROXY`）。banlist 系列 conf 不再内联 2.6 万行 gfw 规则，只写一行 `RULE-SET,<release>/factory/resultant/gfw.rule-set,PROXY`（与 `ad.rule-set` 同一模式）；`release.yml` 会把它一并发布到 release 分支与 GitHub Release 附件。`audit_sr` 校验该规则集存在、类型合法且策略为 `PROXY`。

**resultant/gfw_unhandle.log**

运行日志，由 `gfwlist.py` 自动生成。GFWList 不能无损转换为 SR 规则，这里记录着未能转换的 GFWList 规则。

每当该文件发生变化，需要对应修改 `manual_gfwlist.txt` 文件。

**gfwlist.py**

脚本。解译最新版本的 GFW / proxy 域名列表，并去掉国内可直连、却被标成代理的条目。

-----------------------------------

## 关于「策略数量不变」

广告域名（`ad.rule-set`，约二十三万行）与 gfw 列表（`gfw.rule-set`，约 2.6 万行）都改为远程 `RULE-SET` 后：

- 小火箭配置详情里的「策略」数主要统计 **conf 内联规则**（现在只剩几百到一千条），`RULE-SET` 通常只计 1 条
- 每日广告增量写在 `factory/resultant/ad.rule-set`，**不会**让 conf 策略数跟着涨；gfw 同理走 `gfw.rule-set`
- 看是否更新：打开 conf 头部注释 `# build … | ad.rule-set=… | gfw=…`，或对比 `build_summary.txt`

定时构建实测（2026-06-14 → 12-17，168 次 schedule）：

- **漏跑 22%**（应 215 次，实到 168）；排除 10-15→11-13 黑屏后仍缺 9%
- **整点 cron 延迟严重**：`0 0`/`0 12` 的中位延迟 6.2 小时、最长 11.7 小时，只有 9% 在 1 小时内跑
- **2026-10-15 → 11-13 连续 30 天完全停用**：`closeIssues.yml` 那条独立 cron 也在同一窗口断掉，是仓库级 schedule 停用，不是某个 workflow 写错

对应措施：

| 措施 | 位置 | 作用 |
|------|------|------|
| cron 改 `17 0` / `17 12` | `main.yml` | 避开整点高峰，降低排队延迟 |
| `watchdog.yml` 每 6 小时巡检 | `.github/workflows/watchdog.yml` | 读 `last_build_utc.txt`，超 14h 就 `workflow_dispatch` 补跑 |
| `concurrency.group: build` 固定分组 | `main.yml` | schedule 的 `github.ref` 是 `release`、push 是 `build`，不固定会两组并行抢推 |
| `dispatch-release` 用 `!= 'push'` | `main.yml` | watchdog 派发的构建同样需要同步 release |

`watchdog.yml` 在仓库长期无活动、schedule 被停用时也会一起停——那种情况仍需人工 push 或到 Actions 页 Enable。

**Release 同步**：`release.yml` 把 Build 产物拷到 `release`。触发有两条路：

- 人工推 `build` → Build 的 `push` run 成功 → `workflow_run` 正常唤醒 Release
- 定时 / watchdog 派发的 Build → 完成后由 `main.yml` 的 `dispatch-release` 作业显式 `workflow_dispatch`

定时那条不能只靠 `workflow_run`：调度器以 `github-actions[bot]` 身份触发上游 run，这种 run 完成后不会派发 `workflow_run`（防递归门禁）。实测 2026-06→12 的 168 次定时构建，0 次唤醒 Release，订阅源因此停在旧数据。另外不要对 `workflow_run` 写 `branches: [build]`——定时 Build 的 `head_branch` 是 `release`，会再过滤掉一批。

**改 `release.yml` 或删 `resultant/` 产物时的三个坑**（2026-12-26 实际踩到）：

- **新 yml 有一轮滞后**：`workflow_run` 执行的是 **release 分支上那份** `release.yml`，而 release 分支的 yml 由上一轮 Release 成功后的 `cp -r .github` 写入。所以改完 yml 要先让它成功跑通一轮才生效。
- **删产物可能自我锁死**：若 build 分支不再产出某文件、而 release 分支那份旧 yml 仍在 `test -f` / `test -s` 它，Release 会在 `Move files` 失败；失败又早于 `Remove commits`，修正版 yml 永远写不回 release 分支，于是每晚重复失败、订阅静默停更。解锁办法：先提交一个**非空占位**（旧 yml 用的是 `test -s`）让旧版通过一轮，把新 yml 带回 release 分支，随后再删占位、由新版 yml 完成修剪。
- **release 分支只增不减**：它是「拷贝覆盖 + `--orphan` 重建」，不显式 `rm` 的遗留物会永久留在订阅端；同理 `gh release upload --clobber` 只覆盖同名附件，移出清单的旧附件要单独 `gh release delete-asset`。这两条 `release.yml` 里都已处理，加删文件时记得同步。

排查 CI 状态时注意：`workflow_run` 触发的 run，其 `head_sha` 是**默认分支指针**而非 build 分支 commit，按 sha 匹配 Release run 会永远匹配不到，应按时间窗或 `gh run list` 查。本机 `gh` 已登录 `laiyangwuying`，优先用 gh 而不是匿名 API（后者仅 60 次/小时）。

## 模块（module/）启用与每日构建

广告拦截分层：

- **DNS 级**：conf + `ad.rule-set`（不必开 MITM）
- **通用 Rewrite**：`AdBlock.module`（需 HTTPS 解密才改 HTTPS 响应）
- **专用 App/小程序**：下列其余模块（一律需 HTTPS 解密）

### 推荐组合

| 优先级 | 模块 | 说明 |
|--------|------|------|
| 建议开 | `AdBlock.module` | Cats-Team + App 静态 Rewrite/MITM；仅剔除油管/滴滴/小红书冲突项 |
| 按需 | `YouTubeNoAd.sgmodule` | 油管（与 AdBlock 互斥域名，构建已剔除） |
| 按需 | `wechatAdBlock.sgmodule` | 微信小程序（增强；可与 AdBlock 同开） |
| 按需 | `RedBook.srmodule` / `DiDiClean.sgmodule` | 小红书 / 滴滴（与 AdBlock 互斥域名） |
| 二选一 | `adultraplus.module` **或** `appAdBlock.sgmodule` | App 大合集增强，勿彼此双开；可与 AdBlock 同开 |
| 非广告 | `aqc.module` | 爱企查 VIP 脚本，与去广告无关，默认不推荐 |

### 每日构建会不会更新 module？

| 模块 | 每日是否更新内容 | 机制 |
|------|------------------|------|
| `AdBlock.module` | **会** | `ad_module.py` 从 Cats-Team 重建 |
| `YouTubeNoAd` / `DiDiClean` / `RedBook` | **会** | `module_urls.txt` → `fetch_vendor_modules.py` 拉取 iab0x00 |
| `appAdBlock` | **会** | `module_urls.txt` 拉取 zirawell；随后 `sanitize_modules.py` 去掉 12306 `mobile.12306.cn`、改写 `IP-CIDR6`、前置银行/支付 MITM 排除 |
| `wechatAdBlock` / `adultraplus` / `aqc` | **否**（策略正文不重拉） | 仓库内嵌；`sanitize_modules.py` 每次构建剔除易误伤规则；`vendor_scripts.py` 镜像 `.js` |
| `scripts/` 下镜像 JS | **会尝试** | 按模块内 URL 重新下载；失败则保留本地 |

误拦截清洗（`sanitize_modules.py`）：在拉取远端模块之后、脚本镜像之前执行。黑名单含 HTTPDNS/DoH、`wxs.qq.com`、腾讯推送/视频 CDN、safebrowsing/Firebase、过宽 KEYWORD、`mobile.12306.cn`，以及 `doh.pub` / GitHub 的 MITM 主机。重写和脚本匹配里的 `(?>...)` 会改成 `(?:...)`，因为 Shadowrocket 按 JavaScript 正则编译，原子组无法生效。以后改名单只改该脚本，不必手改 `module/` 成品。

### 已剔除的脚本（`DROP_SCRIPT_NAMES`）

对 205 个镜像脚本做过一次全量排查，找出「整段响应置空但条件与广告无关」的三类，已从 `appAdBlock` / `adultraplus` 移除并加入黑名单：

| 脚本 | 拦截条件 | 为什么会误伤 |
|------|----------|--------------|
| `sdb.bc66e01272.js` | 所有 `>100KB` 的 JPEG | 不区分广告图与正常大图，平安口袋银行图片会加载失败 |
| `usmile.b8434c0486.js` | 请求头含任意 `tok*` 字段 | 与是否广告无关，已登录请求全被 204 |
| `dianping.287750f472.js` | 有 `m-traceid` 而无 `ai/dt/al/u` | 与是否广告无关，点评图片接口会 404 |

另外 `mgw.js`（12306 等 6 家共用）的 12306 重写已移除：它拦 `newHomePage.initData`（首页初始化），脚本本身仍被银行类规则使用，故只删单条引用。

排查方法：扫脚本里的 `body:""` / `status: 204` / `404` 等整段置空写法，再看触发条件是否只针对广告特征。只做字段级删除（`delete xx.ad`）的脚本属正常，不计入。

误伤域名侧的白名单是 `factory/resultant/ad_ignore.list`，支持 `*.example.com` 后缀写法；`audit_sr` 会校验白名单域名没有残留在 `ad.rule-set` / `ad_host_wildcard` 中。

说明：`release` 同步 `module/`，但脚本 raw 地址指向 **`build` 分支**的 `scripts/`（见 `vendor_scripts.py`）。镜像抓取带 ETag/Last-Modified 条件请求（命中 304 保留本地文件，状态记在 `script_mirror.etag.json`）；若模块指向镜像地址而本地文件缺失，会按 `script_mirror.manifest.tsv` 回溯上游重拉。conf 里的 `RULE-SET` 广告库与 module 无关，随 `ad.rule-set` 日更。

### 来源与 Script-Hub

| 来源 | 模块 | 处理 |
|------|------|------|
| 构建生成 | `AdBlock.module` | `ad_module.py` |
| 构建拉取 | `YouTubeNoAd`、`DiDiClean`、`RedBook`、`appAdBlock` | `module_urls.txt` |
| 仓库内嵌 | `wechatAdBlock`、`adultraplus`、`aqc` | 手工维护；构建只镜像脚本 |

**策略：不在 CI 接入 Script-Hub 批量转换**（Surge→SR）。

### Script-Hub 评估（不接入）

曾评估用 [Script-Hub](https://github.com/Script-Hub-Org/Script-Hub) 将 zirawell 的 Surge 模块批量转为 Shadowrocket 模块（`surge-module` → `shadowrocket-module`）。

**POC 结论**：Node 下通过 `service.js` + `Rewrite-Parser.js` 可跑通（`wechatAdBlock` ~4s、`appAdBlock` ~1s），但**不作为构建步骤**。

| 项 | 说明 |
|----|------|
| 无官方 CLI | 仅浏览器 UI 或本地 `service.js`（Koa + `eval` 跑 Surge 脚本运行时） |
| URL 约定 | 源链接放在 `/_start_/…/_end_/` 路径中且**不要**整体 `encodeURIComponent`，否则报 `Invalid URL` |
| 大文件 | `appAdBlock`（~365 KB）无法用 `localtext` 查询参数，需 HTTP 提供源文件 |
| 与仓库策略冲突 | 转换会去掉 `[Rule]` 中 REJECT 的 `pre-matching`，与 `sr_policy.py` / `audit_sr.py` 方向相反 |
| 其他差异 | `requires-body=1`→`true`（有益）；`Map Local` 可能去掉 `status-code=200` |
| 上游路径 | zirawell R-Store 上部分模块 raw 路径已 404，不宜依赖「每次从上游拉取再转换」 |

**若日后需要 SR 语法规范化**，优先自写轻量 `sr_module_fixup.py`（补 `pre-matching`、`requires-body=true` 等），而非依赖 Script-Hub 全量转换。
