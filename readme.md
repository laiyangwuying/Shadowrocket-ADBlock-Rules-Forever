## 最完善的 iOS Shadowrocket规则

### 试更新公告

由于原作者 [h2y](https://github.com/h2y) 已停止维护 [Shadowrocket-ADBlock-Rules](https://github.com/h2y/Shadowrocket-ADBlock-Rules)，Shadowrocket 再无划分如此细致精美的规则。因此我决定用自己有限的能力和技术对该项目以个人的理解进行更新与维护。**规则每天北京时间 8:17 与 20:17 各构建一次。**

### 写在前面 —— 请保护好自己

谷歌中英文的搜索体验都优于百度，而刷美剧、ins 追星、去推特看看特朗普也都挺有意思。但是，随着看到的人和事越多，我越发想要在这里说一些话，告诫路过的各位：

**请务必保护好自己** 我们自认为打破了信息的壁垒，其实打破的是保护我们的屏障。因为外网真的存在很多误导性言论，来自各个利益集团对中国网民疯狂洗脑，他们往往还喜欢以平等自由等旗号自称，但仔细想想真的是这样吗？我只知道美国是最善于运用舆论的国家，会结合大数据潜移默化地改变你的观念。如果大家在上网过程中不经意看到了某些观点，务必保留自己独立思考的能力，如果你是一个容易被带偏的人，则建议回到屏障之中。

本规则只提供给大家用于更便捷地学习和工作。如果你是对上述观点持反对意见的极端政治人士，或者已被洗脑，请立即离开，本项目不对你开放。

------------------------------------------------------

这里是一系列好用的Shadowrocket规则，针对 [Shadowrocket](https://liguangming.com/Shadowrocket) 开发，支持广告过滤。规则定义了哪些网站可以直连，哪些必须走代理，规则是一个纯文本文件，无法提供魔法上网功能。使用 Python 按照一定的规则和模板定期自动生成，并且使用开源的力量，集众人之力逐渐完善。

**正在使用手机浏览本页面的用户 [请点击这里](https://github.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/blob/release/readme.md) ，查看完整的说明文档。**

**本规则具有以下特点：**

- 黑名单由最新版 [GFWList](https://github.com/gfwlist/gfwlist) 自动转换；
- 加入 [Greatfire Analyzer](https://github.com/Loyalsoldier/cn-blocked-domain) 检测到的屏蔽域名；国内可直连、却被上游 proxy 名单误收的域名（如应用商店、云服务）会剔除，避免占用代理；
- 广告域名由 [Cats-Team AdRules dns.txt](https://github.com/Cats-Team/AdRules/blob/main/dns.txt) 构建并并入其 [adblock.txt](https://github.com/Cats-Team/AdRules/blob/main/adblock.txt) 的纯主机名规则，conf 通过 `RULE-SET` 引用 release 分支上的 [`ad.rule-set`](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/factory/resultant/ad.rule-set)（`DOMAIN-SUFFIX` 匹配自身及子域）；App 内广告由 [`AdBlock.module`](module/AdBlock.module) 等模块提供（详见 [factory/README.md 模块说明](factory/README.md#模块module启用与每日构建)）：建议开 `AdBlock`（含 App MITM）；按需加 `YouTubeNoAd` / `wechatAdBlock` / `RedBook` / `DiDiClean`；`adultraplus` 与 `appAdBlock` 勿彼此双开、可与 AdBlock 同开；专用模块需开启 HTTPS 解密；
- 包括自定义的广告过滤规则，针对 iOS 端的网页广告、App 广告和视频广告；
- 每日构建会重建 `AdBlock.module` 并拉取油管/滴滴/小红书/`appAdBlock` 模块；`wechatAdBlock` / `adultraplus` 正文不日更，仅刷新其镜像脚本；
- 提供多个规则文件供大家自由选择或者自由切换使用；
- 专门针对 ShadowRocket 开发，可以保证与 SR 的兼容性；
- 将 [Apple及其CDN域名](https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/apple.china.conf) 进行优化；
- 方便的快捷指令与自动化联动，每天自动更新规则；
- 增加使用代理组的懒人配置；
- 由于世界排名 top 500 网站列表已无法通过无账户/免费方式取得，故原来的 top500 检测方法失效。我已根据旧的 top500 榜单重构了新的 top500 网站连接情况表。**同时，希望大家可以帮助 pull requests 一份最新的 top500 榜单: [格式](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/blob/build/factory/resultant/top500_manual.list)**
- **所有发布的规则都会在每天北京时间 8:17 与 20:17 更新发布**（GitHub 定时任务实测中位延迟 6.2 小时，早于该时间的自动化可能仍取到前一天规则）


## 规则列表

![规则选择指南](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/guide.png)

规则 | 规定代理的网站 | 规定直连的网站 
--- | ----------- | ------------- 
[黑名单规则 + 去广告](#黑名单过滤--广告) |  被墙的网站（GFWList） | 正常的网站 
[黑名单规则](#黑名单过滤) |   |  
[白名单规则 + 去广告](#白名单过滤--广告) | 其他网站 | top500 网站中可直连的网站、中国网站 
[白名单规则](#白名单过滤) |   |  
[国内外划分 + 去广告](#国内外划分--广告) |  国外网站 | 中国网站
[国内外划分](#国内外划分) |   |  
[全局直连 + 去广告](#直连去广告) | / | 全部
[全局代理 + 去广告](#代理去广告) |  全部 | /
[回国规则 + 去广告](#回国规则--广告) | 中国网站 | 国外网站 
[回国规则](#回国规则) |   |  
[仅去广告规则](#仅去广告规则) |   |  
[懒人配置](#懒人配置) | 国外网站 | 国内网站  
[懒人配置（含策略组）](#懒人配置-含策略组) | 国外网站 | 国内网站  

- 以上所有规则，局域网内请求均直连。
- 可以下载多个规则切换使用。

## 规则使用方法

方法一：用 Safari 或 ShadowRocket 扫描二维码即可（`figure/` 下每份规则都有对应 png）。  
方法二：在 ShadowRocket 应用中，进入 [配置] 页面，点击右上角加号，将规则文件地址粘贴到 url 处，点击“下载”即可。

最好让 ShadowRocket 断开并重新连接一次，以确保新的规则文件生效。

规则文件地址统一为：
`https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/<规则名>.conf`
例如最常用的 [sr_top500_banlist_ad.conf](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_top500_banlist_ad.conf)。也可以在 [Releases](https://github.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/releases/tag/nightly) 页直接下载全部 conf / 模块 / 二维码附件。

- 每份 conf 已内置 `update-url`，开自动更新即可持续拿到新版（见下方「如何自动更新」）。
- 规则文件自带分流，不需要额外再套一份其它规则；可以下载多份切换使用。
- 首次使用建议断开重连一次。

## 如何自动更新

**方式一：Shadowrocket 内置自动更新（推荐）**

1. 在 Shadowrocket 中进入 **设置 → 自动更新**。
2. **配置** 一栏：打开 **自动后台更新**，按需打开「更新提醒」，并把 **更新间隔** 设为 1 天。
3. 若添加了模块，在 **模块** 一栏同样打开 **自动后台更新** 并设定间隔。
4. 还需在 iOS 的 **设置 → 通用 → 后台 App 刷新** 中为 Shadowrocket 启用后台刷新；否则应用被杀后不会自动执行。

> 注意：自动更新会用远端版本覆盖配置，**手工修改会被冲掉**（例如改过 `block-quic`、加过自定义规则）。要长期保留自定义内容，请把改好的文件另存为本地配置再使用，或用「扩展配置」功能。

自动后台更新等价于后台定时执行「使用配置 / 编译配置」：拉取新版 conf 并刷新其引用的规则集（`ad.rule-set`、`gfw.rule-set`）与脚本、重新编译。「编译配置」是配置文件菜单里的**手动**入口（较新版本才有），自动更新里没有单独的“自动编译”开关；想立刻强制刷新而不等后台调度，可在配置菜单点「使用配置」或「编译配置」（只刷新规则集/脚本），或点「更新配置」（强制拉新 conf，会覆盖手改）。

**方式二：快捷指令 + 自动化**

步骤一：安装[捷径](https://www.icloud.com/shortcuts/20bd590bc99e4ef0a157d2fe6e8c273d)，并填写规则文件地址；  
步骤二：打开“快捷指令”下方的“自动化”，轻击右上角加号，点击“创建个人自动化”，选择“特定时间”，设定时间为 9:00 或更晚的时间（构建从北京时间 8:17 与 20:17 各一次，且 GitHub 定时任务有延迟；早于 8:17 触发会拿到前一天的规则），点击下一步，点击添加操作，选择 APP 栏，找到快捷指令，选择“运行快捷指令”，点击浅色“快捷指令”，选择“Shadowrocket 规则自动更新”，点击下一步，关闭运行前询问（可选），点击完成即可。

如果出现无法正常跳转 Safari 对 google.cn 的请求的情况，请在每次更新后点击规则后方的ℹ️，点击 HTTPS 解密，将 HTTPS 解密关闭，返回，再开启，即可正常跳转。

## 广告过滤模块（可选，增强 App 内广告）

配置里的 `ad.rule-set` 只做 DNS 级拦截（约 23 万条广告域名）；**App 内开屏广告 / 信息流广告** 需要再叠加模块并开启 HTTPS 解密。模块文件地址为：
`https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/module/<模块文件名>`（也可从 Releases 附件取）。

**使用前提**：Shadowrocket 需开启 **HTTPS 解密** 并安装、信任根证书（配置 → ℹ️ → HTTPS 解密 → 安装证书 → 系统设置 → 已下载描述文件安装 → 证书信任设置里完全信任）。

| 模块 | 建议 |
|---|---|
| `AdBlock.module` | **建议开启**。App 静态规则 + MITM，含约 1,300 条 URL Rewrite；已自动剔除油管/滴滴/小红书的冲突域 |
| `YouTubeNoAd.sgmodule` | 按需（油管；与 AdBlock 域名互斥，构建时已从 AdBlock 剔除） |
| `RedBook.srmodule` / `DiDiClean.sgmodule` | 按需（小红书 / 滴滴） |
| `wechatAdBlock.sgmodule` | 按需（微信小程序，可与 AdBlock 同开） |
| `adultraplus.module` **或** `appAdBlock.sgmodule` | 按需二选一，**勿同时开**；可与 AdBlock 同开 |
| `aqc.module` | 与去广告无关，默认不推荐 |

安装方式：Shadowrocket → 配置 → 模块 → 右上角 `+` → 粘贴模块地址 → 下载启用。启用模块后需重启代理（断开重连）生效。

## 一些推荐的网站

**[IP111](http://ip111.cn/)**

这是一个很棒的 IP 查询网站，支持同时查询你的境内境外 IP，以及谷歌 IP。

**[hzy的博客](https://hzy.pw/)**

我是一名大学生，沉迷技术无法自拔。这是我的个人博客，会分享一些有趣的东西和自己的观点，欢迎来逛逛~

**[DuckSoft的博客](https://www.ducksoft.site/)**

INTP | Jack of all trades | I use Arch BTW

**[Blog](https://diazepam.cc/)**

一个喜欢生命和阳光的孩子。


## 常见问题

- **上千行的代理规则，会对上网速度产生影响吗？**

> 不会的。
>
> 我之前也认为这是一个每次网络数据包经过都会执行一次的规则文件，逐行匹配规则，所以需要尽可能精简。但后来和 SR 作者交流后发现这是一个误区，SR 在每次加载规则时都会生成一棵搜索树，可以理解为对主机名从后往前的有限状态机 DFA，并不是逐行匹配，并且对每次的匹配结果还有个哈希缓存。
>
> 换句话说，2000 行的规则和 50 行的规则在 SR 中均为同一量级的时间复杂度 O(1)。


- **你提供了这么多规则，如何选择适合我的？**

> 最常用的规则是黑名单和白名单。区别在于对待 `未知网站` 的不同处理方式，黑名单默认直连，而白名单则默认使用代理。如果你选择恐惧症爆发，那就两个都下载好了，黑白名单切换使用，天下无忧。

- **你提供了这么多规则，却没有我想要的 o(>.<)o**

> 有任何建议或疑问，[请联系我](#问题反馈)。

- **广告过滤不完全？**

> 该规则并不保证 100% 过滤所有的广告，尤其是视频广告，与网页广告不同的是，优酷等 App 每次升级都有可能更换一次广告策略，因此难以保证其广告屏蔽的实时有效性。而油管广告则不能通过简单的 url 匹配实现完全去广告。

- **为什么 `sr_top500_banlist_ad.conf` 里只有约 700 条策略？**

> 配置详情里的「策略」数只统计 **conf 内联规则**。广告库（`ad.rule-set`，约 23 万行）与 gfw 列表（`gfw.rule-set`，约 2.6 万行）都已改为远程 `RULE-SET` 引用，在配置里各只占 1 条，所以数字变小了；实际拦截与分流能力没有减少。可对照 `factory/resultant/build_summary.txt` 或 GitHub Release 说明中的计数。

- **广告还是没拦住，怎么排查？**

> 先确认已开启 HTTPS 解密并信任证书；再看 Shadowrocket 的请求日志里该广告请求的域名是被 `REJECT` 还是走了 `DIRECT` / `PROXY` —— 拿到具体域名就能判断是名单未收录，还是 App 用 IP 直连绕过了域名规则。

- **`block-quic` / UDP 相关设置怎么调？**

> `[General]` 中 `block-quic = all-proxy` 表示只阻断走代理连接的 QUIC（迫使回落 TCP，URL Rewrite 才生效）；`all` 屏蔽全部 QUIC（含直连的 UDP/443）；`always-allow` 完全不屏蔽，但 App 可借 HTTP/3 绕过去广告重写，更容易漏广告。
> `udp-policy-not-supported-behaviour = REJECT` 表示代理节点不支持 UDP 时直接拒绝，而不是静默降级为直连。
> 这些都可在 `[General]` 手动修改，但**订阅自动更新会覆盖**，需长期保留请另存为本地配置。

- **外区 Apple Podcasts 无法正常加载** (感谢 [@jesuiseric](https://t.me/jesuiseric))

> 请将 `podcasts.apple.com`、`bookkeeper.itunes.apple.com`、`play.itunes.apple.com`、`xp.apple.com` 加入代理，详见 [#214](https://github.com/DivineEngine/Profiles/issues/214)

- **无法正常跳转 Safari 对 google.cn 的请求**

> 轻击配置 -> 轻击本地文件中正在使用的规则文件后的ℹ️ -> HTTPS 解密 -> 将右上角开关启动 -> 安装证书 -> 允许 -> 打开系统设置 -> 已下载描述文件 -> 安装 -> 输入密码 -> 安装 -> 通用 -> 关于本机 -> 证书信任设置 -> 对刚刚安装的根证书完全信任 即可正常跳转。

## 问题反馈

任何问题欢迎在 [Issues](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/issues) 中反馈。

你的反馈会让此规则变得更加完美。

**如何贡献代码？**

通常的情况下，对 [factory 目录](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/tree/build/factory) 下的 3 个 `manual_*.txt` 文件做对应修改即可。**Pull requests 请发送至 build 分支。**

**如何拥有自己的定制化规则？**

点击右上角 Fork，取消勾选`Copy the release branch only`，在自己的仓库开启 Actions 功能即可。


## 捐助

本项目不接受任何形式的捐助，因为自由地上网本来就是大家的权利，没有必要为此付出更多的代价。

但是，作为一个翻墙规则，不可避免的会对网站有所遗漏，需要大家来共同完善，当发现不好用的地方时，请打开 SR 的日志功能，检查一下是哪一个被墙的域名走了直连，或者是哪一个可以直连的域名走了代理。

将需要修改的信息反馈给我，大家的努力会让这个规则越来越完善！


----------------------------------------

## 黑名单过滤 + 广告

黑名单中包含了境外网站中无法访问的那些，对不确定的网站则默认直连。

- 代理：被墙的网站（GFWList）
- 直连：正常的网站
- 包含广告过滤

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_top500_banlist_ad.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_top500_banlist_ad.png)

## 白名单过滤 + 广告

白名单中包含了境外网站中可以访问的那些，对不确定的网站则默认代理。

- 直连：top500 网站中可直连的境外网站、中国网站
- 代理：默认代理其余的所有境外网站
- 包含广告过滤

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_top500_whitelist_ad.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_top500_whitelist_ad.png)


## 黑名单过滤

现在很多浏览器都自带了广告过滤功能，而广告过滤的规则其实较为臃肿，如果你不需要全局地过滤 App 内置广告和视频广告，可以选择这个不带广告过滤的版本。

- 代理：被墙的网站（GFWList）
- 直连：正常的网站
- 不包含广告过滤

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_top500_banlist.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_top500_banlist.png)


## 白名单过滤

现在很多浏览器都自带了广告过滤功能，而广告过滤的规则其实较为臃肿，如果你不需要全局地过滤 App 内置广告和视频广告，可以选择这个不带广告过滤的版本。

- 直连：top500 网站中可直连的境外网站、中国网站
- 代理：默认代理其余的所有境外网站
- 不包含广告过滤

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_top500_whitelist.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_top500_whitelist.png)


## 国内外划分 + 广告

国内外划分，对中国网站直连，外国网站代理。包含广告过滤。国外网站总是走代理，对于某些港澳台网站，速度反而会比直连更快。

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_cnip_ad.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_cnip_ad.png)


## 国内外划分

国内外划分，对中国网站直连，外国网站代理。不包含广告过滤。国外网站总是走代理，对于某些港澳台网站，速度反而会比直连更快。

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_cnip.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_cnip.png)


## 直连去广告

如果你想将 SR 作为 iOS 全局去广告工具，这个规则会对你有所帮助。

- 直连：所有请求
- 包含广告过滤

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_direct_banad.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_direct_banad.png)


## 代理去广告

如果你想将 SR 作为 iOS 全局去广告 + 全局翻墙工具，这个规则会对你有所帮助。

- 直连：局域网请求
- 代理：其余所有请求
- 包含广告过滤

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_proxy_banad.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_proxy_banad.png)


## 回国规则

提供给海外华侨使用，可以回到墙内，享受国内的一些互联网服务。

- 直连：国外网站
- 代理：中国网站
- 不包含广告过滤

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_backcn.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_backcn.png)


## 回国规则 + 广告

提供给海外华侨使用，可以回到墙内，享受国内的一些互联网服务。

- 直连：国外网站
- 代理：中国网站
- 包含广告过滤

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_backcn_ad.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_backcn_ad.png)


## 仅去广告规则

仅包含去广告规则，不包含代理/直连规则。用于与其他规则联用。

- 仅包含去广告规则，不包含代理/直连规则。无任何其他配置。

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/sr_ad_only.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/sr_ad_only.png)


----------------------------------------

以下规则基于 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) 生成： 

## 懒人配置

不折腾，开箱即用。

- 配置简洁
- 规则覆盖范围广
- 国内外常用app单独分流

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/lazy.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/lazy.png)


## 懒人配置-含策略组

不折腾，开箱即用。下载规则后可在 i -> 代理分组 中自行配置。

- 配置简洁
- 规则覆盖范围广
- 国内外常用app单独分流
- 添加自动切换延迟最低节点类型
- 通过「代理分组」灵活调整流媒体分流策略

规则地址：<https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/lazy_group.conf>

![二维码](https://raw.githubusercontent.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever/refs/heads/release/figure/lazy_group.png)


## 鸣谢：

感谢 [@h2y](https://github.com/h2y) 及所有给予 [Shadowrocket-ADBlock-Rules](https://github.com/h2y/Shadowrocket-ADBlock-Rules) 无私帮助的社区开发者们；  
感谢 [@hfdem](https://github.com/hfdem) 给予我的帮助、肯定与支持！  
感谢 [JetBrains](https://www.jetbrains.com/?from=Shadowrocket-ADBlock-Rules-Forever) 提供的一系列好用的 IDE 和对本项目的支持。  
![JetBrains Logo (Main) logo](https://resources.jetbrains.com/storage/products/company/brand/logos/jb_beam.svg)

### 本项目引用：  
[gfwlist](https://github.com/gfwlist/gfwlist)  
[Greatfire Analyzer](https://github.com/Loyalsoldier/cn-blocked-domain)   
[Cats-Team AdRules](https://github.com/Cats-Team/AdRules)（dns.txt + adblock.txt）  
[blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)  

## Stargazers over time

[![Stargazers over time](https://starchart.cc/Johnshall/Shadowrocket-ADBlock-Rules-Forever.svg)](https://starchart.cc/Johnshall/Shadowrocket-ADBlock-Rules-Forever)

