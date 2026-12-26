# -*- coding: utf-8 -*-
"""构建时清洗 module/：剔除易误伤 DNS/推送/CDN/过宽 KEYWORD 与危险 MITM 主机。"""

from __future__ import annotations

import re
from pathlib import Path

from build_util import FACTORY_ROOT, atomic_write, log
from mitm_exclude import prepend_mitm_excludes

REPO_ROOT = FACTORY_ROOT.parent
MODULE_ROOT = REPO_ROOT / 'module'
MODULE_GLOBS = ('*.module', '*.sgmodule', '*.srmodule')

# [Rule] 中 DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD 的匹配值（大小写不敏感）
DROP_RULE_VALUES = frozenset(
    {
        # 与 conf DoH / App HTTPDNS 冲突
        'dns.alidns.com',
        'dns.qq.com',
        'dns.weixin.qq.com.cn',
        'dns.jd.com',
        'httpdns.baidubce.com',
        'httpdns.yunxindns.com',
        'httpdnsmultiapi.meituan.com',
        'httpdnsmultiapivip.meituan.com',
        'httpdns.meituan.com',
        'httpdns.music.163.com',
        'httpdns.n.netease.com',
        'dnspod.meituan.httpdns',
        # 微信 / 腾讯基础设施
        'wxs.qq.com',
        'tpns.qq.com',
        'vv.video.qq.com',
        'updatecenter.qq.com',
        # Firebase / safebrowsing
        'firebaseinstallations.googleapis.com',
        'safebrowsing.googleapis.com',
        'safebrowsing.g.applimg.com',
        'safebrowsing.urlsec.qq.com',
        'safebrowsing.apple',
        # 过宽关键词
        'inappcheck',
        'ad.google',
        'pagead2.google',
    }
)

# [URL Rewrite] 行包含任一子串则删除（对转义与否都匹配）
DROP_REWRITE_NEEDLES = (
    'httpdns.bilivideo.com',
    # 上游实际写成通配形式 `[a-z]+\.xiaohongshu\.com\/api\/httpdns`，
    # 只列 mediacloud 字面量匹配不到，清洗形同虚设（小红书 HTTPDNS 仍被拦）。
    '.xiaohongshu.com/api/httpdns',
    'mobile.12306.cn',
)

# 已确认会误伤正常功能的第三方脚本：这些脚本的拦截条件与其目标接口的正常用途
# 冲突（不是按「是不是广告」判断），会导致图片/数据加载失败。
# 逐条依据见 factory/README.md「已剔除的脚本」。
DROP_SCRIPT_NAMES = frozenset(
    {
        # 把所有 >100KB 的 JPEG 直接 204，不区分广告图与正常大图
        'sdb.bc66e01272.js',
        # 只要请求头有 tok* 字段就 204，与是否广告无关
        'usmile.b8434c0486.js',
        # 只要带 m-traceid 而无 ai/dt/al/u 就 404，与是否广告无关
        'dianping.287750f472.js',
    }
)

# [MITM] hostname 列表中剔除
DROP_MITM_HOSTS = frozenset(
    {
        'raw.githubusercontent.com',
        'gist.githubusercontent.com',
        'github.com',
        'api.github.com',
        'doh.pub',
        'httpdns.bilivideo.com',
        'mobile.12306.cn',
    }
)

_IP_CIDR6_RE = re.compile(r'^(\s*)IP-CIDR6\s*,', re.I)
_REWRITE_SECTIONS = frozenset(
    {'url rewrite', 'map local', 'body rewrite', 'header rewrite', 'script'}
)

_RULE_RE = re.compile(
    r'^(DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD)\s*,\s*([^,]+)\s*,',
    re.I,
)
_HOSTNAME_RE = re.compile(r'^(hostname\s*=\s*%APPEND%\s*)(.*)$', re.I)


def _needle_hit(line: str, needles: tuple[str, ...]) -> bool:
    # 去掉正则转义点，便于匹配模块里的 \. 写法
    flat = line.replace(r'\.', '.').replace(r'\/', '/')
    return any(n in flat or n in line for n in needles)


def sanitize_module_text(text: str) -> tuple[str, dict[str, int]]:
    stats = {'rules': 0, 'rewrites': 0, 'mitm_hosts': 0, 'scripts': 0, 'atomic': 0}
    out: list[str] = []
    section = ''

    for raw in text.replace('\r\n', '\n').replace('\r', '\n').splitlines():
        s = raw.strip()
        if s.startswith('[') and s.endswith(']'):
            section = s[1:-1].strip().lower()
            out.append(raw)
            continue

        if section == 'rule':
            m = _RULE_RE.match(s)
            if m and m.group(2).strip().lower() in DROP_RULE_VALUES:
                stats['rules'] += 1
                continue
            if _IP_CIDR6_RE.match(s):
                # 判断用去空白的 s，替换却打在原始 raw 上：带缩进的行匹配不到
                # ^IP-CIDR6，结果只计数不改写，产出的仍是非法类型。
                out.append(_IP_CIDR6_RE.sub(r'\g<1>IP-CIDR,', raw, count=1))
                stats['rules'] += 1
                continue
            out.append(raw)
            continue

        if section in _REWRITE_SECTIONS:
            if s and not s.startswith('#') and _needle_hit(s, DROP_REWRITE_NEEDLES):
                stats['rewrites'] += 1
                continue
            if s and not s.startswith('#') and any(n in s for n in DROP_SCRIPT_NAMES):
                stats['scripts'] += 1
                continue
            # Shadowrocket 重写正则按 JavaScript 编译，(?>...) 原子组无法生效
            if s and not s.startswith('#') and '(?>' in raw:
                raw = raw.replace('(?>', '(?:')
                stats['atomic'] += 1
            out.append(raw)
            continue

        if section == 'mitm':
            hm = _HOSTNAME_RE.match(s)
            if hm:
                prefix, rest = hm.group(1), hm.group(2)
                keep: list[str] = []
                for host in (h.strip() for h in rest.split(',')):
                    if not host:
                        continue
                    bare = host.lower().lstrip('-').lstrip('*.')
                    if host.lower() in DROP_MITM_HOSTS or bare in DROP_MITM_HOSTS:
                        stats['mitm_hosts'] += 1
                        continue
                    keep.append(host)
                keep = prepend_mitm_excludes(keep)
                if keep:
                    # 原写法里 prefix 组是否含尾随空格取决于源文件
                    # （`hostname = %APPEND%` 后面没空格时组 1 不含空格），
                    # 直接拼接会得到 `%APPEND%-icbc.com.cn` 这种非法值。
                    sep = '' if prefix[-1:].isspace() else ' '
                    out.append(prefix + sep + ', '.join(keep))
                else:
                    out.append(prefix.rstrip())
                continue
            out.append(raw)
            continue

        out.append(raw)

    body = '\n'.join(out)
    if text.endswith('\n'):
        body += '\n'
    return body, stats


def build() -> dict:
    if not MODULE_ROOT.is_dir():
        log('sanitize_modules: module/ missing — skip')
        return {'files': 0, 'changed': 0, 'rules': 0, 'rewrites': 0, 'mitm_hosts': 0, 'scripts': 0, 'atomic': 0}

    files: list[Path] = []
    for pattern in MODULE_GLOBS:
        files.extend(sorted(MODULE_ROOT.glob(pattern)))

    changed = 0
    totals = {'rules': 0, 'rewrites': 0, 'mitm_hosts': 0, 'scripts': 0, 'atomic': 0}
    for path in files:
        if path.name == 'AdBlock.module':
            continue  # 构建生成，不含此类误伤规则
        old = path.read_text(encoding='utf-8', errors='replace')
        new, st = sanitize_module_text(old)
        for k in totals:
            totals[k] += st[k]
        old_norm = old.replace('\r\n', '\n').replace('\r', '\n')
        # 无实质变化时不写盘，避免仅因换行符规范化产生无意义 diff
        if new != old_norm:
            atomic_write(path, new)
            changed += 1
            log(
                f'sanitize_modules: {path.name} '
                f'rules={st["rules"]} rewrites={st["rewrites"]} mitm={st["mitm_hosts"]} '
                f'scripts={st["scripts"]} atomic={st["atomic"]}'
            )

    log(
        f'sanitize_modules: scanned {len(files)} files, changed {changed}, '
        f'dropped rules={totals["rules"]} rewrites={totals["rewrites"]} '
        f'mitm_hosts={totals["mitm_hosts"]} scripts={totals["scripts"]} '
        f'atomic={totals["atomic"]}'
    )
    return {
        'files': len(files),
        'changed': changed,
        **totals,
    }


def main() -> int:
    build()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
