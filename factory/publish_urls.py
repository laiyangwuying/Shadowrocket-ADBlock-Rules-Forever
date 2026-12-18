# -*- coding: utf-8 -*-
"""GitHub Pages / raw 订阅地址（供 conf、二维码、readme 共用）。"""

from __future__ import annotations

GITHUB_REPO = 'laiyangwuying/Shadowrocket-ADBlock-Rules-Forever'

BUILD_RAW_BASE = f'https://raw.githubusercontent.com/{GITHUB_REPO}/refs/heads/build/'
RELEASE_RAW_BASE = f'https://raw.githubusercontent.com/{GITHUB_REPO}/refs/heads/release/'
# 订阅一律走 raw。仓库没开 GitHub Pages（也没有 <user>.github.io 仓库），
# 以前用 laiyangwuying.github.io 生成的链接全部 404。
PAGES_BASE = RELEASE_RAW_BASE
AD_RULE_SET_URL = RELEASE_RAW_BASE + 'factory/resultant/ad.rule-set'
# legacy；conf 已改用 RULE-SET
AD_DOMAIN_SET_URL = AD_RULE_SET_URL

GUIDE_PNG_URL = (
    'https://raw.githubusercontent.com/Johnshall/'
    'Shadowrocket-ADBlock-Rules-Forever/build/figure/guide.png'
)


def pages_conf_url(filename: str) -> str:
    return f'{PAGES_BASE}{filename}'
