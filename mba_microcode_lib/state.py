# -*- coding: utf-8 -*-
"""插件运行时状态。

目前只有一个开关：是否在反编译过程中改写 microcode。
它是全局的（不属于某个函数），因为 Hex-Rays 每次反编译都会问一次，
钩子需要能随时读到最新值。

外部只通过下面两个函数读写，不要在别处直接改模块变量——
否则以后加"每个数据库单独记忆开关"之类的逻辑时又要翻遍所有读写点。
"""
from __future__ import annotations

_rewrite_enabled = False


def is_rewrite_enabled() -> bool:
    """返回改写开关当前状态。"""
    return _rewrite_enabled


def set_rewrite_flag(on) -> bool:
    """设置改写开关，返回设置后的状态（on 会被 bool() 归一化）。"""
    global _rewrite_enabled
    _rewrite_enabled = bool(on)
    return _rewrite_enabled
