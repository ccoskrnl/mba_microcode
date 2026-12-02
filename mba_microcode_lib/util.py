# -*- coding: utf-8 -*-
"""小工具。"""
from __future__ import annotations

from .config import PREFIX


def log(text: str) -> None:
    """打印一行带前缀的日志。

    IDAPython 把 stdout 重定向到 IDA 的 Output window，所以 print 就是最直接的
    反馈渠道，不需要 ida_kernwin.msg（那个还要自己处理换行）。
    """
    print(f"{PREFIX} {text}")
