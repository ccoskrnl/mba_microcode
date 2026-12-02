# -*- coding: utf-8 -*-
"""用户可见的改写开关。

开关本身只是 state.py 里的一个布尔值，这里负责"让用户看到效果"：
写日志、把当前函数标脏、重新打开伪代码视图、弹提示框。
"""
from __future__ import annotations

import ida_funcs
import ida_hexrays as M
import ida_kernwin

from ..state import is_rewrite_enabled, set_rewrite_flag
from ..util import log


def set_rewrite_enabled(on):
    """打开/关闭反编译期改写，并刷新光标所在函数的伪代码。"""
    state = "ON" if set_rewrite_flag(on) else "OFF"
    log(f"rewrite {state}")

    ea = ida_kernwin.get_screen_ea()
    func = ida_funcs.get_func(ea)
    if not func:
        # 没有函数可刷新，只告知状态；用户把光标放到函数上再按一次即可
        ida_kernwin.info(
            f"MBA rewrite {state}\n\n（光标不在函数里，先把光标放到一个函数上）")
        return

    try:
        # mark_cfunc_dirty + open_pseudocode：让 Hex-Rays 用新状态重新反编译，
        # 钩子（transform/hooks.py）就会在新一轮 maturity 里改写 microcode。
        M.mark_cfunc_dirty(func.start_ea, False)
        vu = M.open_pseudocode(func.start_ea, 0)
        if vu:
            try:
                vu.refresh_view(True)
            except Exception:
                pass
        log(f"refreshed pseudocode of {ida_funcs.get_func_name(func.start_ea)}")
    except Exception as exc:
        log(f"refresh failed: {exc}")

    ida_kernwin.info(
        f"MBA rewrite {state}\n\n"
        f"函数：{ida_funcs.get_func_name(func.start_ea)}\n"
        f"如果伪代码没变，按 F5 重新反编译。\n"
        f"Output window 里应有 [mba] rewrite: N pattern(s)。")


def toggle_rewrite():
    """切换开关状态（菜单/热键用）。"""
    return set_rewrite_enabled(not is_rewrite_enabled())
