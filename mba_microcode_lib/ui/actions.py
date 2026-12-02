# -*- coding: utf-8 -*-
"""动作（action）handler 与右键菜单挂接。

IDA 的动作模型：先 register_action 注册一个带 ID 的动作，再把 ID 挂到菜单
或热键上。更新/启用状态由 update() 决定，这里一律常开。
"""
from __future__ import annotations

import ida_kernwin

from ..config import ALL_ACTIONS
from ..scanner import scan, scan_all
from ..transform.toggle import toggle_rewrite


class ScanAction(ida_kernwin.action_handler_t):
    """触发扫描。mode: "function" / "block" / "all"。"""

    def __init__(self, mode):
        ida_kernwin.action_handler_t.__init__(self)
        self.mode = mode

    def activate(self, ctx):
        if self.mode == "all":
            scan_all()
        else:
            # 光标位置决定扫哪个函数/块
            scan(ida_kernwin.get_screen_ea(), self.mode, offer_rewrite=True)
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class ToggleAction(ida_kernwin.action_handler_t):
    """切换反编译期改写开关。"""

    def activate(self, ctx):
        toggle_rewrite()
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class PopupHooks(ida_kernwin.UI_Hooks):
    """把四个动作挂到右键菜单。

    finish_popup 的参数是触发菜单的 widget，不同 IDA 版本/窗口类型可能不同，
    所以用 *args 兜住，取不到就传 None（attach 会挂到默认位置）。
    """

    def finish_popup(self, *args):
        widget = args[0] if args else None
        for action in ALL_ACTIONS:
            try:
                ida_kernwin.attach_action_to_popup(widget, None, action, None)
            except Exception:
                # 该窗口不支持挂动作（如某些对话框），跳过即可
                pass
