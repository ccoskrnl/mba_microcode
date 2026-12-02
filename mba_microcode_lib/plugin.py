# -*- coding: utf-8 -*-
"""插件生命周期：注册动作、安装钩子、卸载。

IDA 对插件的要求：
    init()  返回 PLUGIN_KEEP（保持加载）/ PLUGIN_SKIP（不加载）
    run()   用户从 Edit → Plugins 或热键触发时调用
    term()  卸载/退出时调用，必须把自己注册的东西全部撤销

这个文件只做"接线"，具体行为都在 ui/ 和 transform/ 里。
"""
from __future__ import annotations

import ida_idaapi
import ida_kernwin

from .config import (
    ACTION_ALL, ACTION_BLOCK, ACTION_FUNC, ACTION_REWRITE, ALL_ACTIONS,
    COMMENT, HELP, HOTKEY_REWRITE, HOTKEY_SCAN, REWRITE_MENU_PATH, VERSION,
    WANTED_NAME,
)
from .scanner import scan
from .transform.hooks import RewriteHooks
from .ui.actions import PopupHooks, ScanAction, ToggleAction
from .util import log

# 插件元信息直接引用的常量表，见 config.py
_SCAN_SPECS = (
    (ACTION_FUNC, "MBA scan: function", "function", HOTKEY_SCAN),
    (ACTION_BLOCK, "MBA scan: current block", "block", None),
    (ACTION_ALL, "MBA scan: whole database (JSON)", "all", None),
)


class MbaMicrocodePlugin(ida_idaapi.plugin_t):
    """MBA microcode 插件。"""

    flags = ida_idaapi.PLUGIN_KEEP
    comment = COMMENT
    help = HELP
    wanted_name = WANTED_NAME

    def init(self):
        self._popup_hooks = None
        self._rewrite_hooks = None

        self._register_scan_actions()
        self._register_rewrite_action()
        self._install_hooks()
        return ida_idaapi.PLUGIN_KEEP

    # ------------------------------------------------------------ 注册
    def _register_scan_actions(self):
        """三个扫描动作：函数 / 块 / 全库。单个注册失败不影响其它。"""
        for name, label, mode, hotkey in _SCAN_SPECS:
            try:
                ida_kernwin.register_action(
                    ida_kernwin.action_desc_t(name, label, ScanAction(mode), hotkey))
            except Exception as exc:
                log(f"register {name}: {exc}")

    def _register_rewrite_action(self):
        """改写开关：热键 + Edit/Plugins 菜单。"""
        try:
            ida_kernwin.register_action(ida_kernwin.action_desc_t(
                ACTION_REWRITE, "MBA rewrite in pseudocode: ON/OFF",
                ToggleAction(), HOTKEY_REWRITE))
            ida_kernwin.attach_action_to_menu(
                REWRITE_MENU_PATH, ACTION_REWRITE, ida_kernwin.SETMENU_APP)
        except Exception as exc:
            log(f"register rewrite: {exc}")

    def _install_hooks(self):
        """挂两个钩子：右键菜单（UI_Hooks）+ 反编译期改写（Hexrays_Hooks）。"""
        try:
            self._popup_hooks = PopupHooks()
            self._popup_hooks.hook()
        except Exception as exc:
            log(f"hooks: {exc}")

        try:
            self._rewrite_hooks = RewriteHooks()
            self._rewrite_hooks.hook()
            # 这行是"插件是否真的加载了"的判断依据，README 排错表会引用
            log(f"v{VERSION} loaded; rewrite hook installed")
        except Exception as exc:
            log(f"rewrite hooks: {exc}")

    # ------------------------------------------------------------ 生命周期
    def run(self, arg):
        """Edit → Plugins → MBA microcode：Yes=整个函数，No=当前块。"""
        ea = ida_kernwin.get_screen_ea()
        choice = ida_kernwin.ask_yn(
            1, "MBA scan:\n\nYes = whole function\nNo = current block")
        if choice == -1:            # 用户取消
            return
        scan(ea, "function" if choice == 1 else "block")

    def term(self):
        """撤销动作与钩子。term 里不能让异常冒出去，否则 IDA 卸载会报错。"""
        for action in ALL_ACTIONS:
            try:
                ida_kernwin.unregister_action(action)
            except Exception:
                pass
        for hook in (self._popup_hooks, self._rewrite_hooks):
            if hook:
                try:
                    hook.unhook()
                except Exception:
                    pass
        self._popup_hooks = None
        self._rewrite_hooks = None


def PLUGIN_ENTRY():
    """IDA 调用这个函数拿到插件对象。"""
    return MbaMicrocodePlugin()
