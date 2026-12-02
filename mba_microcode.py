#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MBA microcode 插件 —— IDA 插件入口
================================================================================
这个文件必须待在 IDA 的 plugins 根目录：IDA 会把 plugins 根目录下的每个
``*.py`` 都当成插件，要求它导出 ``PLUGIN_ENTRY()``。实现代码都在同目录的
``mba_microcode_lib/`` 子目录里（子目录不会被当成插件）——见该包的说明。

安装
----
    %APPDATA%\\Hex-Rays\\IDA Pro\\plugins\\
        mba_microcode.py        ← 本文件
        mba_microcode_lib\\      ← 实现包，整个目录一起复制

    两个路径都放好后重启 IDA，Edit → Plugins 里出现 "MBA microcode"。

功能
----
    检测（只读）：Ctrl-Shift-M -> Yes=整个函数 / No=当前块
        输出命中 + 简化形式，可选写 JSON、弹结果列表。
    改写（可选，默认关闭）：Ctrl-Shift-R
        打开后重新反编译，F5 直接看到化简后的伪代码。

    支持的模式（详见 mba_microcode_lib/core/patterns.py）：

        or_and_sub    (x|y) - (x&y)          -> x^y
        or_and_add    (x|y) + (x&y)          -> x+y
        add_xor_2and  (x^y) + 2*(x&y)        -> x+y
        sub_add_2and  (x+y) - 2*(x&y)        -> x^y

安全边界（改写时）
----
    1. 操作数必须 pure（无 call/icall/ldx/stx）；
    2. 函数里出现 cfadd/ofadd/cfshl/cfshr 就不改（怕借标志位）；
    3. 每条改写后 mba.verify()，失败立即回滚；
    4. 只改内存里的 microcode，不写 IDB，关掉开关即恢复原样。

代码导航
----
    config / state / util     常量、开关状态、日志
    core/                     microcode -> AST -> 模式匹配
    scanner.py                扫描（函数 / 块 / 全库 + JSON）
    transform/                原子改写、mba_maturity 钩子、开关、旧版接口
    ui/                       结果列表、动作 handler、右键菜单
    plugin.py                 plugin_t 生命周期
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

# 让下面的 import 能找到同目录的实现包。
# 用 append 而不是 insert(0)：插件目录里还有别的插件的 .py，
# 放到 sys.path 最前面有可能意外覆盖标准库同名模块。
if _HERE not in sys.path:
    sys.path.append(_HERE)

from mba_microcode_lib.plugin import PLUGIN_ENTRY  # noqa: E402  (必须在 sys.path 之后)

__all__ = ["PLUGIN_ENTRY"]
