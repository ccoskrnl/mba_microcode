# -*- coding: utf-8 -*-
"""改写：把 microcode 里的 MBA 表达式就地替换成化简形式。

子模块
------
rewrite.py   原子改写一条指令 + 整函数批量改写（含 verify/回滚）
hooks.py     挂在 Hex-Rays mba_maturity 上的钩子，让 F5 直接看到结果
toggle.py    用户可见的开关（ON/OFF + 刷新伪代码 + 提示框）
legacy.py    旧版一次性改写接口 apply_function（仅作参考，UI 不再使用）
"""
from __future__ import annotations
