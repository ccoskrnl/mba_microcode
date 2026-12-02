# -*- coding: utf-8 -*-
"""Hex-Rays 钩子：在 microcode 成熟的最后阶段做改写。

为什么是 mba_maturity，而不是别的事件：

===================  =========================================================
事件                 问题
===================  =========================================================
microcode            太早，表达式还没成形（各种中间形态会干扰匹配）
mba_maturity         最终阶段、ctree 还没生成 -> 改 IR 能体现到伪代码 ✓
text_ready           只能改文本，改不了 IR
改完再 refresh ctext  ctree 已经生成，改了不显示
===================  =========================================================

``reqmat >= MMAT_LVARS`` 是保守判据：早于这个成熟度改写容易被后续 pass 覆盖，
而且数值在不同 IDA 版本上可能变化，所以用常量而不是硬编码数字。
"""
from __future__ import annotations

import ida_hexrays as M

from ..state import is_rewrite_enabled
from ..util import log
from .rewrite import rewrite_mba


class RewriteHooks(M.Hexrays_Hooks):
    """反编译期改写钩子。开关关闭时直接返回，不做任何工作。"""

    def mba_maturity(self, mba, reqmat):
        if not is_rewrite_enabled():
            return 0
        if reqmat < M.MMAT_LVARS:
            return 0
        try:
            n = rewrite_mba(mba)
            if n:
                mba.verify(True)
                log(f"rewrite: {n} pattern(s) at maturity {reqmat}")
        except Exception as exc:
            # 钩子里抛异常会打断整个反编译流程，必须吞掉并记录
            log(f"rewrite skipped: {exc}")
        return 0
