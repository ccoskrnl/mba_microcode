# -*- coding: utf-8 -*-
"""操作数（mop_t）的判定与比较工具。

改写路径直接操作 mop_t，不复用 AST：AST 是为了可读/可比较，
改写要的是原对象引用（拷贝后 assign 回去）。
"""
from __future__ import annotations

import ida_hexrays as M

from ..config import MAX_DEPTH
from .builder import build_mop


def is_pure(mo, depth: int = 0) -> bool:
    """操作数里是否没有副作用（call/icall/ldx/stx）。

    只关心 mop_d 里的嵌套指令：叶子（常量/变量/寄存器）天然是纯的。
    """
    if mo is None or depth > MAX_DEPTH:
        return True
    if mo.t == M.mop_d and mo.d is not None:
        if mo.d.opcode in (M.m_call, M.m_icall, M.m_ldx, M.m_stx):
            return False
        return (is_pure(mo.d.l, depth + 1)
                and is_pure(mo.d.r, depth + 1)
                and is_pure(mo.d.d, depth + 1))
    return True


def same(a, b) -> bool:
    """两个操作数是否等价。

    优先用 equal_mops；它偶尔对 mop_d 判错，退化成文本比较兜底。
    """
    try:
        return a.equal_mops(b, 0)
    except Exception:
        return a.dstr() == b.dstr()


def const_value(mo):
    """取立即数的值；不是立即数返回 None（改写里判断 ``* 2`` 用）。"""
    return mo.nnn.value if mo is not None and mo.t == M.mop_n else None


def matching_operands(a, b):
    """判断两条二操作数指令的操作数集合是否相同（AC 等价）。

    or(x, y) 与 and(x, y)、and(y, x) 都算匹配——MBA 变形常常打乱顺序。
    匹配时返回 ``(a.l, a.r)``（取前者，调用方负责拷贝），否则返回 None。

    比较用 AST 结构键而不是 equal_mops：后者在 mop_d 上不可靠。
    """
    try:
        l1, r1 = build_mop(a.l).key(), build_mop(a.r).key()
        l2, r2 = build_mop(b.l).key(), build_mop(b.r).key()
    except Exception:
        return None
    if l1 == l2 and r1 == r2:
        return a.l, a.r
    if l1 == r2 and r1 == l2:
        return a.l, a.r
    return None
