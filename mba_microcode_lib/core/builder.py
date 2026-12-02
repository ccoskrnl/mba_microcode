# -*- coding: utf-8 -*-
"""microcode -> Node 树的构建。

两层：
    build_mop  mop_t（操作数）  -> Node
    build_ins  minsn_t（指令）  -> Node

未知形态一律降级成 ``other`` / ``unknown`` 节点而不是抛异常：
反编译出来的表达式五花八门，插件不能因为一个没见过的 opcode 就整个挂掉。
"""
from __future__ import annotations

import ida_hexrays as M

from ..config import MAX_DEPTH
from .node import Node, const, mk, var

# microcode opcode -> 名字。未列出的会显示成 op<N>，方便排查新版本新增的指令。
OPMAP = {
    M.m_add: "add", M.m_sub: "sub", M.m_mul: "mul",
    M.m_or: "or", M.m_and: "and", M.m_xor: "xor",
    M.m_bnot: "not", M.m_neg: "neg",
    M.m_shl: "shl", M.m_shr: "shr", M.m_sar: "sar",
    M.m_ldx: "ldx", M.m_stx: "stx",
    M.m_call: "call", M.m_icall: "icall",
    M.m_cfadd: "cfadd", M.m_ofadd: "ofadd",
    M.m_cfshl: "cfshl", M.m_cfshr: "cfshr",
}

# 这些指令的语义不止"结果 = 运算(a, b)"，操作数位置另有含义，
# 所以单独构造节点，不做 size 推断。
_OPAQUE_OPS = ("ldx", "stx", "call", "icall")


def build_mop(mo, depth: int = 0) -> Node:
    """把操作数 mop_t 递归投影成 Node。"""
    if mo is None or depth > MAX_DEPTH:
        return Node("unknown", 8, (), "?", False)
    t = mo.t
    try:
        if t == M.mop_n:                        # 立即数
            return const(int(mo.nnn.value), mo.size)
        if t == M.mop_v:                        # 全局变量
            return var(f"g_{mo.g:x}", mo.size)
        if t == M.mop_r:                        # 寄存器
            return var(f"r{mo.r}", mo.size)
        if t in (M.mop_l, M.mop_S):             # 局部变量 / 栈变量
            return var(mo.dstr(), mo.size)
        if t == M.mop_a:                        # 取地址
            inner = build_mop(mo.a, depth + 1)
            return Node("addr", mo.size, (inner,), f"&{inner.text}", inner.pure)
        if t == M.mop_p:                        # 一对操作数（pair）
            parts = []
            for fld in ("a", "b"):
                try:
                    parts.append(build_mop(getattr(mo, fld), depth + 1))
                except Exception:
                    # pair 的字段在不同 IDA 版本上名字略有差异，取不到就跳过
                    pass
            return mk("pair", mo.size, *parts)
        if t == M.mop_d:                        # 嵌套指令
            return build_ins(mo.d, depth + 1)
    except Exception:
        pass
    # 兜底：保留可读文本，标记为不纯（不改写）
    return Node("other", getattr(mo, "size", 8), (), mo.dstr(), False)


def build_ins(ins, depth: int = 0) -> Node:
    """把一条指令 minsn_t 投影成 Node。"""
    op = OPMAP.get(ins.opcode, f"op{ins.opcode}")
    a = build_mop(ins.l, depth + 1)
    b = build_mop(ins.r, depth + 1)
    d = build_mop(ins.d, depth + 1)
    # 位宽取目的操作数；取不到就退化成操作数里最大的那个
    size = d.size if getattr(d, "size", 0) else max(a.size, b.size, 1)

    if op in _OPAQUE_OPS:
        return Node(op, size, (a, b, d), f"{op}(...)", False)
    if op in ("not", "neg"):                    # 单目
        return mk(op, size, a)
    return mk(op, size, a, b)


__all__ = ["OPMAP", "build_mop", "build_ins"]
