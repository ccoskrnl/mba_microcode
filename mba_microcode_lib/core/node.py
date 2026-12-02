# -*- coding: utf-8 -*-
"""简化 AST：把 microcode 表达式投影成不可变树。

为什么不直接比较 microcode：mba 里是 DAG，同一个 minsn_t 可能被多处共享，
`equal_mops()` 对 mop_d 也不可靠（同一个表达式有时返回 False）。
统一投影成 Node 树以后，比较就是结构比较，稳定得多。
"""
from __future__ import annotations

from dataclasses import dataclass

from ..config import COMMUTATIVE, IMPURE_OPS


@dataclass(frozen=True)
class Node:
    """一个运算节点。

    frozen 让它可哈希、且相等性 = 结构相等（op/size/args/text/pure 全一致）。

    字段
    ----
    op     运算名：const / var / add / sub / or / and / xor / ...
    size   位宽（字节）
    args   子节点元组；叶子节点里存常量值或变量名
    text   展示串，形如 ``(sub (or x y) (and x y))``
    pure   操作数里没有 call/icall/ldx/stx 时为 True，逐层传播
    """

    op: str
    size: int
    args: tuple = ()
    text: str = ""
    pure: bool = True

    def key(self):
        """结构键，用于跨 mba 比较两个表达式是否等价（可哈希）。"""
        return (self.op, self.size, tuple(
            a.key() if isinstance(a, Node) else a for a in self.args))


def render(op: str, args) -> str:
    """生成展示串：节点用它的 text，叶子（常量值/变量名）直接 str()。"""
    return f"({op} " + " ".join(
        a.text if isinstance(a, Node) else str(a) for a in args) + ")"


def _sort_key(a):
    """可交换运算的参数排序键（用 key() 的 repr，稳定且与类型无关）。"""
    return repr(a.key() if isinstance(a, Node) else a)


def mk(op: str, size: int, *args) -> Node:
    """构造运算节点。

    两件事值得注意：
    1. text 在排序**之前**生成，所以展示串保持原始操作数顺序，便于对照反汇编；
    2. 可交换运算会排序参数，于是 or(x, y) 与 or(y, x) 的 key() 相同，
       模式匹配只需要写一种形态。
    """
    text = render(op, args)
    pure = op not in IMPURE_OPS and all(
        a.pure for a in args if isinstance(a, Node))
    if op in COMMUTATIVE and len(args) == 2:
        args = tuple(sorted(args, key=_sort_key))
    return Node(op, size, args, text, pure)


def const(value: int, size: int = 8) -> Node:
    """常量叶子。"""
    return Node("const", size, (value,), f"{value:#x}", True)


def var(name: str, size: int = 8) -> Node:
    """变量叶子（全局变量、寄存器、栈变量都用它表示）。"""
    return Node("var", size, (name,), name, True)
