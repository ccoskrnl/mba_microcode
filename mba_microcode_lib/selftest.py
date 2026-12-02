# -*- coding: utf-8 -*-
"""自测：只用合成 AST，不需要 IDA 数据库。

运行方式（IDA 的 Python 控制台）：

    import mba_microcode_lib.selftest as t
    t.selftest()

关注点是**操作数顺序**：``mk()`` 会对可交换运算排序，所以匹配器必须
"两侧都认"。用例同时覆盖"自然顺序"和"被打乱顺序"两种构造，
外加必须**不命中**的反例。
"""
from __future__ import annotations

from .core.node import const, mk, var
from .core.patterns import rewrite_ast


def _cases():
    """构造 (说明, 语法树, 期望模式名, 化简后的运算名) 列表。"""
    a, b = var("a"), var("b")
    or_ab = mk("or", 8, a, b)
    and_ab = mk("and", 8, a, b)
    xor_ab = mk("xor", 8, a, b)
    add_ab = mk("add", 8, a, b)
    twice_and = mk("mul", 8, const(2), and_ab)

    return [
        # 减法不可交换：or 在左、and 在右（两个操作数各自顺序随意）
        ("or_and_sub", mk("sub", 8, or_ab, and_ab), "or_and_sub", "xor"),
        ("or_and_sub (operands swapped)",
         mk("sub", 8, mk("or", 8, b, a), mk("and", 8, b, a)), "or_and_sub", "xor"),
        # 加法可交换：两种左右顺序都要命中
        ("or_and_add", mk("add", 8, or_ab, and_ab), "or_and_add", "add"),
        ("or_and_add (swapped)",
         mk("add", 8, and_ab, or_ab), "or_and_add", "add"),
        # 2*(x&y) 与 (x&y)*2 都要认
        ("add_xor_2and", mk("add", 8, xor_ab, twice_and), "add_xor_2and", "add"),
        ("add_xor_2and (swapped)",
         mk("add", 8, twice_and, xor_ab), "add_xor_2and", "add"),
        ("add_xor_2and (2 on the right)",
         mk("add", 8, xor_ab, mk("mul", 8, and_ab, const(2))),
         "add_xor_2and", "add"),
        # 减法：加数在左、乘积在右
        ("sub_add_2and", mk("sub", 8, add_ab, twice_and), "sub_add_2and", "xor"),
        ("sub_add_2and (2 on the right)",
         mk("sub", 8, add_ab, mk("mul", 8, and_ab, const(2))),
         "sub_add_2and", "xor"),
    ]


def _negatives():
    """这些形态不该命中（化简会算错）。"""
    a, b = var("a"), var("b")
    or_ab = mk("or", 8, a, b)
    and_ab = mk("and", 8, a, b)
    return [
        # (x&y) - (x|y) = -(x^y)，不能化简成 x^y
        ("and_or_sub", mk("sub", 8, and_ab, or_ab)),
        # 乘数不是 2：属于 MBA，但不在注册表里
        ("add_xor_3and", mk("add", 8, mk("xor", 8, a, b),
                            mk("mul", 8, const(3), and_ab))),
    ]


def selftest() -> bool:
    """跑固定用例，全部通过返回 True。"""
    ok = True

    for name, tree, want, want_op in _cases():
        new, names = rewrite_ast(tree)
        good = want in names and new.op == want_op
        ok = ok and good
        print(f"  [{'PASS' if good else 'FAIL'}] {name}: {names} -> {new.text}")

    for name, tree in _negatives():
        new, names = rewrite_ast(tree)
        good = not names
        ok = ok and good
        print(f"  [{'PASS' if good else 'FAIL'}] {name} (expect no hit): {names}")

    return ok
