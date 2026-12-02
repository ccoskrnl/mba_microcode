# -*- coding: utf-8 -*-
"""MBA 模式注册表（AST 级）。

一个模式就是一个"匹配器函数"：输入 Node，命中返回 ``(模式名, 化简后的 Node)``，
未命中返回 None。检测（scanner）和自测（selftest）都从 PATTERNS 里取，
新增模式只要写函数 + 加进列表，不用改别处。

当前收录
--------
================  ======================  =========
名字              模式                    化简为
================  ======================  =========
or_and_sub        (x | y) - (x & y)       x ^ y
or_and_add        (x | y) + (x & y)       x + y
add_xor_2and      (x ^ y) + 2*(x & y)     x + y
sub_add_2and      (x + y) - 2*(x & y)     x ^ y
================  ======================  =========

与顺序无关
----------
``core.node.mk()`` 会对可交换运算（or/and/xor/add/mul）排序参数，所以
``(x|y)+(x&y)`` 在树上可能表现成 ``(x&y)+(x|y)``、``2*(x&y)`` 可能表现成
``(x&y)*2``。匹配器因此**不假设左右位置**：用 ``_find_operands`` / ``_times_two``
按运算名去两侧找，只有减法这种不可交换的运算才要求固定顺序。

（v2.1 的匹配器按"or/add 在左、常数 2 在左"写，被上面的排序打乱后，
检测报告只出 ``or_and_sub``；v2.2 改成按运算名找，并补了四种模式的回归用例。）
"""
from __future__ import annotations

from .node import Node, mk, render


def _is(n, op: str, nargs: int = 2) -> bool:
    """n 是否是 op 运算且参数个数为 nargs。"""
    return isinstance(n, Node) and n.op == op and len(n.args) == nargs


def _find_operands(n, op_a: str, op_b: str):
    """在二操作数节点里找 ``(op_a 节点, op_b 节点)``，两个方向都试。

    可交换运算的参数会被 mk() 排序，按位置判断会漏匹配，所以按运算名找。
    返回 ``(op_a, op_b)``，不是二操作数节点或两个运算都不在时返回 None。
    """
    if not isinstance(n, Node) or len(n.args) != 2:
        return None
    first, second = n.args
    if _is(first, op_a) and _is(second, op_b):
        return first, second
    if _is(first, op_b) and _is(second, op_a):
        return second, first
    return None


def _times_two(n):
    """识别 ``2*(x & y)`` / ``(x & y)*2``，返回其中的 and 节点。

    找的是"乘以常数 2"这个结构，所以只有一侧是常数 2 时才算命中；
    常数被排序到左右哪一侧都行。

    注意 ``_is(x, "const", 1)``：常量节点只有一个参数（值），
    用默认的 nargs=2 会永远判 False——v2.1 的 ``p_add_xor_2and`` 就踩了这个坑。
    """
    if not _is(n, "mul"):
        return None
    first, second = n.args
    if _is(second, "const", 1) and second.args[0] == 2:
        first, second = second, first       # 常数在右侧时换到左边，统一处理
    if _is(first, "const", 1) and first.args[0] == 2 and _is(second, "and"):
        return second
    return None


def p_or_and_sub(n):
    """(x|y) - (x&y) -> x^y

    减法不可交换，所以 or 必须在左、and 在右
    （``(x&y)-(x|y)`` 等于 ``-(x^y)``，是另一个式子，不能化简成 x^y）。
    or/and 的两个操作数集合相同即可，顺序随意（mk 已排序）。
    """
    if _is(n, "sub") and _is(n.args[0], "or") and _is(n.args[1], "and"):
        left, right = n.args
        if left.args == right.args and left.size == right.size:
            return "or_and_sub", mk("xor", n.size, *left.args)


def p_or_and_add(n):
    """(x|y) + (x&y) -> x+y（add 可交换，or/and 谁在左都行）"""
    if not _is(n, "add"):
        return None
    found = _find_operands(n, "or", "and")
    if not found:
        return None
    or_node, and_node = found
    if or_node.args == and_node.args and or_node.size == and_node.size:
        return "or_and_add", mk("add", n.size, *or_node.args)
    return None


def p_add_xor_2and(n):
    """(x^y) + 2*(x&y) -> x+y（两部分谁在左都行）"""
    if not _is(n, "add"):
        return None
    found = _find_operands(n, "xor", "mul")
    if not found:
        return None
    xor_node, mul_node = found
    and_node = _times_two(mul_node)
    if (and_node and and_node.size == n.size
            and and_node.args == xor_node.args):
        return "add_xor_2and", mk("add", n.size, *xor_node.args)
    return None


def p_sub_add_2and(n):
    """(x+y) - 2*(x&y) -> x^y（减法不可交换：加数在左、乘积在右）"""
    if not _is(n, "sub"):
        return None
    add_node, mul_node = n.args
    if not (_is(add_node, "add") and _is(mul_node, "mul")):
        return None
    and_node = _times_two(mul_node)
    if (and_node and and_node.size == n.size
            and and_node.args == add_node.args):
        return "sub_add_2and", mk("xor", n.size, *add_node.args)
    return None


# 顺序即匹配优先级（第一个命中的生效）
PATTERNS = [p_or_and_sub, p_or_and_add, p_add_xor_2and, p_sub_add_2and]

# 与 PATTERNS 一一对应的名字，供文档/日志引用
PATTERN_NAMES = ["or_and_sub", "or_and_add", "add_xor_2and", "sub_add_2and"]


def rewrite_ast(node, limit: int = 64):
    """自底向上应用注册表，返回 ``(新树, 命中的模式名列表)``。

    先递归处理子节点，再尝试改写当前节点；改写成功后对新结果继续尝试，
    直到不再命中（例如 (x|y)-(x&y) 化简成 x^y 后还可能参与外层模式）。
    """
    hits = []

    def rec(n, depth):
        if not isinstance(n, Node) or depth > limit:
            return n
        # 先修子树，再用修好的子树构造当前节点
        args = tuple(rec(a, depth + 1) if isinstance(a, Node) else a
                     for a in n.args)
        # 这里直接构造而不用 mk()：不想重排参数、也不想重算 pure，
        # 保持原树形态，便于命中日志和原表达式对照
        cur = Node(n.op, n.size, args, render(n.op, args), n.pure)
        for pattern in PATTERNS:
            result = pattern(cur)
            if result:
                hits.append(result[0])
                return rec(result[1], depth + 1)
        return cur

    return rec(node, 0), hits
