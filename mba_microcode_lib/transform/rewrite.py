# -*- coding: utf-8 -*-
"""microcode 原子改写。

改写一条指令的顺序非常关键，写反了会直接 INTERR：

    1. 先把要保留的操作数**拷贝**成新的 mop_t；
    2. 再改 opcode；
    3. 最后 assign 回去。

反例（先 ``ins.l.assign(x)`` 再取 ``ins.r``）会把 or/and 子树释放掉，
右操作数变成空，``mba.verify()`` 报 INTERR 50815。
"""
from __future__ import annotations

import ida_hexrays as M

from ..core.mops import const_value, matching_operands
from ..core.walk import iter_insns, iter_nested_insns
from ..util import log


def _save(ins):
    """备份一条指令可改的三个字段（opcode + 左右操作数）。"""
    return ins.opcode, M.mop_t(ins.l), M.mop_t(ins.r)


def _restore(ins, saved):
    """回滚到 _save() 时的状态。"""
    opcode, left, right = saved
    ins.opcode = opcode
    ins.l.assign(left)
    ins.r.assign(right)


def rewrite_one(ins):
    """尝试改写一条指令，返回命中的模式名；没有命中返回 None。

    只判断这一层（不递归子表达式），递归由 rewrite_mba 负责。
    四种形态见 core/patterns.py 的表。
    """
    # 只处理"左右都是嵌套指令"的二操作数指令
    if ins.l.t != M.mop_d or ins.r.t != M.mop_d:
        return None
    left, right = ins.l.d, ins.r.d

    # ---- 1) (x|y) - (x&y) -> x^y    2) (x|y) + (x&y) -> x+y
    if left.opcode == M.m_or and right.opcode == M.m_and:
        pair = matching_operands(left, right)
        if pair and ins.opcode == M.m_sub:
            x, y = M.mop_t(pair[0]), M.mop_t(pair[1])   # 先拷贝再覆盖
            ins.opcode = M.m_xor
            ins.l.assign(x)
            ins.r.assign(y)
            return "or_and_sub"
        if pair and ins.opcode == M.m_add:
            x, y = M.mop_t(pair[0]), M.mop_t(pair[1])
            ins.opcode = M.m_add
            ins.l.assign(x)
            ins.r.assign(y)
            return "or_and_add"

    # ---- 3) (x^y) + 2*(x&y) -> x+y  4) (x+y) - 2*(x&y) -> x^y
    # 乘法两侧都可能是常数 2，所以 (left, right) 两个方向都试
    for addend, product in ((left, right), (right, left)):
        if product.opcode != M.m_mul:
            continue
        if const_value(product.l) == 2:
            other = product.r
        elif const_value(product.r) == 2:
            other = product.l
        else:
            continue
        if other.t != M.mop_d or other.d.opcode != M.m_and:
            continue
        if addend.opcode not in (M.m_xor, M.m_add):
            continue
        pair = matching_operands(addend, other.d)
        if not pair:
            continue
        if ins.opcode == M.m_add and addend.opcode == M.m_xor:
            x, y = M.mop_t(pair[0]), M.mop_t(pair[1])
            ins.opcode = M.m_add
            ins.l.assign(x)
            ins.r.assign(y)
            return "add_xor_2and"
        if ins.opcode == M.m_sub and addend.opcode == M.m_add:
            x, y = M.mop_t(pair[0]), M.mop_t(pair[1])
            ins.opcode = M.m_xor
            ins.l.assign(x)
            ins.r.assign(y)
            return "sub_add_2and"
    return None


def rewrite_mba(mba, verbose: bool = False) -> int:
    """改写整个 mba，返回成功条数。

    每条改写单独 verify：一条失败只回滚它自己，不影响其它条，
    回滚后 mba 仍然一致。
    """
    # 先收集目标。共享 DAG 里同一个 ea 会出现多次，只改第一个实例，
    # 改非首个实例会 INTERR（见 DEVELOPMENT.md 踩坑 6.2）。
    targets, seen_ea = [], set()
    for ins in iter_insns(mba):
        for sub in iter_nested_insns(ins):
            if sub.l.t != M.mop_d or sub.r.t != M.mop_d:
                continue
            if sub.ea in seen_ea:
                continue
            seen_ea.add(sub.ea)
            targets.append(sub)

    applied, skipped = 0, 0
    for target in targets:
        saved = _save(target)
        name = rewrite_one(target)
        if not name:
            continue
        try:
            mba.verify(True)
        except Exception:
            _restore(target, saved)
            skipped += 1
            continue
        applied += 1
        if verbose:
            log(f"{target.ea:#x} {name}")

    if verbose and skipped:
        log(f"skipped {skipped} (verify failed, rolled back)")
    return applied
