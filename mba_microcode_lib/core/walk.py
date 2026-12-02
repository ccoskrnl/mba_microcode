# -*- coding: utf-8 -*-
"""microcode 遍历。

表达式在 microcode 里不是纯树：一条指令的操作数是 mop_t，而 mop_t 可以有
三种"里面还藏着指令"的形态：

    mop_d   直接挂一条 minsn_t        （最常见，a + (b & c) 的右半边）
    mop_f   调用参数列表 f.args       （! 早期版本只看了 mop_d，
                                        printf 参数里的 MBA 因此漏报）
    mop_p   一对操作数 pair.l/.r

block / mba 级的遍历在 iter_insns / block_containing 里。
"""
from __future__ import annotations

import ida_hexrays as M

from ..config import MAX_DEPTH


def iter_insns(mba):
    """按块顺序遍历 mba 里所有指令（不递归嵌套指令）。"""
    for i in range(mba.qty):
        block = mba.get_mblock(i)
        ins = block.head
        while ins:
            yield ins
            ins = ins.next


def block_containing(mba, ea):
    """找出包含地址 ea 的块。

    先按块区间 [start, end) 找；找不到再退回逐条指令比对 ea——
    光标停在块末尾/伪指令上时会出现区间包含但 ea 对不上的情况。
    """
    for i in range(mba.qty):
        block = mba.get_mblock(i)
        if block.start <= ea < block.end:
            return block
    for i in range(mba.qty):
        block = mba.get_mblock(i)
        ins = block.head
        while ins:
            if ins.ea == ea:
                return block
            ins = ins.next
    return None


def nested_insns(mo, depth: int = 0):
    """从一个操作数里取出所有直接嵌套的 minsn_t（不含更深层）。"""
    if mo is None or depth > MAX_DEPTH:
        return
    try:
        if mo.t == M.mop_d and mo.d is not None:
            yield mo.d
        elif mo.t == M.mop_f and mo.f is not None:
            for arg in mo.f.args:
                yield from nested_insns(arg, depth + 1)
        elif mo.t == M.mop_p:
            pair = mo.pair
            yield from nested_insns(pair.l, depth + 1)
            yield from nested_insns(pair.r, depth + 1)
    except Exception:
        # 某些目标架构/版本上 pair、mcallinfo 的字段不可访问，跳过即可
        return


def iter_nested_insns(ins, depth: int = 0):
    """递归遍历一条指令自身 + 它内部所有嵌套指令。

    注意第一条 yield 的就是 ins 本身，调用方（如改写）通常先处理自己再下钻。
    """
    yield ins
    if depth > MAX_DEPTH:
        return
    for mo in (ins.l, ins.r, ins.d):
        for sub in nested_insns(mo):
            yield from iter_nested_insns(sub, depth + 1)
