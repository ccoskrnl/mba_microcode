# -*- coding: utf-8 -*-
"""旧版一次性改写接口（apply_function）。

保留原因：DEVELOPMENT.md 里还把它当作手工调试入口，控制台可以
``apply_function(here(), dry_run=True)`` 先看会改哪些、再 dry_run=False 执行。
插件 UI 已经不用它了（现在走 transform/hooks.py 的反编译期改写）。

与新版 rewrite.py 的区别：
    * 只认 sub/add(or,and) 两种形态；
    * 逐条改完立刻 verify，失败回滚（新版也是逐条，但覆盖 4 种形态）；
    * 改完调 refresh_func_ctext()，ctree 已生成，伪代码不一定立刻变。
"""
from __future__ import annotations

import ida_funcs
import ida_hexrays as M

from ..core.mops import is_pure, same
from ..core.walk import iter_insns, nested_insns


def _flags_materialized(mba) -> bool:
    """函数里是否把标志位当成实体用了（cfadd/ofadd/cfshl/cfshr）。

    有的话说明这段代码依赖算术标志，把 or/and 换成 xor/add 可能改变标志语义，
    所以整个函数跳过——保守优先。
    """
    for ins in iter_insns(mba):
        if ins.opcode in (M.m_cfadd, M.m_ofadd, M.m_cfshl, M.m_cfshr):
            return True
    return False


def _peek(ins):
    """只看会不会命中，不改写；返回模式名或 None。"""
    if ins.opcode not in (M.m_sub, M.m_add):
        return None
    if ins.l.t != M.mop_d or ins.r.t != M.mop_d:
        return None
    left, right = ins.l.d, ins.r.d
    if left.opcode != M.m_or or right.opcode != M.m_and:
        return None
    # or/and 的操作数集合相同（允许左右互换）
    if not ((same(left.l, right.l) and same(left.r, right.r))
            or (same(left.l, right.r) and same(left.r, right.l))):
        return None
    return "or_and_sub" if ins.opcode == M.m_sub else "or_and_add"


def _try_rewrite(ins):
    """就地改写一条指令，返回模式名或 None。"""
    name = _peek(ins)
    if not name:
        return None
    left = ins.l.d
    ins.opcode = M.m_xor if name == "or_and_sub" else M.m_add
    ins.l.assign(left.l)
    ins.r.assign(left.r)
    return name


def _walk(ins, out):
    """递归收集所有"可安全改写"的指令（操作数纯 + 命中模式）。"""

    def ok(candidate):
        return (candidate.l.t == M.mop_d and candidate.r.t == M.mop_d
                and is_pure(candidate.l) and is_pure(candidate.r)
                and _peek(candidate))

    if ok(ins):
        out.append(ins)
    for mo in (ins.l, ins.r, ins.d):
        if mo is None:
            continue
        # call/icall 的左操作数是函数指针，动它会 INTERR，跳过
        if ins.opcode in (M.m_call, M.m_icall) and mo is ins.l:
            continue
        for sub in nested_insns(mo):
            _walk(sub, out)


def apply_function(ea, dry_run=True):
    """把命中（两种形态）的 MBA 改写成简化形式。dry_run=True 只报告。"""
    if not M.init_hexrays_plugin():
        print("[mba] Hex-Rays 不可用")
        return
    func = ida_funcs.get_func(ea)
    if not func:
        print(f"[mba] {ea:#x} 不在函数里")
        return

    cf = M.decompile(func.start_ea)
    mba = cf.mba
    if _flags_materialized(mba):
        print("[mba] 函数里出现 cfadd/ofadd/cfshl/cfshr，保守起见不改写")
        return

    candidates = []
    for ins in iter_insns(mba):
        _walk(ins, candidates)
    print(f"[mba] rewritable={len(candidates)} dry_run={dry_run}")
    for ins in candidates:
        print(f"  {ins.ea:#x} {_peek(ins)}")

    if dry_run or not candidates:
        return

    kept, reverted = [], []
    for ins in candidates:
        saved_opcode = ins.opcode
        saved_l, saved_r = M.mop_t(), M.mop_t()
        saved_l.assign(ins.l)
        saved_r.assign(ins.r)

        name = _try_rewrite(ins)
        if not name:
            continue
        try:
            ok = mba.verify(True)
        except Exception:
            ok = False
        if ok:
            kept.append((hex(ins.ea), name))
        else:
            ins.opcode = saved_opcode
            ins.l.assign(saved_l)
            ins.r.assign(saved_r)
            reverted.append((hex(ins.ea), name))

    print(f"[mba] kept={len(kept)} reverted={len(reverted)}")
    for ea_hex, name in kept:
        print(f"  kept {ea_hex} {name}")
    for ea_hex, name in reverted:
        print(f"  revert {ea_hex} {name} (verify failed)")

    if kept:
        try:
            cf.refresh_func_ctext()
            print("[mba] 伪代码已刷新")
        except Exception as exc:
            print(f"[mba] refresh 失败: {exc}")
