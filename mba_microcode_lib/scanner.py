# -*- coding: utf-8 -*-
"""扫描（只读）：找出 MBA 命中并汇报。

三个入口：
    scan(ea, "function")   当前函数
    scan(ea, "block")      光标所在块
    scan_all()             全库（逐个函数反编译，结果写 JSON）

扫描不修改 microcode，所以不需要 verify；改写见 transform/ 包。
"""
from __future__ import annotations

import json

import ida_funcs
import ida_hexrays as M
import ida_kernwin

from .config import (
    DEFAULT_JSON_NAME, JSON_DIALOG_TITLE, MAX_DEPTH, SCAN_PROGRESS_STEP,
)
from .core.builder import build_ins
from .core.node import Node
from .core.patterns import PATTERNS
from .core.walk import block_containing, iter_insns, nested_insns
from .state import is_rewrite_enabled
from .transform.toggle import set_rewrite_enabled
from .ui.chooser import show_hits


def decompile_func(ea):
    """反编译 ea 所在函数，返回 cfunc 或 None（失败时打印原因）。"""
    if not M.init_hexrays_plugin():
        print("[mba] Hex-Rays 不可用")
        return None
    func = ida_funcs.get_func(ea)
    if not func:
        print(f"[mba] {ea:#x} 不在函数里")
        return None
    try:
        return M.decompile(func.start_ea)
    except Exception as exc:
        print(f"[mba] 反编译失败: {exc}")
        return None


def write_report(report, path):
    """把报告写成 JSON。ensure_ascii=False 让中文/表达式保持可读。"""
    with open(path, "w", encoding="utf-8") as fp:
        json.dump(report, fp, ensure_ascii=False, indent=2)


def _match_all(node, out, depth: int = 0):
    """在 node 及其所有子节点上跑注册表，收集 (模式名, 简化前, 简化后)。"""
    if not isinstance(node, Node) or depth > MAX_DEPTH:
        return
    for pattern in PATTERNS:
        result = pattern(node)
        if result:
            # 一个节点只记第一个命中的模式（优先级 = 注册表顺序）
            out.append((result[0], node, result[1]))
            break
    for arg in node.args:
        if isinstance(arg, Node):
            _match_all(arg, out, depth + 1)


def collect_hits(insns):
    """从一批指令里收集命中，按 (ea, 简化前文本) 去重。

    去重的原因：microcode 是 DAG，同一表达式会被多处引用，
    逐条遍历会重复报告同一个 ea。
    """
    raw = []
    for ins in insns:
        for mo in (ins.l, ins.r, ins.d):
            for sub in nested_insns(mo):
                found = []
                _match_all(build_ins(sub), found)
                for name, before, after in found:
                    raw.append({
                        "ea": hex(sub.ea),
                        "pattern": name,
                        "pure": before.pure,
                        "before": before.text,
                        "after": after.text,
                    })

    seen, uniq = set(), []
    for hit in raw:
        key = (hit["ea"], hit["before"])
        if key not in seen:
            seen.add(key)
            uniq.append(hit)
    return uniq


def _collect_insns(cf, ea, scope):
    """按 scope 取出要扫描的指令列表；块模式找不到块时返回 None。"""
    mba = cf.mba
    if scope != "block":
        return list(iter_insns(mba))

    block = block_containing(mba, ea)
    if not block:
        print(f"[mba] 找不到 {ea:#x} 所在块")
        return None

    insns, ins = [], block.head
    while ins:
        insns.append(ins)
        ins = ins.next
    return insns


def scan(ea, scope="function", out_json=None, show_ui=True, offer_rewrite=False):
    """扫描并汇报，返回报告 dict（失败返回 None）。

    参数
    ----
    scope          "function" 或 "block"
    out_json       给定时把报告写成 JSON
    show_ui        是否弹结果列表（chooser）
    offer_rewrite  有命中且改写开关还没开时，问一次要不要开启
    """
    cf = decompile_func(ea)
    if not cf:
        return None

    insns = _collect_insns(cf, ea, scope)
    if insns is None:
        return None

    func = ida_funcs.get_func_name(ida_funcs.get_func(ea).start_ea)
    report = {"func": func, "scope": scope, "hits": collect_hits(insns)}
    print(f"[{func}] scope={scope} hits={len(report['hits'])}")
    for hit in report["hits"]:
        print(f"  {hit['ea']} {hit['pattern']} pure={hit['pure']}")
        print(f"     {hit['before']}")
        print(f"  => {hit['after']}")

    if out_json:
        write_report(report, out_json)
        print(f"[json] {out_json}")

    if show_ui and report["hits"]:
        show_hits(report)

    # 只在交互式 IDA 里询问（idalib/批处理模式下 ask_yn 没有意义）
    if (offer_rewrite and report["hits"] and not is_rewrite_enabled()
            and ida_kernwin.is_idaq()):
        msg = "发现 %d 处 MBA。\n\n是否开启改写并刷新伪代码？" % len(report["hits"])
        if ida_kernwin.ask_yn(1, msg) == 1:
            set_rewrite_enabled(True)
    return report


def scan_all(out_json=None):
    """全库扫描，结果写 JSON；没指定路径就弹保存框。"""
    if not M.init_hexrays_plugin():
        print("[mba] Hex-Rays 不可用")
        return None
    if out_json is None:
        out_json = ida_kernwin.ask_file(1, DEFAULT_JSON_NAME, JSON_DIALOG_TITLE)
        if not out_json:
            return None

    hits = []
    qty = ida_funcs.get_func_qty()
    ida_kernwin.show_wait_box(f"MBA scan: 0/{qty}")
    try:
        for i in range(qty):
            if ida_kernwin.user_cancelled():
                print("[mba] cancelled")
                break
            func = ida_funcs.getn_func(i)
            try:
                cf = M.decompile(func.start_ea)
            except Exception:
                continue        # 单个函数反编译失败不影响整库扫描
            if not cf:
                continue
            hits.extend(collect_hits(list(iter_insns(cf.mba))))
            if i % SCAN_PROGRESS_STEP == 0:
                ida_kernwin.replace_wait_box(
                    f"MBA scan: {i}/{qty}, hits={len(hits)}")
    finally:
        ida_kernwin.hide_wait_box()

    report = {"func": "<all>", "scope": "database", "hits": hits}
    write_report(report, out_json)
    print(f"[mba] database hits={len(hits)} -> {out_json}")
    if hits:
        show_hits(report)
    return report
