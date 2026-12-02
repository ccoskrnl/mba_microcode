# -*- coding: utf-8 -*-
"""扫描结果列表（chooser）。

一个 chooser 就是一个可排序/可搜索的表格窗口：
    EA           命中指令地址
    Pattern      命中的模式名
    Pure         操作数是否纯（no 的改写风险更高）
    Expression   简化前的表达式（microcode 文本形式）

双击某行跳到对应地址，方便回到反汇编核对。
"""
from __future__ import annotations

import ida_kernwin


class MbaChooser(ida_kernwin.Choose):
    """把 scan() 的 hits 列表显示成表格。"""

    def __init__(self, title, hits):
        ida_kernwin.Choose.__init__(
            self, title,
            [["EA", 12], ["Pattern", 14], ["Pure", 6], ["Expression", 90]],
            flags=0)
        self.hits = hits

    def OnGetSize(self):
        return len(self.hits)

    def OnGetLine(self, n):
        hit = self.hits[n]
        return [hit["ea"], hit["pattern"],
                "yes" if hit["pure"] else "no", hit["before"]]

    def OnSelectLine(self, n):
        """双击跳转；地址解析失败（异常数据）时静默忽略。"""
        try:
            ida_kernwin.jumpto(int(self.hits[n]["ea"], 16))
        except Exception:
            pass


def show_hits(report):
    """弹出结果列表；无界面环境（idalib/批处理）下只打印一行。"""
    title = (f"MBA hits: {report['func']} "
             f"({report['scope']}, {len(report['hits'])})")
    try:
        MbaChooser(title, report["hits"]).Show()
    except Exception as exc:
        print(f"[mba] UI 不可用: {exc}")
