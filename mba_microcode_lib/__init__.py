# -*- coding: utf-8 -*-
"""MBA microcode 插件实现包。

这个包不能直接放在 IDA 的 plugins 根目录下作为插件使用：
IDA 会把 plugins 根目录里的每个 ``*.py`` 都当成插件（要求有 ``PLUGIN_ENTRY``），
但目录本身是安全的，所以实现代码全部放在这里，入口是上一级的
``mba_microcode.py``。

模块划分
--------
=============  ==========================================================
config         常量：动作 ID、热键、算子分类、版本号
state          运行时状态：反编译期改写开关
util           日志输出等小工具
core/          microcode -> AST -> 模式匹配（不碰 IDA 界面）
scanner.py     扫描入口：函数 / 块 / 全库（+ JSON 报告）
transform/     改写：原子改写、verify 回滚、mba_maturity 钩子、旧版接口
ui/            结果列表 chooser、动作handler、右键菜单
plugin.py      plugin_t 生命周期（注册/卸载动作与钩子）
selftest.py    合成 AST 的自测（AC 等价用例）
=============  ==========================================================

数据流
------
    minsn_t/mop_t  --core.builder-->  Node 树
    Node 树        --core.patterns--> 命中 (模式名, 简化前, 简化后)
    minsn_t        --transform--   --> 就地改写 + mba.verify() 校验

依赖方向是单向的：core 不依赖 transform/ui，scan 依赖 core，
ui 依赖 scan，plugin 依赖 ui/transform。改任何一层都不会影响上层以外的东西。
"""
from __future__ import annotations

from .config import VERSION

__all__ = ["VERSION"]
