# -*- coding: utf-8 -*-
"""插件常量。

集中放在这里的理由：动作 ID 既要在注册时用（plugin.py），又要在右键菜单
挂接时用（ui/actions.py）。两处各写一份字符串容易出现"改了 ID 菜单就没了"
这类难查的问题，所以只在这里定义一次。
"""
from __future__ import annotations

# ---------------------------------------------------------------- 插件元信息
VERSION = "2.2"
WANTED_NAME = "MBA microcode"
COMMENT = "MBA microcode detector + decompile-time rewrite"
HELP = "Ctrl-Shift-M: scan; Ctrl-Shift-R: rewrite toggle"

# ---------------------------------------------------------------- 日志
# Output window 里所有输出都带这个前缀，方便过滤
PREFIX = "[mba]"

# ---------------------------------------------------------------- 动作 ID
ACTION_FUNC = "mba_scan_func"        # 扫当前函数
ACTION_BLOCK = "mba_scan_block"      # 扫当前块
ACTION_ALL = "mba_scan_all"          # 扫全库（写 JSON）
ACTION_REWRITE = "mba_rewrite_toggle"  # 反编译期改写开关

# 注册/卸载/挂菜单都要遍历这份清单，别再手写元组
ALL_ACTIONS = (ACTION_FUNC, ACTION_BLOCK, ACTION_ALL, ACTION_REWRITE)

HOTKEY_SCAN = "Ctrl-Shift-M"
HOTKEY_REWRITE = "Ctrl-Shift-R"
REWRITE_MENU_PATH = "Edit/Plugins/"

# ---------------------------------------------------------------- 全库扫描
DEFAULT_JSON_NAME = "mba_report.json"
JSON_DIALOG_TITLE = "Save MBA scan JSON"

# ---------------------------------------------------------------- 表达式分类
# 可交换运算：mk() 会对这两个参数排序，于是 or(x,y) 与 or(y,x) 结构相等
COMMUTATIVE = {"or", "and", "xor", "add", "mul"}

# 非纯运算：操作数里出现这些就不算 pure，改写时直接跳过（怕副作用被合并/丢失）
IMPURE_OPS = {"call", "icall", "ldx", "stx", "jmp", "ijmp", "ret"}

# 借标志位的运算：函数里只要出现，整个函数都不改写（保守策略）
FLAG_OPS = {"cfadd", "ofadd", "cfshl", "cfshr"}

# 递归深度上限。microcode 是 DAG，正常表达式不会这么深，
# 设上限只是防止异常输入把插件拖死。
MAX_DEPTH = 64

# 二分查找/遍历的日志里每扫多少个函数刷新一次等待框
SCAN_PROGRESS_STEP = 25
