# -*- coding: utf-8 -*-
"""分析核心：microcode 表达式 -> AST -> 模式匹配。

这一层只做"读"，不修改 mba，也不碰任何 UI，
所以可以单独拿出来跑（见 selftest.py）。
"""
from __future__ import annotations

from .builder import build_ins, build_mop
from .node import Node, const, mk, render, var
from .patterns import PATTERN_NAMES, PATTERNS, rewrite_ast
from .walk import block_containing, iter_insns, iter_nested_insns, nested_insns

__all__ = [
    "Node", "const", "mk", "render", "var",
    "build_ins", "build_mop",
    "PATTERNS", "PATTERN_NAMES", "rewrite_ast",
    "iter_insns", "block_containing", "nested_insns", "iter_nested_insns",
]
