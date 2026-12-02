# -*- coding: utf-8 -*-
"""IDA 界面：结果列表、动作 handler、右键菜单。

这一层是唯一直接和用户交互的部分，把 IDA API 的调用都收在这里，
测试/批处理时只导入 core + scanner 也不会拉起任何界面代码。
"""
from __future__ import annotations
