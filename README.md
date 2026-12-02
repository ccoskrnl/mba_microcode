# MBA Microcode —— IDA 插件

在 Hex-Rays **microcode** 层识别 MBA（Mixed Boolean-Arithmetic）模式，
并可选地在反编译过程中改写，让 F5 的伪代码直接显示化简结果。

- 入口：[mba_microcode.py](mba_microcode.py)（安装到 plugins 根目录）
- 实现：[mba_microcode_lib/](mba_microcode_lib/)（子目录，按层拆分）
- 开发文档：[DEVELOPMENT.md](DEVELOPMENT.md)
- 平台：IDA 9.x + Hex-Rays（IDAPython，无需编译）
- 实测：`log.dll`、`mba_test*.exe`、`mba_all*.exe`

## 1. 安装

把**两个**路径一起复制到 IDA 的插件目录：

```
%APPDATA%\Hex-Rays\IDA Pro\plugins\
    mba_microcode.py          ← 入口（必须是 plugins 根目录下的 .py）
    mba_microcode_lib\        ← 实现包（整个目录）
```

> 为什么不是一个文件：IDA 会把 plugins 根目录下的每个 `*.py` 都当成插件，
> 要求导出 `PLUGIN_ENTRY()`，但**子目录不会被当成插件**。所以入口留一个薄壳，
> 其余代码全部放进 `mba_microcode_lib/`。

重启 IDA。`Edit → Plugins` 里出现 **MBA microcode**。

### 1.1 代码结构

```
mba_microcode.py            入口：sys.path 引导 + 导出 PLUGIN_ENTRY
mba_microcode_lib/
├─ config.py                动作 ID、热键、算子分类、版本
├─ state.py                 改写开关（全局状态）
├─ util.py                  日志
├─ core/                    microcode → AST → 模式匹配（不碰 UI）
│  ├─ node.py               Node 树 + mk/const/var
│  ├─ builder.py            mop_t / minsn_t → Node
│  ├─ walk.py               块/指令/嵌套指令遍历
│  ├─ mops.py               操作数判定（pure / same / AC 比较）
│  └─ patterns.py           四个模式的注册表
├─ scanner.py               扫描：函数 / 块 / 全库（+ JSON）
├─ transform/
│  ├─ rewrite.py            原子改写（verify + 回滚）
│  ├─ hooks.py              mba_maturity 钩子
│  ├─ toggle.py             开关 + 刷新伪代码
│  └─ legacy.py             旧版 apply_function（仅作参考）
├─ ui/
│  ├─ chooser.py            结果列表
│  └─ actions.py            动作 handler + 右键菜单
├─ plugin.py                plugin_t 生命周期
└─ selftest.py              合成 AST 自测
```

细节见 [DEVELOPMENT.md](DEVELOPMENT.md)。

## 2. 使用

### 2.1 快捷键

| 热键 | 作用 |
|---|---|
| `Ctrl-Shift-M` | 扫描：Yes=整个函数，No=当前块 |
| `Ctrl-Shift-R` | **开关反编译期改写**（ON/OFF） |

> 打开改写后，当前函数的伪代码会重新生成；如果窗口没变，按 **F5**。
> Output window 里应出现：
> `[mba] v2.2 loaded; rewrite hook installed`
> `[mba] rewrite: N pattern(s) at maturity 9`

### 2.2 右键菜单

在反汇编窗口右键：

| 菜单项 | 作用 |
|---|---|
| `MBA scan: function` | 扫当前函数（同 Ctrl-Shift-M 的 Yes） |
| `MBA scan: current block` | 只扫光标所在块 |
| `MBA scan: whole database (JSON)` | 扫全库，写 JSON（可取消） |
| `MBA rewrite in pseudocode: ON/OFF` | 开关反编译期改写（同 Ctrl-Shift-R） |

也可以用 `Edit → Plugins → MBA rewrite in pseudocode: ON/OFF`。

### 2.3 结果列表

扫描后弹出 chooser：

```
EA            Pattern         Pure   Expression
0x1800a0d55   or_and_sub      yes    (sub (or slot_g 0x62F5...) (and ...))
```

- **双击**跳到对应地址；
- `Pure` = 操作数里没有 call/ldx/stx（改写更安全）。

### 2.4 JSON

`whole database` 会写：

```json
{"func":"<all>","scope":"database","hits":[
  {"ea":"0x1800a0d55","pattern":"or_and_sub","pure":true,
   "before":"(sub (or ...) (and ...))",
   "after":"(xor ...)"}]}
```

## 3. 支持的模式

| 名字 | 模式 | 化简为 |
|---|---|---|
| `or_and_sub` | `(x \| y) - (x & y)` | `x ^ y` |
| `or_and_add` | `(x \| y) + (x & y)` | `x + y` |
| `add_xor_2and` | `(x ^ y) + 2*(x & y)` | `x + y` |
| `sub_add_2and` | `(x + y) - 2*(x & y)` | `x ^ y` |

操作数顺序可交换：`(x|y)-(y&x)`、`(x&y)+(x|y)`、`(x&y)*2` 都命中。

> v2.2 修了一个老问题：`mk()` 会对可交换运算排序，v2.1 的匹配器按"or 在左、
> 常数 2 在左"写，导致 `Ctrl-Shift-M` 的报告只出 `or_and_sub`（F5 里却四种都能化简）。
> 现在匹配器按运算名找、不依赖左右位置，检测与改写两条路径都覆盖四种模式。
> 原因分析见 DEVELOPMENT.md 6.6。

## 4. 改写（让 F5 看到结果）

打开 `MBA rewrite in pseudocode` 后：

1. 当前函数被标记 dirty，重新反编译；
2. 在 `hxe_mba_maturity`（最终阶段）里改写 microcode；
3. 每条改写都 `mba.verify(True)`，失败则回滚并跳过；
4. 生成的伪代码直接显示化简结果。

### 实测

**`log.dll!LogInit`**：

```c
// 之前
((void (__fastcall *)(...))(slot_g | 0x62F5...) - (slot_g & 0x62F5...) ...)
// 之后
((void (__fastcall *)(...))(slot_g ^ 0xEF2CC7E6D0531FF4uLL))(a1: v5, a2: worker);
```

**四模式样本**：

```c
(v4 | M1) - (v4 & M1)   ->  v4 ^ M1
(v4 | M1) + (v4 & M1)   ->  v4 + M1
(v4 ^ M1) + 2*(v4 & M1) ->  v4 + M1
v4 + M1 - 2*(v4 & M1)   ->  v4 ^ M1
```

### 语义

- 只改 **IDA 内存里的 microcode**，不改二进制、不写 IDB；
- 每次反编译重新应用，关掉开关即恢复原样；
- 成功后 Hex-Rays 可能继续折叠常量（如 `M1 ^ M2`），这是正常现象。

## 5. 限制

1. 只覆盖上表四种模式；
2. 依赖 `mba_maturity` 时机（`>= MMAT_LVARS`），IDA 大版本升级需复验；
3. 改写失败会回滚，不会破坏数据库；
4. 扫描/改写都要求 Hex-Rays 可用（没装 decompiler 时插件会提示）；
5. 改写是"每次反编译重新应用"，不落盘、不写 IDB。

## 6. 排错

| 现象 | 原因 | 处理 |
|---|---|---|
| 插件没出现 | 文件不在 plugins 目录 / 只复制了入口没复制包 | 确认 `plugins\mba_microcode.py` **和** `plugins\mba_microcode_lib\` 都在，重启 IDA |
| `No module named mba_microcode_lib` | 只复制了 `mba_microcode.py` | 把整个 `mba_microcode_lib\` 目录一起复制 |
| Output 里没有 `v2.2 loaded` | 装的是旧版单文件 | 删掉旧的 `mba_microcode.py`，用本仓库的入口 + 包覆盖，重启 |
| `Hex-Rays 不可用` | 没有 decompiler | 安装 Hex-Rays |
| 扫不到 | 该函数没有 MBA，或表达式在未遍历的 mop 里 | 换函数；看开发文档的遍历范围 |
| 命中了但模式名不对 | 只有 `or_and_sub` 要求 or 在左 | 见第 3 节；`(x&y)-(x\|y)` 是 `-(x^y)`，本就不该命中 |
| 改写开关无效 | 没按 F5 / 光标不在函数里 | `Ctrl-Shift-R` 后按 F5；弹窗会提示函数名 |
| 改写后伪代码没变 | 模式不匹配 / verify 回滚 | 看 Output 的 `[mba] rewrite skipped` |
| 只有扫描结果、没有改写 | 改写默认是**关**的 | 按 `Ctrl-Shift-R` 打开，再 F5 |

### 确认改写是否真的生效

1. Output window 里看到：
   ```
   [mba] v2.2 loaded; rewrite hook installed
   [mba] rewrite ON
   [mba] rewrite: 3 pattern(s) at maturity 9
   ```
2. 伪代码里 `|`、`&`、`-` 变成 `^` 或 `+`；
3. 关掉开关再 F5，应恢复原样。

