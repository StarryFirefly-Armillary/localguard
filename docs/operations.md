# 环境诊断与可写工作库

LocalGuard 默认把状态和审查记录写到配置中的 `data_dir`。如果该目录被系统保护、只读或不可写，工具不会静默切换到别的位置；必须显式指定一个可写工作库。

本文命令均在 Windows PowerShell 中执行。把 `<config>`、`<allowed local directory>` 替换为你自己的值；不要把生产 `data_dir` 当作临时工作库。

## 1. 只读诊断

两种 `--config` 位置都可用：

```powershell
python -m localguard --config <config> doctor --json
python -m localguard doctor --config <config> --json
```

`doctor --json` 只读取配置和文件状态，不创建数据目录、不启动模型、不执行写探针。输出包含 allowed roots、`data_dir`、数据库 / WAL / SHM 状态、扫描器二进制状态、模型 tier / 文件状态，以及 `write_status=unknown`。

需要实际验证写入能力时，必须显式执行：

```powershell
python -m localguard doctor --config <config> --probe-write
```

该命令会在 `data_dir` 创建并删除一个临时文件，然后返回清理结果。失败时返回 `residual_path`（如有残留）和系统临时工作库示例命令。

### `write_status` 含义

| 值 | 含义 |
| --- | --- |
| `unknown` | 尚未验证写入权限；只读诊断不会假装知道是否可写。 |
| `verified_writable` | 显式写探针成功，临时文件已清理。 |
| `verified_unwritable` | 显式写探针失败；不得使用当前 `data_dir`。 |

不要把 `os.access()` 或文件属性当作实际可写证明。只有 `--probe-write` 或 UI 的“测试写入权限”按钮会改变状态。

### 示例 JSON

```json
{
  "kind": "localguard_doctor",
  "write_status": "unknown",
  "write_probe": null,
  "writable_hint": "Use a system temporary working directory, for example: python -m localguard --config \"<config>\" audit --data-dir \"<temp>/localguard-work\" \"<target>\"",
  "database": {
    "integrity_check": {
      "exists": true,
      "result": "ok",
      "scope": "base_file_only",
      "ignores_uncheckpointed_wal": true
    }
  },
  "model": {
    "tier": "rules",
    "status": "not_required",
    "started": false
  }
}
```

## 2. 完整性检查范围

`integrity_check` 只覆盖基础数据库文件：

- `scope` 固定为 `base_file_only`
- `ignores_uncheckpointed_wal` 固定为 `true`
- 当 WAL 文件非空时，报告增加 `wal_note`，说明检查不覆盖未 checkpoint 的 WAL 内容

因此 `integrity=ok` 不等于整个 WAL 已验证。UI 会显示 `integrity=ok（仅基础文件）` 或同等提示。

## 3. `audit` / `ui` / `mcp` 的显式工作库

三种入口都支持 `--data-dir <path>`。它的行为：

1. 目录不存在时创建；
2. 必须通过写探针；
3. 覆盖配置中的 `data_dir`；
4. 失败时明确报错，不静默回退到配置中的生产库。

```powershell
$ConfigPath = '<config>'
$WorkDir = Join-Path $env:TEMP 'localguard-work'
$Target = '<allowed local directory>'

# 命令行审查
python -m localguard --config $ConfigPath audit $Target --data-dir $WorkDir --scanners patterns --no-dependencies --model-tier rules

# 自带 UI（仅监听 127.0.0.1）
python -m localguard --config $ConfigPath ui --port 8765 --data-dir $WorkDir

# MCP Server（stdio；stdout 仅协议数据）
python -m localguard --config $ConfigPath mcp --data-dir $WorkDir
```

`mcp` 的启动/参数错误写到 stderr，不会污染 stdout 的 MCP 协议流。

## 4. 生产库只读时怎么办

先确认问题：

```powershell
python -m localguard --config $ConfigPath doctor --json
python -m localguard doctor --config $ConfigPath --probe-write
```

再使用系统临时工作库运行对应入口：

```powershell
$ConfigPath = '<config>'
$Target = '<allowed local directory>'
$WorkDir = Join-Path $env:TEMP 'localguard-work'

python -m localguard --config $ConfigPath audit $Target --data-dir $WorkDir --scanners patterns --no-dependencies --model-tier rules
python -m localguard --config $ConfigPath ui --port 8765 --data-dir $WorkDir
python -m localguard --config $ConfigPath mcp --data-dir $WorkDir
```

如果不想重复输入，可以在 shell 会话里先设置 `$WorkDir`，后续命令直接复用。不要用生产 `data_dir` 作为 `--data-dir` 的值。

## 5. UI 与 MCP 的只读诊断

### 自带 UI

“本地运行环境”面板显示 data_dir、数据库状态、scanner 可用性、模型 tier / 文件状态和 `started=false`。页面加载只调用只读诊断；只有点击“测试写入权限”才会执行写探针。未验证前显示：

> 尚未验证写入权限；如果测试失败，请使用系统临时工作库。

### MCP `doctor`

MCP 工具 `doctor` 是只读工具：

- 返回 `diagnostics.collect(config)` 的结果；
- 返回 `write_status=unknown`；
- 不执行写探针、不启动模型、不修改配置或数据库；
- 需要写入验证时，引导用户使用 CLI `doctor --probe-write` 或 UI 的“测试写入权限”按钮。

MCP 客户端不要把 `write_status=unknown` 当作“可写”或“不可写”的结论。

## 相关文档

- [README](../README.md)
- [训练指南](TRAINING.md)
- [状态说明](STATUS.md)
