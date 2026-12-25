# winpath-doctor

[![CI](https://github.com/Fcp888/winpath-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Fcp888/winpath-doctor/actions/workflows/ci.yml)
[![License MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**Find out which `python` wins, why a new terminal disagrees, and what a PATH cleanup would change.**

Windows · No runtime dependencies · [中文说明](#中文说明)

![winpath-doctor offline HTML dashboard with fictional sample data](docs/report.png)

```text
> winpath-doctor which python
REGISTRY PATH    .com .exe .bat .cmd
   1 first    machine[3]     C:\Tools\Python312\python.exe
   2 shadowed user[2]        C:\Tools\Python313\python.exe
   3 shadowed user[4]        C:\Users\demo\AppData\Local\Microsoft\WindowsApps\python.exe  [possible Store alias]
PROCESS PATH    .com .exe .bat .cmd
   1 first    process[1]     C:\project\.venv\Scripts\python.exe
   2 shadowed process[4]     C:\Tools\Python312\python.exe
```

Illustrative output, shortened. A virtual environment can explain the difference. Inspect the current process before editing persistent settings.

## Start with a read-only check

From a local checkout in PowerShell, install into the active Python environment. The build uses setuptools. No administrator privileges are needed for normal scans.

```powershell
python -m pip install .
winpath-doctor scan
winpath-doctor which python
winpath-doctor scan --all-shadows --report report.html
winpath-doctor scan --profiles --markdown-out summary.md
winpath-doctor scan --json
```

Open `report.html` locally. Filter findings by severity, search paths, expand command chains, and compare raw registry values to effective entries. No server or external assets are required. Output files must be new. Treat reports, JSON, exports and backups as private. They may include account names, expanded variables and internal locations.

To run directly from source without installing, use `$env:PYTHONPATH = "src"` in the checkout, then `python -m winpath_doctor scan`.

| Command | Behavior |
| --- | --- |
| `scan` | Read both registry scopes and compare process PATH and PATHEXT. Check common tools such as Python, Node, Git, Java, GCC, VS Code and FFmpeg. |
| `scan --all-shadows` | Index other command names with multiple candidates. Keep the full ordered chain for each conflict. |
| `scan --markdown-out FILE` | Write a new GitHub-ready Markdown summary (variable lengths, shadow conflicts, invisible-character warnings, profile hints, escaped tables). |
| `scan --profiles` / `--profile PATH` | Opt-in **read-only static text scan** of PowerShell `$PROFILE` files (never executes scripts!) for `Set-Alias`/`New-Alias`/`function` shadows and `$env:Path` edits. |
| `which NAME` | Trace a command without running it. Try `npm` and `npm.cmd` separately. |
| `backup -o before.json` | Save raw strings, registry types, absent values, UTC time, hostname and SHA-256. |
| `clean [--scope user\|machine\|both] [--strip-quotes] [--strip-invisible]` | Preview PATH edits. The default scope is both. PATHEXT is left intact. |
| `rollback before.json [--scope user\|machine\|both]` | Verify the snapshot and preview the exact old and new values, including type changes and deletions. |
| `export --format ps1 -o session.ps1` | Generate a process-only script with the merged PATH and effective PATHEXT. Omit `-o` for stdout. |

Both `scan` and `which` accept `--json`, `--no-color` and `--include-network`, and console output ends with a plain-language next-step summary (distinguishing read-only checks from `--apply`). Use `-V` / `--version` to print the installed version. Network probes can contact remote hosts and stall. UNC and mapped network paths are skipped by default. Local links can still resolve remotely. Relative paths and device namespaces are skipped. Exit codes are `0` for success even with findings, `1` for no candidates in either view, and `2` for input or operational errors.

## Spot invisible characters in a pasted path

A path copied from Explorer can start with a left-to-right embedding mark. The drive letter then appears to be the first character, but Windows can treat the path as relative. A scan shows the mark in place and names its code point.

```text
WARN   machine[1]        invisible_char        Invisible characters in PATH: U+202A  \u202aD:\Software\jdk25\bin
```

Text, JSON and offline HTML reports identify Unicode format (`Cf`) and control (`Cc`) characters, including directional controls, zero-width joiners and the BOM (`U+FEFF`). JSON preserves the original values in the raw fields. If a control comes from an expanded variable or only appears in the current process, check that source.

```powershell
winpath-doctor clean --scope machine --strip-invisible
```

This previews the **full cleanup** for the selected scope. Ordinary cleanup leaves entries containing these characters untouched. With `--strip-invisible`, cleanup removes them from stored PATH entries before checking quotes, duplicates and missing directories. Spaces, accented letters and combining marks are preserved. Review the diff for intentional joiners in names or emoji before adding `--apply`. Rollback restores the exact original string, including hidden characters.

## Review, apply and undo

```powershell
winpath-doctor backup -o before.json
winpath-doctor clean --scope user --strip-quotes
# Only after reviewing the diff
winpath-doctor clean --scope user --strip-quotes --apply

winpath-doctor rollback before.json --scope user
# Only if the preview is correct
winpath-doctor rollback before.json --scope user --apply
```

- Both edit commands default to `--dry-run`. Only the full `--apply` flag enables writes. Restrict changes to `--scope user` if machine access is denied. No automatic elevation.
- Cleanup preserves the earliest comparable literal path, ignoring case, slash direction and trailing separators. It removes empty segments and missing directories on fixed drives. Review even a confirmed missing path if a tool will be reinstalled. An emptied value remains an empty string.
- Cleanup retains inaccessible paths and variable references when checking for missing directories. It only merges repeated variable expressions within a scope. Two distinct tokens expanding to the same directory today can diverge later. Quote removal skips semicolon-containing and variable-based paths.
- Each nonempty apply checks permissions, writes and verifies a full backup in `~/.winpath-doctor/backups/<UTC timestamp>.json`, checks for concurrent registry edits, writes the original types or restores the saved types, then reads back and broadcasts [WM_SETTINGCHANGE](https://learn.microsoft.com/en-us/windows/win32/winmsg/wm-settingchange). Restart the terminal host if its environment is stale. Existing shells retain their environment.
- Multi-value writes are **not atomic**. On failure the tool attempts to reverse its own completed writes, leaving concurrent edits alone. Keep the recovery file. A broadcast failure after verification leaves the saved edits in place.
- SHA-256 detects accidental changes. Anyone who edits a file can recompute it. Only restore trusted snapshots from the intended machine. The digest covers all fields except `sha256` using sorted compact ASCII JSON.
- Export never writes the registry. Review scripts before running. Use `-o` for Windows PowerShell UTF-8 BOM support. The `cmd` format is a batch file with escaped percent signs. It rejects non-ASCII, double quotes, exclamation marks and oversized lines. Both formats reject control characters. Prefer PowerShell when CMD cannot safely represent a value.

## How to read a finding

| Signal | Interpretation |
| --- | --- |
| `literal_variable` / `unresolved` | A `REG_SZ` token stays literal. For `REG_EXPAND_SZ`, expansion uses a single pass over the process environment, excluding PATH and PATHEXT. Nested, self-referential and missing tokens require review. |
| `duplicate` / `quoted` / `empty` | Check the numbered source and compare it with the earlier occurrence. Quotes around semicolons are kept together. |
| `shadow` / `directory_collision` | Compare the ordered files. Directories resembling command names or executable filenames are reported separately. |
| `store_alias` | A zero-byte candidate under WindowsApps may be an app execution alias. The tool never launches it to check. |
| `process_only` / `registry_only` / `order_drift` | Parent processes, virtual environments and shell startup files can change PATH. Drift alone does not establish a broken update. |
| `length_*` | Warnings start at 90% of each threshold, measured in UTF-16 code units. [setx](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/setx) can expand references and truncate at 1,024. The 2,048 and 4,096 markers are compatibility heuristics. [32,767 concerns a single variable](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables). Modern Windows has no such total environment block cap. |

The registry view models Machine PATH followed by User PATH. User PATHEXT overrides Machine PATHEXT. If absent in both, the fallback is `.COM;.EXE;.BAT;.CMD`. The process view uses inherited values. Each view searches distinct accessible directories in order, then PATHEXT within each directory. Explicit executable suffixes constrain the search. This is a **PATH-only prediction**. [CMD](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/path) may check the current directory first. [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) has its own search sequence. Built-ins, PowerShell aliases, functions, execution policies and launch success are outside this model.

## 中文说明

**先看哪个命令会被找到，再决定是否修改环境变量。** 支持 Windows 和 Python 3.10+，运行时只用标准库。在项目目录运行 `python -m pip install .` 即可安装。也可以在 PowerShell 中设置 `$env:PYTHONPATH = "src"`，然后执行 `python -m winpath_doctor scan`。

```powershell
winpath-doctor scan --no-color
winpath-doctor which python
winpath-doctor scan --all-shadows --report report.html
winpath-doctor scan --profiles --markdown-out summary.md
winpath-doctor scan --json
winpath-doctor backup -o before.json
winpath-doctor clean --scope user --strip-quotes
winpath-doctor clean --scope machine --strip-invisible
winpath-doctor rollback before.json --scope user
winpath-doctor export --format ps1 -o session.ps1
```

### 如何判断冲突

- **持久配置**读取 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` 和 `HKCU\Environment`。先查系统 PATH，再查用户 PATH。每个目录内按 PATHEXT 顺序找候选文件。用户 PATHEXT 优先，两个作用域都缺失时按 `.COM;.EXE;.BAT;.CMD` 处理。
- **进程配置**来自当前进程继承的环境。虚拟环境、终端启动脚本或尚未刷新的父进程都可能造成差异。`which` 分开列出两套候选顺序，且不会执行任何候选文件。当前目录、Shell 内置命令、PowerShell 别名及 CreateProcess 的额外搜索位置可能影响实际结果。
- **诊断结果**标出缺失目录、空项、引号、重复路径、目录伪装成命令、命令遮蔽及疑似 WindowsApps 零字节别名。默认检查常见开发工具，加 `--all-shadows` 可查看其他重名命令。离线 HTML 报告支持按级别筛选、搜索和展开命令顺序；`--markdown-out summary.md` 可导出转义安全的 GitHub Markdown 摘要（不覆盖已有文件，发布前请核对私人路径）。
- **PowerShell 启动脚本静态提示（v0.3.0，可选）**：加 `--profiles` 可只读检查 `Documents\PowerShell` 与 `Documents\WindowsPowerShell` 下的 `$PROFILE`，也可用可重复的 `--profile PATH` 仅检查指定文件。仅做有界纯文本解析（上限 256 KiB，跳过注释、块注释、符号链接/联接与网络路径，绝不执行 PowerShell），仅输出行号、类型与命中的命令名（`ps_profile_alias` / `ps_profile_path_edit`），不回显脚本正文，也无法求值条件分支或 dot-source 引入的脚本。
- **变量与长度**只对 `REG_EXPAND_SZ` 做单次展开，使用当前进程变量，排除 PATH 和 PATHEXT 自引用。`REG_SZ` 中的变量会标为错误。达到阈值的 90% 时提醒。1,024 涉及 setx 截断风险，2,048 和 4,096 用于兼容性预警，32,767 对应单个变量的上限。
- **网络路径**默认跳过 UNC 和映射网络驱动器。显式加 `--include-network` 可能触发远程连接或等待。相对路径和设备命名空间也会跳过。本地链接仍可能指向远端。

### 清理与恢复

从资源管理器复制的路径可能在盘符前带有不可见的方向控制符。遇到 `invisible_char` 时，文本、JSON 和 HTML 报告都会标出具体码点，例如 `U+202A`。普通清理会保留含此类字符的条目。用 `clean --scope machine --strip-invisible` 可预览系统 PATH 的完整清理结果。此选项会先移除原始条目里的 Unicode 格式符（`Cf`）和控制符（`Cc`），再按常规规则清理。目录名或表情中可能有意使用零宽连接符，写入前请核对差异。回滚会原样恢复隐藏字符。

`clean` 和 `rollback` 默认只显示差异。确认后在同一条命令末尾加 `--apply` 才会写入。默认处理两个作用域，系统权限不足时可用 `--scope user`。清理只修改 PATH，保留首个同类路径及原注册表类型，移除空项、固定磁盘上确认缺失的目录和重复项。变量表达式仅在同一作用域内按原文去重。带分号或变量的条目保留引号。暂时卸载的软件也可能产生缺失目录，请先检查差异。

每次有实际改动时会先检查权限，在 `~/.winpath-doctor/backups/` 创建并校验完整快照，写入后回读并广播环境变更。已打开的终端可能需要重启宿主程序。多项写入无法保证原子性，失败时程序会尝试撤销已完成的写入并提示恢复文件。广播失败时已保存的修改仍然生效。

回滚会恢复原始文本、类型及值的存在状态。SHA-256 可检测损坏，无法证明文件来源，请只恢复可信快照。报告和备份可能包含私人路径，请勿直接公开。导出脚本仅影响当前进程。CMD 无法安全表示中文、双引号、感叹号或过长内容时请改用 `--format ps1`。输出文件不会覆盖已有文件。

退出码 `0` 表示命令成功，即使扫描发现问题。退出码 `1` 表示两套 PATH 均找不到命令，`2` 表示参数或操作错误（可用 `-V` / `--version` 查看版本；控制台扫描报告末尾会给出只读与 `--apply` 区分清晰的下一步命令提示）。

## Development · 开发

```sh
python -m pip install .
python -m unittest discover -s tests -v
```

The same suite works with `python -m pytest` when pytest is installed. CI covers Windows (Python 3.10, 3.12, 3.14), Ubuntu (3.13), and macOS (3.13) across 5 jobs. Tests use synthetic snapshots, temporary folders and mocked Windows APIs. No test writes the live registry. Run tests in a writable checkout.

`model.py` defines the provider contract. `windows.py` owns native calls. `paths.py` and `analyze.py` interpret snapshots. `changes.py` separates the proposed diff from backup and apply. `render.py` and `dashboard.html` handle presentation.

[MIT](LICENSE) © Fcp888
