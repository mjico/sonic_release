# WSL & 容器通用网络实验工作台

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

在 Windows WSL2 或原生 Linux 上，用浏览器连接 Linux 网络命名空间、Docker 主机和 SONiC 虚拟交换机。支持拓扑编排、抓包、发流、故障演练、组件编译和协议测试。普通 Linux 拓扑不需要 Docker。

**仅供隔离实验环境使用。** 服务具有 root 权限，可执行命令、修改路由、管理容器并记录命令输出。默认监听 `127.0.0.1:8765`，请勿对外开放或转发此端口。不要在生产主机或已有其他实验实例的环境运行。只导入可信模板，不要在控制台输入凭据。

## 快速开始

推荐 Ubuntu 24.04、Python 3.10+ 和 Git。Windows 用户先进入 WSL2 的 Ubuntu 终端。以下命令在 Linux 中运行：

```bash
git clone https://github.com/mjico/sonic_release.git
cd sonic_release
sudo bash install.sh --install-base
sudo python3 -B scripts/wsl-syslog-web.py --host 127.0.0.1
```

访问 [工作台](http://127.0.0.1:8765/) 或 [图文操作说明](http://127.0.0.1:8765/docs/)。保持前台终端打开。先选「实验模板」，点顶部「第三方组件管理」查看缺项；首次打开只检查本机，不下载。按提示手动处理系统依赖，确认需要的下载和构建步骤，点「复检」后返回原操作。无需装齐「全部组件」里的开发工具。清空或恢复模板前先保存所需配置。

- 可选的传统安装为 `sudo bash install.sh`，会安装系统依赖并启动服务。只做体检用 `sudo bash install.sh --check`，其中 [LACP 内核检查](#wsl-team) 不加载模块、不创建接口。
- 如需改为后台运行，先停止前台实例，再执行 `sudo bash start-workbench.sh`。启动脚本会尝试加载模块并启动 rsyslog。
- 查看状态：`sudo bash start-workbench.sh --status`。停止：`sudo bash stop-workbench.sh`。启停脚本会管理系统服务和端口，请先确认端口未被其他程序使用。
- 若克隆到 Windows 盘，安装后也可双击 `start-workbench.bat` / `stop-workbench.bat`（默认发行版 `Ubuntu-24.04`、端口 `8765`）。自定义环境可复制 `lab.env.example` 为 `lab.env`，修改后用 Linux 命令启停。

<a id="wsl-team"></a>

## LACP 内核检查与 WSL2 安装排错

`sudo bash install.sh --check` 与「第三方组件管理 → 实验 A / B」同时检查 TEAM 和 LOADBALANCE。两项就绪即可跳过内核编译。若显示「无法确认」，请核对当前内核配置和模块包；模块版可运行 `sudo modprobe -a team team_mode_loadbalance` 后复检。

只有 WSL2 确认缺少支持且实验需要 LACP 时，才在专用实验环境运行 `sudo bash scripts/build-wsl-kernel.sh`。脚本在安装依赖前试写输出目录，编译成功会替换目标文件，需要保留旧内核请先备份。

- **无法探测 Windows 用户目录或试写失败**：检查 WSL 互操作、Windows 盘挂载和写权限。在 `lab.env` 只保留一项 `WSL_KERNEL_OUT=/mnt/c/Users/<Windows用户名>/wsl-kernel/bzImage-team`，按实际目录替换用户名。手填路径优先于同文件内的 `auto`。
- **旧脚本提示 `CONFIG_NET_TEAM_MODE_LACP` 未开启**：LACP 由用户态 `teamd` 实现，构建只需内建 `CONFIG_NET_TEAM=y` 和 `CONFIG_NET_TEAM_MODE_LOADBALANCE=y`。更新项目后重跑构建脚本，无需删除已下载的内核源码。

构建成功后按脚本提示更新 `%USERPROFILE%\.wslconfig`。保存所有 WSL 工作，再从 PowerShell 执行 `wsl --shutdown`（停止所有发行版），重新进入项目目录运行 `sudo bash install.sh --check`。

## 已安装版本如何更新

**网页由服务启动时加载，单独刷新浏览器不会切换到新版。** 前台启动的实例需退出后重新执行原启动命令；后台启动按下方步骤重启。

原仓库已更名为 `mjico/sonic_release`，已有克隆无需重装或更改目录名。在原目录用 `git remote -v` 确认 `origin` 指向本项目；使用 HTTPS 的用户可执行 `git remote set-url origin https://github.com/mjico/sonic_release.git`。使用 SSH 的用户改用 `git@github.com:mjico/sonic_release.git`，指向个人 Fork 的 `origin` 不要修改。

先保存实验模板、停止发流和抓包，确认没有运行中的测试、编译或升级。在原克隆目录执行 `git status`，确保没有需保留的未提交改动。然后执行 `git pull --ff-only`、`sudo bash restart-workbench.sh`，浏览器按 `Ctrl + F5`。重启可能中断实验进程，不等于保存运行状态。Windows 盘安装也可使用 `restart-workbench.bat`。从 ZIP 安装时请另解压到新目录，停止旧实例，检查配置后只启动一个实例。

## 实验与测试（画布下方 4 组 14 页签）

| 分组 | 页签 | 操作 |
|---|---|---|
| 一 · L1 拓扑底座 | 1–2 | 创建 `netns` 或 `sonic-vs` / `Linux` 容器节点、拉 `veth` 连线。SONiC 节点先接线再启动，新增接口后按提示保存并重启。 |
| 二 · L2 二层交换与双活 | 3–6 | 组装 LACP 聚合口 / 网桥、配置 VLAN 并观察 MAC 学习；验证双 VS 四链路 LLDP（第 5 页签）与双 Leaf M-LAG 双活 / 故障演练（第 6 页签）。 |
| 三 · L3 三层路由与隧道 | 7–9 | 配置地址、静态路由与 ECMP，使用 FRR 配置 OSPF/BGP，设置静态 ARP、VXLAN、VRF 与策略路由。 |
| 四 · 诊断、研发与测试 | 10–14 | 10 Ping；11 控制台与命令日志（`CMD_LOG_MAX_MB` 轮转、`CMD_LOG_ENTRY_KB` 截断）；12 编译与版本管理；13 ISSU 预检与受限演练；14 自动化测试中心、模板自定义用例和 HTML / JSON 报告。 |

### 工作台操作日志

通过本机同源访问第 11 页签「工作台操作日志」，按时间、模块、结果、任务号或操作编号检索。点编号查看关联命令；「已受理」只表示请求已进入后台，需再查最终结果。独立日志默认写入 `logs/workbench-ops.jsonl`，由 `OP_LOG_PATH` 和 `OP_LOG_MAX_MB` 配置，默认每份 20 MiB，保留上次轮转的 `.1`。导出脱敏 JSONL 不包含原始命令、输出或请求正文。原始命令日志、系统日志与抓包需另行保护。

### 物理 SONiC、ISSU 与自动化测试

- [隔离端点模拟](http://127.0.0.1:8765/docs/#sec-endpoints)：无需真机。第 2 页签载入普通端点、VLAN、实验 B 或双归示例，第 14 页签预检、运行并下载 JSON 报告。使用全新隔离网络，不接管现场接口。需要 Linux Python 3.12+ 及网络命名空间支持。
- 端点映射随「全部拓扑」及清空前自动备份保存，包括实验 C。合并不含映射的旧模板会保留当前映射；模板自带映射时整份替换。清空后搭建则完全以模板为准。旧备份未记录的映射需手动补齐并重新保存。
- [物理接线与 LLDP](http://127.0.0.1:8765/docs/#sec-wires)：第 2 页签支持手动接线规划、只读发现、端口状态和规划差异核验，定时查询默认关闭。画线不接管网卡。
- [物理设备接入](http://127.0.0.1:8765/docs/#sec-physical)：打开「网络搭建工具栏 → 1. 节点管理」，展开「接入物理 SONiC」。没有硬件时选择「仅加入规划（离线）」；接线虚线只是规划。实际查询需要管理员在服务端预置只读 SSH 连接及可信主机密钥。已验证隔离模拟服务，未验收真实硬件。解除关联不会更改交换机。
- [ISSU 升级实验室](http://127.0.0.1:8765/docs/#sec-issu)：仅针对 VS 实验 B/C。先预检，再查看限制；演练也可能重启进程和中断业务。“无损”是验证目标，不是保证。整机镜像替换未开放。
- [自动化测试中心](http://127.0.0.1:8765/docs/#sec-tests)：第 14 页签默认只读。绑定物理设备时禁用主动测试、完整回归和 ISSU；先解除关联再做虚拟实验。完整回归失败或取消后，仍须等待并核查环境恢复。
- 详细操作见仓库内 [docs/index.html](docs/index.html)，可下载后离线打开。以上地址使用默认端口。

实验 A 在 Linux 上验证双链路 LACP。实验 B 通过 SONiC PortChannel 和 VLAN 验证双归发流。接口监控支持多流统计、协议解码和 pcap 导出。**完整回归会拆除并重建拓扑**，不能恢复进程内状态、临时修改或历史计数器，请单独检查恢复结果。

## SONiC VS 与组件构建

容器实验需要可运行特权容器的 Docker Engine、相应内核模块和可信的 `docker-sonic-vs:latest`。在顶部「第三方组件管理」选择实验 B，确认下载、核验后再确认导入。管理员可在 `lab.env` 配置 HTTPS `SONIC_VS_URL` 和独立取得的 `SONIC_VS_SHA256`，重启后生效。没有可信摘要时下载文件以 `.gz.pending` 结尾，必须独立核对完整 SHA-256，无法核对请勿导入。自定义镜像须手动准备。

离线可将可信的 `docker-sonic-vs.gz` 放入 `SONIC_VS_CACHE_DIR`（默认 `/var/tmp/sonic`，须由运行用户持有，组及其他用户不可写）再复检。可选命令行步骤：

```bash
sudo bash scripts/download-sonic-vs.sh  # 仅下载；回网页复检并确认导入
# 导入后验证：
sudo docker image inspect docker-sonic-vs:latest
```

上游构建地址和 `latest` 会变化。下载后请核对来源、版本与校验信息。网页实验 B 不需要额外脚本；旧版 CLI 回归 `lab-regression.py b` 另需核验并安装上游 [create_vnet.sh](https://github.com/sonic-net/sonic-buildimage/blob/master/platform/vs/create_vnet.sh) 到 `/root/create_vnet.sh`。

```bash
# 传统 CLI 示例（脚本可能联网及安装系统依赖）；网页可在组件管理中单独确认准备
sudo bash scripts/build-app.sh iccpd

# 容器组件：需要联网、Docker 及足够的 Linux 磁盘和内存
sudo bash scripts/setup-sonic-vs-sdk.sh
sudo bash scripts/build-app.sh teamd
sudo bash scripts/build-app.sh mclagsyncd --fast --verbose --print-cmd
sudo bash scripts/build-app.sh mclagsyncd --fast --verbose
sudo env MAKE_JOBS=2 bash scripts/build-app.sh orchagent --fast
sudo python3 scripts/sonic_app_build.py image derive --tag wb-local --apps auto
```

`--print-cmd` 仅预览，`--fast` 复用编译缓存，`--verbose` 显示编译器命令。首次构建后可用 `sudo bash scripts/build-app.sh mclagsyncd --shell` 进入构建目录执行 `make -j1 V=1`。头文件或链接符号不匹配时，请核对 VS 镜像与 SDK 的版本，不能假定任意 `latest` 都兼容。

网页编译不会自行联网补齐源码或 SDK。点「编译依赖」，按需确认获取固定提交的上游仓库至 `src/`、`ref-src/`。已有非空源码目录不会被自动替换；请人工检查本地改动和补丁。SDK 步骤可从 Debian 源包及 SONiC 补丁生成容器版 libteam，并在临时容器中构建编译环境。CLI 也可用 `sudo bash scripts/fetch-sources.sh sdk` 准备 SWSS 等源码。宿主机版 `teamd` 使用 `sudo bash scripts/build-teamd.sh`，该脚本会停止现有 teamd 进程，勿在运行实验时执行。

仅在专用实验 C 中选择目标 Leaf，确认有可恢复的快照后再部署。热更可能重启协议进程并中断流量。完成后检查会话、聚合成员及转发，必要时回退：

```bash
sudo bash scripts/deploy-app.sh mclagsyncd Leaf1
sudo bash scripts/deploy-app.sh mclagsyncd Leaf1 --rollback
```

## 许可

Copyright 2026 mjico.hu。原创工作台代码、说明和模板按 [GNU GPL 第 3 版](LICENSE)（`GPL-3.0-only`）提供，不提供担保。本项目并非 SONiC 官方发行版。请参阅 [版权声明](NOTICE)、[第三方许可说明](THIRD_PARTY_NOTICES.md) 和 [安全反馈](SECURITY.md)。
