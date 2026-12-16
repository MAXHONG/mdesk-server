> 本页描述兼容模式。独立实例的首次 TCP 登记见 [MDesk Server 1.0](mdesk-1.0.md)。

# 已登记设备的原生 TCP 注册

本分支给 ID 服务 `hbbs` 增加了可选的 TCP 注册功能，**默认关闭**。目标客户端是原版 RustDesk 1.5.5，尚未完成真机互通验证。请先在获准使用远程桌面的测试环境中验证，并保留独立的管理通道。

## 启用条件

- 设备已通过 UDP 在同一台 ID 服务器完成首次登记，数据库中该设备处于启用状态，ID、UUID 和设备公钥与现有记录一致。TCP 注册不能创建 ID、改名或更换公钥。
- `hbbs` 能读取原有签名私钥并启用了密钥校验。客户端的 Key 应为该服务器对应的公钥。只有公钥或关闭密钥校验时，启用此功能将导致服务拒绝启动。请勿把私钥复制到客户端。
- 注册使用现有 ID 端口（默认 TCP 21116），要求服务器签名的 v1 密钥握手，收发方向使用不同的会话密钥。原有 UDP 注册仍可用。此功能不修改 `hbbr` 中继协议，也不替代远控会话的端到端鉴权、密码或人工确认。

## 检查 Linux 构建包

在仓库的 Actions 页面找到 [Test and build mdesk-server](../.github/workflows/mdesk-ci.yml)，选择预期提交的成功运行。按目标系统的 `uname -m` 下载构建产物，`x86_64` 选 `mdesk-server-linux-amd64`，`aarch64` 选 `mdesk-server-linux-arm64`。解开 ZIP，先核对 `.sha256` 文件与工作流摘要中的散列值，再在该目录执行以下命令。ARM64 请将首行改成 `arch=arm64`。

```sh
arch=amd64
(
  set -eu
  archive="mdesk-server-linux-${arch}.tar.gz"
  sha256sum -c "$archive.sha256"
  mkdir -m 700 mdesk-check
  tar -xzf "$archive" -C mdesk-check
  cd mdesk-check
  sha256sum -c SHA256SUMS
  cat SOURCE.txt DEPENDENCIES.txt
)
```

确认 `SOURCE.txt` 指向预期提交。归档包含 Ubuntu 22.04 上构建的 GNU/Linux 动态链接程序。核对 CPU 架构、glibc 和 `DEPENDENCIES.txt` 所列动态库，在 `mdesk-check` 内运行 `./hbbs --version` 和 `./hbbr --version`。Docker 用户请在目标镜像内完成兼容性检查，Alpine 等 musl 环境不能假定兼容。工作流另行生成离线 Docker 镜像包，不推送到镜像仓库。

## Docker 经典部署

如果当前容器分别以 `hbbs` 和 `hbbr` 为命令，并把原数据目录挂载至 `/root`，可使用同架构的 `mdesk-docker-linux-*` 产物。镜像使用 Debian 运行库，保留经典版工作目录和程序路径，不含任何设备数据库或私钥。它不适用于直接替换 S6 一体容器、面板专用镜像或其他启动脚本。先核对实际部署方式。

解压外部 ZIP，在单独的测试主机运行以下命令。加载的镜像使用提交和架构专属标签，不覆盖原版标签。

```sh
(
  set -eu
  sha256sum -c SHA256SUMS
  docker load -i "$(awk 'NR == 1 {print $2}' SHA256SUMS)"
  image=$(cat IMAGE.txt)
  docker image inspect "$image" --format '{{.Architecture}} {{.Config.WorkingDir}}'
  docker run --rm --network none --read-only --cap-drop ALL "$image" hbbs --version
)
```

在经过备份的测试部署中，只将 `hbbs` 服务的镜像标签设为 `IMAGE.txt` 的值，保留原命令、端口、数据卷和权限。不要让两个运行中的实例共用同一个 SQLite 文件。回滚用原镜像标签。

## 试运行和验证

1. 记录原启动参数、工作目录、运行用户和持久卷。停服后备份原程序或镜像版本、配置、数据库及配套文件、密钥对。只需升级 `hbbs`，沿用原数据目录和密钥，避免从解压目录启动空实例。
2. 在 `hbbs` 服务的环境变量中设置 `TCP_REGISTRATION=Y`，重启该服务。启动日志应出现 `Native TCP registration enabled for enrolled devices`。若未出现，请检查[配置优先级](environment-variables.md)。
3. 先用原 UDP 配置验证设备可正常上线。仅在一台已登记的测试客户端中打开「设置 → 网络 → 禁用 UDP」，确认日志出现 `start tcp`，主界面保持就绪至少 30 秒。服务器每 10 秒发一次心跳，下一次心跳前未收到应答会断开注册连接。
4. 用另一台获准设备分别发起和接收远程连接，确认双方按原规则鉴权、画面和输入正常。断网后重连再试，并确认其他 UDP 设备仍可上线。端口可达或显示就绪都不足以证明双向远控可用。

## 回滚

先在可使用 UDP 的测试网络中关闭客户端的「禁用 UDP」，确认原注册方式恢复。移除服务端 `TCP_REGISTRATION` 或设为 `N`，重启 `hbbs`。若需恢复旧版本，停服后换回原程序或镜像及原配置，继续使用原密钥和数据库。仅在确认数据受损并评估新增记录后再恢复备份。
