# MDesk Server 1.0 预览版

基于 RustDesk Server OSS 1.1.17。新增模式适合全新的 MDesk 独立实例，仍在测试，不承诺兼容所有上游版本。

## 选择登记方式

| 启动环境 | 首次登记 | 后续上线 |
| --- | --- | --- |
| 两个开关均关闭（默认） | 上游 UDP | 上游 UDP |
| `TCP_REGISTRATION=Y` | 上游 UDP | UDP 或已绑定设备的原生 TCP |
| 另加 `MDESK_SIGNED_ENROLLMENT=Y` | MDesk 签名 TCP | 只接受签名 TCP 登记 |

第三行使用独立数据库、独立的服务端签名密钥和独立端口。原版被控端无法在此模式登记。请保留原服务和原配置。中继协议保持兼容，远控仍需对端人工确认或已有会话认证。设备证明仅验证设备签名密钥的持有者，不提供账号授权或组织成员认证。新 ID 首次登记开放，仅在受控测试环境使用，公开运营前应增加准入、容量和滥用治理。

## 本地验证

用本机 Docker 引擎和对应架构的 Actions 镜像测试。不要把 Docker 上下文指到现有服务器。检查 23116 和 23117 空闲后，通过 Bash 从解压后的镜像目录运行下方命令。端口只发布到宿主机的回环地址，容器使用临时内存盘。原版 hbbr 把直接来自自身回环地址的原生 TCP 连接交给管理接口，测试客户端要从容器外连接。不要使用 host 网络。

```bash
set -euo pipefail
sha256sum -c SHA256SUMS  # macOS 可使用 shasum -a 256 -c SHA256SUMS
image=$(cat IMAGE.txt)
docker load --input "$(awk '{print $2}' SHA256SUMS)"
opts=(--pull never -d --read-only --cap-drop ALL --security-opt no-new-privileges
      --tmpfs /root:rw,nosuid,noexec,size=32m)
id=$(docker run "${opts[@]}" -p 127.0.0.1:23116:23116/tcp \
  -e TCP_REGISTRATION=Y -e MDESK_SIGNED_ENROLLMENT=Y \
  "$image" hbbs -b 0.0.0.0 -p 23116 -r 127.0.0.1:23117 -k -)
trap 'docker rm -f "$id" >/dev/null' EXIT
for _ in {1..50}; do
  if docker exec "$id" test -s /root/id_ed25519.pub; then break; fi
  sleep .2
done
key=$(docker exec "$id" cat /root/id_ed25519.pub)
test -n "$key"
relay=$(docker run "${opts[@]}" -p 127.0.0.1:23117:23117/tcp \
  "$image" hbbr -b 0.0.0.0 -p 23117 -k "$key")
trap 'docker rm -f "$relay" "$id" >/dev/null' EXIT
printf 'MDesk test public key: %s\n' "$key"
read -r -p 'Press Enter after testing to remove both containers. '
```

将示例保存为脚本后在独立 Bash 进程运行。仅在临时 MDesk 测试配置中设置 ID 服务 `127.0.0.1:23116`、中继 `127.0.0.1:23117` 和示例打印的公钥，打开「禁用 UDP」。结束脚本时测试数据、ID 绑定和临时密钥会一并清除。不要向原实例复制或覆盖数据卷、私钥及数据库。

签名模式的内部 UDP 自检期望收到明确的拒绝响应，无须向宿主机发布 UDP 端口。GitHub Actions 在两个架构上用固定版本的客户端签名模块验证首次登记、重连、寻址、双向中继与三个心跳周期。默认不查询上游版本，需主动查询时可为 hbbs 设置 `MDESK_CHECK_UPSTREAM=Y`。安全更新请跟踪两个上游仓库并重新构建。

## 兼容约定

签名的 v1 KxParams 通过 protobuf 字段 51001（varint 1）声明新功能。客户端仅在验证服务端签名并完成 v1 协商后使用。加密的 RegisterPk 扩展字段 51001 为 Ed25519 分离签名。消息以 ASCII `MDesk/registration/v1` 和一个零字节开头，按顺序加入服务端临时公钥（保留签名中的高位）、客户端临时公钥、UTF-8 ID、设备 UUID 和设备公钥。各段前置四字节大端长度。签名绑定当前连接，不能跨会话复用。

首次绑定仅允许 6 至 16 位数字 ID。重复连接必须匹配原有公钥与 UUID，禁用设备不能上线。数据库唯一索引处理并发，冲突不会覆盖原绑定。没有放宽原版 UDP 或旧版 TCP 的登记条件。签名模式拒绝旧式 UDP 登记，保留原有速率限制。未启用新模式的服务器不宣告该能力。

## 源码和许可证

这是 MAXHONG 修改的非官方版本。保留 [RustDesk Server](https://github.com/rustdesk/rustdesk-server) 及各贡献者声明，按 [AGPL-3.0](../LICENSE) 发布。构建包中的 SOURCE.txt 指向构建提交。运营方应在客户端和公开服务页面显著提供实际运行版本的对应源码，包含自己的修改、子模块和构建脚本。部署凭据、私钥及真实用户数据不进入源码和 CI。
