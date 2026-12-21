# app-state-syncd

零第三方依赖的 Go 轻量多应用 HTTPS 状态同步守护进程，单二进制部署，面向个人多设备状态同步与端口复用。

## 核心能力

- **命名空间 + 独立 Token 隔离**：按应用分桶，每个命名空间可配置独立 Bearer Token、请求体上限与快照保留份数，支持 `SIGHUP` 热重载配置与证书
- **版本化文档同步（`/v1/kv/{ns}/{key}`）**：支持 `GET` / `HEAD` / `PUT` / `DELETE`、`ETag` / `X-Revision`、`If-None-Match`（304）与 `If-Match` / `If-None-Match: *` CAS 原子乐观锁（412 直接返回最新内容便于单次往返重合并），原子落盘并自动滚动保留 gzip 快照
- **只追加事件流（`/v1/log/{ns}/{stream}`）**：支持 `POST` 单条或 `{"events":[...]}` 批量追加、`GET?since=<seq>&limit=<n>` 增量拉取
- **可选本机反代（`/proxy/{name}/...`）**：按 Token 鉴权转发至 loopback 上游，复用同一 HTTPS 端口
- **公网隐身边界**：自签 ECDSA TLS（客户端做 SHA-256 指纹固定校验）、未授权静默 `404`、IP 失败限频

## 快速开始

```bash
# 运行并发测试
go test -v -race ./...

# 交叉编译 Linux amd64 静态单文件
./scripts/build-linux.sh

# 在目标机生成自签证书（输出 SHA-256 指纹）与随机 Token
app-state-syncd init-tls --cert /etc/app-state-syncd/cert.pem --key /etc/app-state-syncd/key.pem --hosts 198.51.100.10,127.0.0.1
app-state-syncd gen-token

# 启动服务
app-state-syncd serve --config /etc/app-state-syncd/config.json
```

配置与 `systemd` 单元参考 `deploy/config.example.json` 与 `deploy/app-state-syncd.service`。
