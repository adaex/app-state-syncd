# app-state-syncd

零第三方依赖的极简 Go HTTPS 状态同步守护进程，单二进制部署，面向个人多设备应用状态同步

## 核心能力

- **统一 Token 鉴权与静默边界**：顶层 `tokens` 常量时间校验，读写任意合法 `{ns}/{key}` 路径（接入新个人应用零服务端配置）；未授权或无效路径一律静默返回 `404`
- **版本化文档同步（`/v1/kv/{ns}/{key}`）**：支持 `GET`（`If-None-Match` 命中 `304`）与 `PUT`（`If-Match` / `If-None-Match: *` CAS 乐观锁，`412` 直接附带最新内容与元信息头便于单次往返重合并），原子落盘并按 UTC 自然小时保留首份 gzip 快照（默认保留 72 个活跃小时）
- **自签 ECDSA TLS**：内置 `init-tls` 生成 10 年期自签证书并输出 SHA-256 DER 指纹，客户端做证书指纹固定校验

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

配置与 `systemd` 单元参考 `deploy/config.example.json` 与 `deploy/app-state-syncd.service`
