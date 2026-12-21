# AGENTS.md

`app-state-syncd` 为公开工具仓：零第三方依赖的 Go 轻量多应用 HTTPS 状态同步守护进程

## 安全与脱敏红线

- 公开仓严禁写入任何真实公网/内网 IP、域名、证书私钥、Bearer Token 或个人主机别名；所有环境配置仅通过 `/etc/app-state-syncd/config.json` 与命令行参数注入
- `go.mod` 保持零第三方依赖，仅使用 Go 标准库
- 未授权或扫描请求一律静默返回 `404`，不暴露服务指纹；反向代理上游仅允许 loopback（`127.0.0.1`/`::1`/`localhost`）

## 开发与验证

- 保持极简轻量，不为假想需求堆砌抽象或额外运行时依赖
- 修改代码后运行 `go test -v -race ./...`
- 交叉编译 Linux x86_64 静态二进制：`./scripts/build-linux.sh`
