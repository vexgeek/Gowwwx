# Gowwwx - 企业级域名监控面板 (Enterprise Domain Monitor)

Gowwwx 是一款开箱即用的企业级 Web 域名监控系统。它基于 Golang 构建了高并发的探测调度引擎，并利用 Tailwind CSS + Chart.js 打造了极简而专业的 Web Dashboard，能够全方位地保护你的在线资产。

![Gowwwx 预览](images/image.png)

## 🌟 核心特性

- **全面深度的拨测监控**：
  - 🌐 **HTTP/HTTPS 连通性与响应耗时**：精确计算网站响应时间，支持绘制趋势图。
  - 🛡️ **SSL 证书预警**：提前解析证书链并预警（不足 30 天警告）。
  - 🗓️ **WHOIS 域名过期预警**：实时追踪域名注册过期时间，防丢防抢注。
  - 🕵️ **关键字匹配（防劫持）**：支持深度检查网页返回 Body，只有包含期望的文本关键字才判定为正常，有效防止 Nginx 白屏或 DNS 劫持。
- **告警与故障闭环机制**：
  - 邮件 (SMTP) 告警及故障恢复闭环通知。
  - Webhook 告警 (完美兼容钉钉、企业微信、飞书机器人)。
- **企业级可观测性**：
  - **Prometheus 监控**：自带 `/metrics` 端点，支持 `http_request_duration_seconds` 等标准指标。
  - **结构化日志**：内置 `Uber Zap`，生产环境日志更规范、性能更强。
- **现代化 UI 面板**：
  - 纯前端动态渲染，无需刷新。
  - 支持按域名名称、状态进行实时模糊搜索和筛选。
  - 动态计算整体 SLA (当前可用性) 并在 Dashboard 呈现。
- **开箱即用与安全防护**：
  - 采用 SQLite 零配置数据库，持久化存储历史探测记录。
  - 内置基于 JWT 的后台登录鉴权体系。

## 🚀 快速开始

### 1. 准备环境
- **Go 环境**: 需要安装 Go `1.22+`。
- 下载源码并安装依赖：
```bash
git clone https://github.com/vexgeek/Gowwwx.git
cd Gowwwx
go mod download
```

### 2. 配置与启动
为了保护密码等敏感信息，项目自带了配置模板文件：
```bash
# 复制配置文件
cp config.example.yaml config.yaml
```

**运行服务**:
```bash
go run cmd/monitor/main.go
```

**编译二进制**:
```bash
go build -o bin/monitor ./cmd/monitor/main.go
./bin/monitor
```

### 3. 访问面板
- 打开浏览器访问：`http://localhost:8080`
- 默认管理员账号：`admin`
- 默认管理员密码：`admin`
> 强烈建议首次登录后，在 `config.yaml` 或直接通过面板中的【全局设置】修改您的用户名、密码和 JWT Secret！

## ⚙️ 动态全局设置
Gowwwx 允许你在 Web 面板的右上角点击 **全局设置** 来热更新系统参数（无需重启应用）：
- **检查频率**：支持如 `30s`，`1m`，`5m` 等格式。
- **连续失败告警阈值**：触发多少次异常才推送告警（防抖动）。
- **告警通道**：随时动态修改你的 Webhook 地址和 SMTP 邮件发件服务器。

## 📊 Prometheus 与 Grafana 集成
服务运行后，你可以将 Prometheus 指向 `http://localhost:8080/metrics`，配合 Grafana 打造自己的云原生监控大屏。

## 📄 开源协议
MIT License