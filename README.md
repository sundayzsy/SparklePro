# SparklePro

<h3 align="center">基于 <a href="https://github.com/xishang0128/sparkle">Sparkle</a> 开发的 <a href="https://github.com/MetaCubeX/mihomo">Mihomo</a> GUI</h3>

<p align="center">
  <a href="https://github.com/sundayzsy/SparklePro/releases/latest"><img src="https://img.shields.io/github/v/release/sundayzsy/SparklePro?label=latest"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20x64-0078D6?logo=windows">
</p>

## 特性

- [x] **内置 Windows 应用代理**：采用纯 Go 转接引擎 + 官方已签名 WinDivert 2.2.2 + 用户态 gVisor TCP 协议栈，不开系统代理、不开虚拟网卡（TUN）即可按应用接管 TCP 与 UDP 流量
- [x] **多进程 / 同目录 / 子进程匹配**：支持从运行中进程、EXE 文件或安装目录快速添加规则，支持派生子进程跟随与排除名单，轻松覆盖多进程应用
- [x] **DNS 防泄露与域名还原**：支持智能防泄露与严格全代理策略，内置 TLS SNI / HTTP Host 域名嗅探还原，对抗系统 DoH 与本地 DNS 污染，兼顾国内直连速度
- [x] **独立出口与跨订阅节点直选**：每条应用规则支持跟随规则、指定策略组或指定单个节点，并可在不切换主订阅的前提下按需直选其他订阅中的节点
- [x] **一键导入 Proxifier 规则**：支持直接导入 `.ppx` 配置文件，自动跳过防回环与默认规则
- [x] **独立配置隔离**：默认使用 `%APPDATA%\sparkle-pro` 数据目录与独立计划任务，与原版 Sparkle 互不干扰

## 开发

本项目基于原版 Sparkle 进行二次开发，版本号采用 `上游版本号.两位迭代号` 格式（如 `1.26.11.01`）。

### 环境要求

- **Node.js**: >= 20.0.0（推荐使用 LTS 版本）
- **pnpm**: >= 9.0.0（必需）
- **Go**: >= 1.24（仅 Windows x64 编译应用代理引擎需要，纯 Go 零 CGO）
- **Git**: 最新版本

### 技术架构

SparklePro 基于 Electron + React + TypeScript + Go 构建

#### 前端技术栈

- **React 19** - 用户界面框架
- **TypeScript** - 类型安全的 JavaScript
- **HeroUI (NextUI)** - UI 组件库
- **Tailwind CSS** - 原子化 CSS 框架
- **Monaco Editor** - 代码编辑器

#### 后端技术栈

- **Electron** - 应用主进程
- **Mihomo Core** - 代理内核
- **Go App Proxy (`native/app-proxy`)** - Windows 应用级透明代理引擎（WinDivert + gVisor + UDP/DNS）
- **sysproxy-go** - 系统代理集成

### 快速开始

1. **克隆项目**

```bash
git clone https://github.com/sundayzsy/SparklePro.git
cd SparklePro
```

2. **安装依赖**

```bash
pnpm install
```

3. **处理 Electron 安装问题**（如果遇到 `pnpm dev` 等命令无法成功运行）

```bash
# 如果 Electron 没有正确安装，执行以下命令
cd node_modules/electron
node install.js
cd ../..
```

4. **启动开发服务器**

```bash
pnpm dev
```

### 注意事项

- Windows 开发时可能会出现页面白屏，关闭 TUN（虚拟网卡）即可。
- 单独测试与编译 Go 应用代理引擎：

```bash
cd native/app-proxy
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H windowsgui" -o ../../extra/app-proxy/sparkle-app-proxy.exe .
```

### 项目结构

```
SparklePro/
├── native/
│   └── app-proxy/          # Windows 应用代理纯 Go 引擎
├── src/
│   ├── main/               # Electron 主进程
│   │   ├── core/           # 内核管理
│   │   ├── config/         # 配置管理
│   │   ├── resolve/        # 解析器
│   │   ├── sys/            # 系统集成与应用代理控制
│   │   └── utils/          # 工具函数
│   ├── renderer/           # Electron 渲染进程（前端界面）
│   │   ├── src/
│   │   │   ├── assets/     # 静态资源
│   │   │   ├── components/ # React 组件
│   │   │   ├── pages/      # 页面组件
│   │   │   ├── hooks/      # 自定义 hooks
│   │   │   ├── routes/     # 路由配置
│   │   │   └── utils/      # 前端工具
│   │   └── index.html      # 渲染进程入口 HTML
│   ├── preload/            # Electron 预加载脚本
│   └── shared/             # 共享常量与全局类型定义
├── resources/              # 应用资源文件
├── build/                  # 构建配置
├── scripts/                # 依赖准备与发布脚本
├── extra/                  # 额外资源
├── dist/                   # 构建输出目录
├── electron-builder.yml    # 打包配置
├── package.json            # 项目配置
└── README.md               # 项目说明
```

### 可用脚本

#### 开发命令

- `pnpm dev` - 启动开发服务器（前端热重载，后端需要手动重启）
- `pnpm typecheck` - TypeScript 类型检查
- `pnpm typecheck:node` - 主进程类型检查
- `pnpm typecheck:web` - 渲染进程类型检查
- `pnpm lint` - 运行代码检查
- `pnpm format` - 格式化代码

#### 构建命令

- `pnpm build:win` - 构建 Windows 版本（`.exe` 安装包与 `.7z` 便携版）
- `pnpm build:mac` - 构建 macOS 版本
- `pnpm build:linux` - 构建 Linux 版本

#### 其他命令

- `pnpm prepare` - 准备构建环境（下载内核/驱动资源并编译 Go 应用代理引擎）
- `pnpm postinstall` - 安装 Electron 依赖

### 构建发布

**Windows x64 构建（默认发布目标）：**

```bash
pnpm prepare --x64
pnpm build:win nsis 7z --x64
```

**构建产物：**

- **安装版**：`sparkle-pro-windows-<版本>-x64-setup.exe`（数据保存在 `%APPDATA%\sparkle-pro`）
- **便携版**：`sparkle-pro-windows-<版本>-x64-portable.7z`（内置 `PORTABLE` 标记，数据保存在同级 `data/` 目录）

> 应用代理功能仅在 Windows x64 启用，其他平台构建时会自动隐藏该入口并作为标准 Mihomo 客户端运行。

### 常见问题

#### 环境版本要求

- **Node.js**: >= 20.0.0
- **pnpm**: >= 9.0.0
- **Go**: >= 1.24（Windows x64 构建需要）

## 致谢

本项目基于 [Sparkle](https://github.com/xishang0128/sparkle) 二次开发，感谢原作者及 [Mihomo](https://github.com/MetaCubeX/mihomo) 社区的贡献。
