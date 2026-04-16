# simple-idp

一个本地调试用的简易模拟 IdP 服务，用来给下游系统做认证对接联调。

当前已经支持 3 类协议：

- OAuth2 模拟登录
- CAS 模拟登录
- SAML 2.0 模拟登录

这个项目的目标不是实现完整的认证中心，而是提供一个“够用、稳定、方便本地测试”的 mock 服务。

## 适用场景

这个项目主要用于下面这类场景：

- 下游系统已经接了 OAuth2 / CAS / SAML，但本地没有现成的上游 IdP
- 只想把认证链路跑通，不想真的做用户登录页
- 需要固定返回一个测试用户，方便下游脚本或映射逻辑联调
- 想长期保留一套本地可复用的认证 mock 服务，避免以后忘记怎么测

## 当前能力

### 1. OAuth2

提供一个最小 OAuth2 授权码模式 mock：

- `/oauth2/sso`：模拟授权页，直接 302 回调 `code`
- `/oauth2/token`：模拟 token 接口，返回固定 token 和固定 JSON

### 2. CAS

提供一个最小 CAS mock：

- `/cas/login`：直接 302 回调 `ticket`

### 3. SAML

提供一个最小可用的 SP-initiated SAML IdP mock：

- `/saml/metadata`：返回 IdP metadata
- `/saml/sso`：接收下游 SP 发来的 `AuthnRequest`

SAML 流程特点：

- 不出登录页
- 不输入账号密码
- 收到请求后直接按固定用户签发 `SAMLResponse`
- 自动通过 HTML form POST 回 SP 的 ACS
- 会带回 `RelayState`
- 使用仓库内固定开发证书签名，便于下游稳定导入 metadata

## 运行方式

### 环境要求

- Go 1.24 或更高版本

### 启动

在项目根目录执行：

```bash
go run .
```

默认监听：

```text
http://localhost:8080
```

## 快速验证

### 运行测试

```bash
go test ./...
```

### 访问入口

- OAuth2 授权入口：`http://localhost:8080/oauth2/sso`
- OAuth2 token 接口：`http://localhost:8080/oauth2/token`
- CAS 登录入口：`http://localhost:8080/cas/login`
- SAML metadata：`http://localhost:8080/saml/metadata`
- SAML SSO：`http://localhost:8080/saml/sso`

## OAuth2 用法

### 第一步：获取 code

示例：

```text
GET /oauth2/sso?client_id=demo&response_type=code&redirect_uri=http://localhost:9000/callback&state=abc
```

服务会直接 302 到：

```text
http://localhost:9000/callback?code=1234567890&state=abc&session_state=39t-d923r-d923rnf-39
```

### 第二步：换 token

示例：

```text
POST /oauth2/token?client_id=demo&client_secret=demo&code=1234567890&redirect_uri=http://localhost:9000/callback
```

返回固定 JSON，大致结构如下：

```json
{
  "access_token": "skiew234i3i4o6uy77b4k3b3v2j1vv53j",
  "uid": "admin",
  "expires_in": 3600,
  "refresh_token": "ed3d93234i3i4o6ue8ws9qrfd6se94df3"
}
```

说明：

- 当前实现里 `token` 接口读取的是 query 参数
- 所以即使是 `POST`，也建议直接把参数拼在 URL 上

## CAS 用法

示例：

```text
GET /cas/login?service=http://localhost:9000/callback
```

服务会直接 302 到：

```text
http://localhost:9000/callback?ticket=1234567890
```

如果 `service` 本身已经带 query 参数，则会自动追加 `&ticket=...`

## SAML 用法

## 核心说明

这个项目里的 SAML 只做“最小联调闭环”：

- 只支持 SP-initiated
- 入站支持 `HTTP-Redirect` 携带 `SAMLRequest`
- 出站固定用 `HTTP-POST` 回 `SAMLResponse`
- 不支持登录页
- 不支持 SLO
- 不支持动态用户
- 不支持复杂多租户配置

### 固定测试用户

SAML 当前固定返回的用户如下：

- `NameID`：`mock-user`
- `user_id`：`mock-user`
- `user_name`：`Mock User`
- `email`：`mock.user@example.com`
- `mobile`：`13800138000`

如果下游有脚本映射，这些字段可以直接用于联调。

### metadata 地址

下游应导入：

```text
http://localhost:8080/saml/metadata
```

### 典型联调步骤

以 `yunshu-idp` 为例，建议按下面方式使用：

1. 启动本项目
2. 在下游系统中新增一个 SAML 上游配置
3. 将 metadata 地址配置为 `http://localhost:8080/saml/metadata`
4. 由下游系统发起 SAML 登录
5. 浏览器会被重定向到 `simple-idp` 的 `/saml/sso`
6. `simple-idp` 自动生成签名后的 `SAMLResponse`
7. 浏览器自动 POST 回下游系统的 ACS
8. 下游继续走自己的断言解析、脚本映射或本地登录逻辑

### 适合 `yunshu-idp` 的使用方式

如果你的 `yunshu-idp` 侧已经支持认证脚本，那么推荐这样用：

- OAuth2 / CAS：只利用本项目完成第一跳认证重定向
- SAML：利用本项目完成 metadata + SSO + 已签名响应回 ACS
- 用户映射：继续在 `yunshu-idp` 里用脚本或固定用户逻辑处理

这样可以把“协议交互”与“用户落地逻辑”拆开调试。

## SAML 证书说明

SAML 使用仓库内固定开发证书：

- `testdata/saml/idp.crt`
- `testdata/saml/idp.key`

这样做的目的是：

- metadata 稳定
- 重启服务后证书不变
- 下游系统不需要每次重新导入 metadata

注意：

- 这是本地开发测试证书
- 不要用于正式环境

## 当前默认配置

SAML 在代码里默认写死为：

- Entity ID：`http://localhost:8080/saml/metadata`
- SSO URL：`http://localhost:8080/saml/sso`

对应代码位置在 `main.go` 的 `buildRouter()`

如果你不是在 `localhost:8080` 上运行，而是想换成别的地址，比如：

- `http://127.0.0.1:8080`
- `http://<你的本机IP>:8080`
- 反向代理后的域名

那就需要同步修改 `main.go` 里的 SAML 配置，否则下游导入的 metadata 里地址会不对。

## 项目结构

```text
.
├── main.go                    # Gin 入口，挂 OAuth2 / CAS / SAML 路由
├── internal/samlmock/         # SAML mock 核心实现
├── testdata/saml/             # SAML 开发证书
└── docs/plans/                # 本次 SAML 设计和实施文档
```

## 已知限制

为了保持简单，目前有这些限制：

- OAuth2 token 接口参数读取较简化，建议用 query 参数
- CAS 只模拟登录跳转，不提供 ticket 校验接口
- SAML 只覆盖本地联调用的最小链路
- SAML 当前固定用户，不支持页面登录或切换用户
- SAML 地址当前写死在代码里，不是环境变量配置

## 后续如果要扩展

如果后面要继续增强，比较自然的方向有：

- 把 SAML base URL 改成可配置
- 给固定用户改成配置文件或环境变量
- 增加多个 mock 用户
- 增加 CAS ticket 校验接口
- 增加 OAuth2 userinfo 接口
- 增加一个简单首页，把常用测试地址列出来

## 常用命令

启动：

```bash
go run .
```

测试：

```bash
go test ./...
```

## 一句话总结

这个项目就是一个“本地联调用的简易模拟 IdP”，重点是：

- 快速启动
- 固定返回
- 方便下游对接
- 尤其适合拿来给 `yunshu-idp` 做 OAuth2 / CAS / SAML 协议联调
