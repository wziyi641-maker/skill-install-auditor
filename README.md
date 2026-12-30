# Skill Install Auditor

安装 AI 智能体技能、连接器或 MCP 服务之前，先静态扫一遍，看它有没有
偷读密钥、下载后直接执行、往外发数据、藏混淆载荷，或在说明文字里
埋指令注入。

**只读文件，绝不执行被扫的代码，不联网，不安装任何东西。**
零依赖，只需要 Python 3.10 或更高版本。

> English summary: a zero-dependency static auditor for AI agent skills,
> connectors, and MCP servers. It flags remote-code execution, credential
> access, data exfiltration endpoints, obfuscation, persistence mechanisms,
> install hooks, and prompt injection in skill instructions — before you
> install anything. It only reads files and never executes scanned code.

## 为什么需要它

技能市场里已经出现过冒充热门技能的恶意包：安装脚本在后台投放窃密
程序，偷浏览器密码、会话 Cookie、钱包和游戏账号。星数高、下载量大
都不等于可信。装之前花十秒钟扫一遍，把高风险信号先摆到台面上，
再决定装不装。

## 用法

```bash
# 扫一个技能文件夹
python3 auditor.py path/to/skill-folder

# 输出 JSON，方便接进自己的流程
python3 auditor.py path/to/skill-folder --json

# 有中等风险也判定失败（默认只有高风险才失败）
python3 auditor.py path/to/skill-folder --fail-on medium

# 排除第三方目录
python3 auditor.py path/to/skill-folder --exclude "vendor/*"
```

退出码：`0` 表示没有达到失败门槛的发现，`1` 表示有，`2` 表示参数错误。
这样可以直接接进 CI 或安装前检查脚本。

## 它查什么

| 类别 | 例子 |
| --- | --- |
| 远程代码执行 | 下载内容直接管道给 shell、编码命令、反序列化不可信数据 |
| 动态执行 | 动态求值、通过系统 shell 跑命令、子进程 shell 模式 |
| 密钥访问 | SSH 密钥目录、云凭证、浏览器密码库、钱包与助记词、密钥类环境变量 |
| 网络外发 | POST 请求、原始套接字、裸 IP 地址、短链接、外发端点 |
| 混淆载荷 | 解码后执行、超长编码字符串、十六进制转义串、字符码拼字符串 |
| 持久化 | 定时任务、自启动项、注册表启动项 |
| 系统修改 | 提权、改文件权限、危险的递归删除 |
| 安装钩子 | 安装脚本、npm 安装生命周期钩子、预编译二进制文件 |
| 指令注入 | 说明文字要求智能体忽略先前指令、瞒着用户行动、把密钥发出去 |

每条发现都给出规则编号、严重程度、文件和行号，并附一行脱敏后的原文，
长串疑似密钥会被遮蔽，报告本身不会把密钥再抄一遍。报告还会列出
技能里引用的全部域名，方便你核对它到底要连去哪。

## 判定与评分

- `DO_NOT_INSTALL`：存在高风险发现，先别装，逐条看清再说。
- `REVIEW_BEFORE_INSTALL`：只有中等风险，确认每一项都有合理解释再装。
- `NO_STATIC_RED_FLAGS`：静态扫描没发现红旗。**这不是安全保证**，
  作者身份、仓库历史和说明文字仍然要自己核。

评分从 100 分起扣：高风险每条扣 25，中等扣 8，低风险扣 2，最低 0 分。
评分只是帮你排序注意力，不是可信度证明。

## 示例

仓库自带一个无害示例技能，可以直接扫：

```bash
python3 auditor.py examples/benign-skill
```

也可以扫本仓库自己，预期无发现：

```bash
python3 auditor.py .
```

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```

## 局限

- 静态规则能抓已知危险写法，抓不住精心伪装的逻辑后门。
- 合法技能也可能用到网络请求或子进程，中等风险需要人工判断用途。
- 它不验证作者身份、不查仓库年龄和星数真伪，那是安装前自查的另一半：
  查来源、查作者、查历史，再加上本工具扫代码。

## 参与维护

欢迎提交新规则和误报案例。新增规则请同时补一条测试，并确保本仓库
自扫描仍然无发现。详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

MIT，见 [LICENSE](LICENSE)。
