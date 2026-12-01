# iOS 27 激活协议字段记录

一台 **A16 / iOS 27.2.1** 设备停在 Hello 屏、带 Find My 激活锁的状态下，对 `mobileactivationd` 做协议层逆向的实测记录。

**这个仓库是什么：** iOS 27 激活校验的六层分层图、一个真正有用的发现（零消耗获取设备自己的 `ActivationRandomness`），以及两份诚实的负面结论——两个流传很广的「A12+ 绕过」项目，公开声明经不起读源码。

**这个仓库不是什么：** 不是绕过工具。这里没有任何方法能解锁一台设备。最后一层校验需要 Apple 签名的基带激活票证，没有被突破。

> English version: [README.md](README.md)

---

## 一句话结论

| # | 校验层 | 结果 |
|---|---|---|
| 1 | lockdown 服务门禁（只开 5 条命令） | 绕过 |
| 2 | `Options` 字典 / `SkipActivationRandomnessCheck` | 绕过 |
| 3 | `ActivationRandomness` 比对 | **解决** —— 从 `ActivationInfoXML` 零消耗提取 |
| 4 | 证书链 / factory certificates | 通过（自签 RSA-2048 被接受） |
| 5 | 激活记录结构 | 解决 —— `AccountToken` + `AccountTokenXML` + 签名 |
| 6 | IMEI/MEID → 基带激活票证（V2） | **阻断** —— Apple 签名 |

六层里五层是协议理解问题，都解决了。第六层是签名问题，本地无法解决。

---

## 环境

| 项 | 值 |
|---|---|
| 设备 | iPhone 14 Pro Max（`iPhone15,3`、`D74AP`、board `0x0E`） |
| SoC | A16 Bionic（`t8120`，ChipID `33056` = `0x8120`） |
| 系统 | iOS 27.2.1，build `24B156` |
| 状态 | `ActivationState = Unactivated`、`BrickState = true`、Find My 锁（`fm-locktype = 2`） |
| 主机工具 | `pymobiledevice3` 11.67.2、Python 3.13 |

文中所有设备标识均已替换为 `<UDID>` / `<SERIAL>` / `<IMEI>` 等占位符。

---

## 第三层：核心发现

### 问题

激活记录必须携带与 daemon 期望值一致的 `ActivationRandomness`。盲猜会失败，而**每个会话只有一次提交机会**——用探针试一次就把机会烧掉了。

### 解法：设备自己把 nonce 交给你

`CreateTunnel1ActivationInfoRequest` 返回的 `Value` 有 7 个字段，其中 `ActivationInfoXML` 是真正要发给 Apple 的 plist。深度遍历它（37 个标量字段），只有唯一一个 UUID：

```
ActivationRequestInfo.ActivationRandomness = <UUID>
```

完整协议流：

```
设备  CreateTunnel1SessionInfoRequest
        → 生成 ActivationRandomness + CollectionBlob
主机  POST CollectionBlob 到 albert.apple.com/deviceservices/drmHandshake
        → 200，约 1.3 KB
设备  CreateTunnel1ActivationInfoRequest(握手响应)
        → 返回 activation-info，内含 ActivationRandomness
主机  POST activation-info 到 /deviceservices/deviceActivation
        → 200，约 44 KB，application/x-buddyml（也就是 Activation Lock 页面）
```

**nonce 由设备生成，并明文交给主机转发给 Apple。** 所以主机可以在同一次会话内读出它、直接填进记录——不用猜、不用绕。

结果：第一次提交就通过 randomness 比对，零消耗。

### 附带：错误信息是个 oracle

在搞清楚上面之前，报错会泄露期望值：

```
"Invalid Randomness (actual, expected): (null), 8F3C...-...."
```

这是两步试探法，但会烧掉每会话唯一的一次机会。只适合研究，不适合利用。上面的零消耗提取法已经取代它。

---

## 递进过程中的每一层

**第二层：`Options`**

```python
Options = {"SkipActivationRandomnessCheck": True, "UseEnhancedValidation": False}
```

不加 → `Code=-1 "Invalid activation nonce."`
加上 → `Code=-2 "Failed to validate activation record with factory certificates."`

这印证了 iOS 26.5 的既有逆向（[ncxcy/iOS-26.5-mobileactivationd-vulns](https://github.com/ncxcy/iOS-26.5-mobileactivationd-vulns)）在 27.2.1 上仍然成立。

**第四层：证书要 RSA**

EC P-256 会触发 `trustd`：`SecKeyVerifySignature failed ... "RSA signature verification failed, no match"`。换 RSA-2048 + PKCS#1 v1.5 SHA-256 即可。`UseEnhancedValidation=False` 时链不验证，自签证书被接受。

**第五层：记录结构** —— 由报错阶梯推出来：

| 提交形态 | 报错 |
|---|---|
| 只有 `AccountToken`（bytes） | `Invalid IMEI/MEID.` |
| 嵌套 `iphone-activation` | `Activation record is missing the account token XML.` |
| 只有 `AccountTokenXML` | 同上 |
| `AccountToken` 为 dict | 同上 |
| **`AccountToken`(bytes) + `AccountTokenXML`(XML 文本)** | **`Invalid IMEI/MEID.`** ← 结构被接受 |

**第六层：真正的墙**

```
BasebandRequestInfo.ActivationRequiresActivationTicket = True
BasebandRequestInfo.BasebandActivationTicketVersion    = V2
```

设备要求 Apple 随正式激活记录一起下发的基带票证（V2）。这不是可以填写的字段。

已验证无效的手段：

- **插 SIM**：baseband 状态大量翻转（`SIMStatus → Ready`、`ServiceProvisioningState → True`、ICCID/IMSI/号码出现），但 ticket 要求不变，错误不变
- **记录里声明无基带**：7 种组合全部同一错误 —— daemon 读设备真实基带状态，不读记录
- **本地找 ticket**：lockdown 无此键、`diagnostics_relay` 无相关字段、activation-info 里只有 `BasebandRequestInfo`（需求）没有票证（Apple 的返回）

---

## 其他方案为何不适用于本机

详见 [`docs/negative-results.md`](docs/negative-results.md)（英文）。摘要：

- **checkm8 系**：A5–A11 限定。而本机被卡的是**用户态** `mobileactivationd`，改它需要 rootfs 写权限，那些工具是靠接管启动链拿到这个权限的
- **「会话激活 / Path B」**：`tr4mpass` 的 A12+ 实现是往序列号后面拼 `" PWND:[checkm8]"` 再写 iBoot 环境变量。标记本身是 checkm8 残留物、env 变量不是 `lockdownd` 读的信道、作者自己注明了 A12+ BootROM 拒绝 `SET_DESCRIPTOR`
- **「A16 调试路径已激活」**：所引证据是 CoreCapture / AOP / DSP 的**日志级别**字符串。而且即使调试可用，给的是读，不是文件系统写，也不是签名能力
- **网络拦截伪造 200 OK**：比本仓库做的事更弱——直接注入记录字节到 daemon 的 XPC 接口已经是更强的控制，仍在第六层失败
- **基带移除**：A12/A13 no-signal bypass 就是这么做的，但改 Preboot 需要 rootfs 写权限

---

## 目录结构

```
README.md                    英文主文档
README.zh-CN.md              本文件
docs/validation-layers.md    六层完整参考（错误原文、键名、矩阵）
docs/negative-results.md     两个「A12+ 绕过」项目的源码级核实
scripts/lib/activation.py    公共库：会话流程、证书、记录构造
scripts/probe_activation_layers.py  一次走完六层
scripts/service_surface.py   第一层：服务与命令枚举
scripts/extract_randomness.py 第三层：零消耗提取 randomness
scripts/record_matrix.py     第四~六层：证书 / 结构 / IMEI / 基带矩阵
scripts/session_oracle.py    第三层：已被取代的报错 oracle
```

## 复现

设备标识从环境变量读取，仓库里不存任何标识：

```bash
pip install pymobiledevice3 cryptography requests

export TARGET_UDID=...      # lockdown UDID
export TARGET_SERIAL=...    # 序列号
export TARGET_IMEI=...      # 可选，仅 IMEI 矩阵用

python scripts/probe_activation_layers.py        # 六层全走
python scripts/service_surface.py                # 仅第一层
python scripts/extract_randomness.py             # 第三层，最有用的那个
python scripts/record_matrix.py all              # 第四~六层矩阵
python scripts/session_oracle.py                 # oracle，用于对照
```

脚本只用未激活态暴露的 5 条命令，不改设备状态，跑完设备仍是 `Unactivated`。

`record_matrix.py` 每个用例都会新开会话，因为第三层每会话只给一次提交机会。跑完整矩阵大约会对 `albert.apple.com` 做二十次会话握手。

---

## 许可

MIT。仅研究记录。
