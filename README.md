# EasyMo_OTAHero v1.0 — OTA 劫持推送套件

把 RPKProxyV2 逆向结论（hosts 劫持 + 自签证书 TLS 接管 + SNI 嗅探 + MITM 抓包）
与展锐手表 OTA 协议/三重校验逆向结论合体，形成一套「**劫持版本接口 → 下发自定义 OTA 包**」的工具。

> 仅用于自有设备的固件研究与恢复（变砖修复、降级、自编译固件刷写）。
> 请勿用于伪造他人设备或攻击厂商服务器。

## 1. 文件清单

| 文件 | 说明 |
|---|---|
| `ota_push.py` | 主程序：`serve` / `relay` / `sign` / `selftest` |
| `ota_pkg.py` | OTA `OTA\0` 容器解析、三重校验（XOR/SUM/CRC32）、修复、记录表/BSDIFF 段扫描、字节修补 |
| `kp01.py` | RPKProxy KP01 v3 资源容器加解密（`CERT`/`KEYD`/`RPKD`） |
| `dist/EasyMo_OTAHero.exe` | Windows 单文件可执行（无需装 Python） |
| `dist/EasyMo_OTAHero_Pkg.exe` | OTA 包处理独立 CLI（无需装 Python） |
| `build_exe.sh` | exe 构建脚本（wine + PyInstaller） |
| `logs/` | 运行产物：自签证书、抓包、日志、凭据抽取 |

## 2. 原理（固件实证）

1. **版本检查**：`POST https://watch.okii.com/smartwatch/version/v2/4GWatch`，
   请求体为 gzip JSON（含 `model`、当前 `version`），带 `Eebbk-Key-Id` / `Eebbk-Sign` 头。
2. **伪造响应**：返回 `code == "000001"`，并在 `data` 中给 `filePath`（下载 URL）、
   `version`、`buildTime`、`size` 等字段，设备即认为有新版本。
3. **OTA 包**：`OTA\0` 容器，头部 0x14 为新固件大小，0x18 为目标版本时间戳；
   body 起点为 `tbl_len`（@0x90），校验覆盖 `[tbl_len:]`：
   - `checkXor` @0x98：body 字节异或
   - `checkSum` @0x9C：body 字节累加和
   - `checkCrc32` @0xA0：表区 CRC32（poly 0xEDB88320, init=0, 无最终取反）
4. **TLS 接管**：自签一张 `CN=watch.okii.com`、`CA:TRUE`、带全部 9 个 OTA 域名 SAN 的证书；
   通过写 hosts 把域名指向本机热点 IP，443/80 双监听，SNI 嗅探兜底；
   这条路径与 RPKProxyV2 实证一致（设备在该场景下接受自签根）。
5. **Eebbk-Sign**：`md5("http://" + host[:port] + path + body + key)`，key 默认 `EebbkKf1Watch`；
   用于 `relay` 模式或自行构造请求。

## 3. 快速开始（Windows，管理员）

```
:: 1) 一步到位：劫持并推送自己的包（版本号自动 = 设备上报版本 + 1）
EasyMo_OTAHero.exe serve --pkg patched.ota --hotspot-ip 192.168.137.1

:: 2) 包校验不过时自动重算三重校验
EasyMo_OTAHero.exe serve --pkg patched.ota --fix-checksum

:: 3) 先用 relay 抓一次真实设备的升级请求（拿 keyId / 签名 / 请求体样本）
EasyMo_OTAHero.exe relay --hotspot-ip 192.168.137.1
```

操作步骤：
1. 电脑开移动热点，把热点网卡 IP 设为 `192.168.137.1`（Windows 移动热点默认网关即是）。
2. 以管理员运行上面 `serve` 命令（写 hosts 与绑 80/443 需要管理员）。
3. 手表连该热点 → 设置/关于 → 检查更新 → 应提示有 `v6.1.9` 之类的新版本 → 确认下载安装。
4. 结束后 `Ctrl+C`，程序自动清理 hosts。

`serve` 关键参数：

| 参数 | 默认 | 说明 |
|---|---|---|
| `--pkg` | - | 要下发的 `.ota` 包 |
| `--res-pack` | - | KP01 资源包；自动取其中 `CERT`/`KEYD`/`RPKD`（RPKD 可作 OTA 包） |
| `--version` | `auto` | `auto`=设备上报版本+1；也可固定如 `9.9.9` |
| `--buildtime` | 当前时间戳 | 伪造 `buildTime` |
| `--hotspot-ip` | `192.168.137.1` | hosts 写入的地址，也是 443 监听地址 |
| `--http-port` / `--https-port` | `80` / `443` | 可改非标准端口 |
| `--no-https` / `--no-hosts` | 关 | 调试用：只跑 HTTP / 不改 hosts |
| `--cert` / `--key` | 自动生成 | 使用已有证书 |
| `--cert-cn` / `--new-cert` | `watch.okii.com` | 自签 CN、强制重签 |
| `--serve-path` | `/ota/pkg.ota` | 包下发路径 |
| `--public-url` | - | 直接指定 `filePath` 的完整 URL |
| `--fix-checksum` | 关 | 校验不过时自动重算三重校验后再下发 |
| `--allow-invalid` | 关 | 强制下发（设备大概率拒装，慎用） |
| `--fix-port` | 关 | 释放占用 80/443 的进程（破坏性，会杀进程） |

`relay` 模式：MITM 转发到真实上游并抓包，产物在 `logs/`：
`requests.jsonl`（请求/响应）、`captured_creds.jsonl`（`Eebbk-Key-Id` 等头）、`relay_capture.log`。
加 `--passthrough` 可纯 TCP 透传不拦截。

## 4. 包处理 CLI（`EasyMo_OTAHero_Pkg.exe` 或 `python ota_pkg.py`）

```
EasyMo_OTAHero_Pkg.exe info    patched.ota        # 头字段 / 记录表 / 补丁段概览
EasyMo_OTAHero_Pkg.exe verify  patched.ota        # 三重校验逐项 PASS/FAIL
EasyMo_OTAHero_Pkg.exe fix     broken.ota out.ota # 重算 XOR/SUM/CRC32
EasyMo_OTAHero_Pkg.exe patch   a.ota --off 0x180 --hex deadbeef -o b.ota   # 改字节(自动重算校验)
EasyMo_OTAHero_Pkg.exe records a.ota              # 展开记录表
```

`sign` 子命令（在 `EasyMo_OTAHero.exe` 里）：

```
EasyMo_OTAHero.exe sign --host watch.okii.com --path /smartwatch/version/v2/4GWatch \
    --body '{"model":"ANTISW3"}' --key EebbkKf1Watch
```

## 5. 离线自测

```
python ota_push.py selftest
```

覆盖：OTA 包解析/三重校验/修复/记录表/BSDIFF 扫描 → KP01 往返及与 RPKProxyV2 真实产物兼容
→ Eebbk-Sign → 本机 TLS 服务器完整 serve 链路（版本伪造 + 自动递增 + 包下发 + Range 206）
→ 凭据抽取。预期最后一行 `SELFTEST: ALL PASS`。

Windows exe 同样支持：`EasyMo_OTAHero.exe selftest`。

## 6. 排障

| 现象 | 处理 |
|---|---|
| 写 hosts 失败 / 端口绑定失败 | 以管理员运行；确认 80/443 未被 IIS/代理占用（`--fix-port` 会杀占用进程，慎用） |
| 手表不提示更新 | 确认手表确实走该热点 DNS；用 `relay` 观察请求是否到达；确认域名列表覆盖（`OTA_DOMAINS`） |
| TLS 握手失败 | 检查证书 SAN 是否含设备请求的域名；若设备做了严格证书校验，此路径不成立（需要设备侧信任根，参见 RPKProxyV2 实证条件） |
| 版本不递增 | 设备上报版本格式异常时 `auto` 解析失败；用 `--version 9.9.9` 固定 |
| 设备下载后拒装 | 包未过三重校验（加 `--fix-checksum`）或设备端还有签名/版本防回滚校验（不在本工具覆盖范围内） |
| 下载中断 | 已支持 `Range`（206）；确认网络与防火墙放行端口 |

## 7. 已知边界（诚实声明）

- 已完成：离线端到端自测（Python 与 Windows exe 均全过）、静态格式与算法验证（对照真实
  RPKProxyV2 产物与固件反汇编结论）。
- **未完成**：真机整链路刷写验证（需要一台真机 + 热点环境）。
- 设备端若存在超出三重校验之外的签名/防回滚策略，本工具无法绕过，需要另行逆向。
- `serve` 下发的包必须是该机型可接受的 OTA 包（同平台、版本时间戳正确）；否则即使校验通过设备也会拒装或变砖——刷机前务必备份、确认机型。
- `--fix-port` 会结束占用 80/443 的进程，属于破坏性操作，只在你清楚占用者是谁时使用。

## 8. 许可

MIT License，详见 `LICENSE`。仅用于自有设备固件研究与恢复。

---

## 常见问题 / FAQ

**Q：为什么手表不弹更新提示？**
A：先确认三件事：① 手表真的连上了你开的这个热点（不是别的 Wi‑Fi）；② 用 `relay` 模式看一眼手表发来的请求有没有到达本机；③ `OTA_DOMAINS` 里是否覆盖了它请求的域名。

**Q：`serve` 启动报 hosts 写入失败 / 端口绑定失败？**
A：Windows 请以管理员身份运行（写 `C:\Windows\System32\drivers\etc\hosts`、绑定 80/443 都需要）。若端口被占用，先确认占用者是谁；`--fix-port` 会结束占用进程，属破坏性操作，慎用。

**Q：设备连上了但下载后拒装？**
A：先看 `serve` 启动时的三重校验输出——失败就加 `--fix-checksum` 自动重算。校验通过仍拒装，多半是包本身不是该机型可接受的版本（机型/版本时间戳不对），或设备端还有额外签名/防回滚校验。

**Q：会不会把设备变砖？**
A：如果下发的 OTA 包不匹配当前机型/版本，设备可能拒装或异常。刷前务必备份、确认机型与包来源，并留一条原厂固件恢复路径。

**Q：没有真机怎么验证工具本身没问题？**
A：`EasyMo_OTAHero.exe selftest`（或 `python ota_push.py selftest`）会离线跑完整链路：OTA 包解析→三重校验→修复→本机 TLS 伪造版本接口→包下发→Range 206→凭据抽取，预期最后一行 `SELFTEST: ALL PASS`。

## 致谢与来源

- RPKProxyV2 公开逆向产物（hosts + 单张自签证书 CA:TRUE 打法、SNI 嗅探、relay 抓包、KP01 容器）。
- 展锐 Mocor RTOS 智能手表 OTA 协议与三重校验的固件逆向结论（`OTA\0` 容器、`checkXor/checkSum/checkCrc32`、版本接口 `POST /smartwatch/version/v2/4GWatch`）。
- 向所有做嵌入式固件公开研究、原样分享工具的同行致谢。
