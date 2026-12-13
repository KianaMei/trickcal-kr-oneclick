# Trickcal: Revive（韩服）汉化工程总结与一键更新工具

本工具集 (`Trickcal_OneClick`) 是一套**完全独立、不依赖任何外部历史目录**的 Trickcal 韩服汉化更新、动态密钥提取、翻译记忆管理、规范打包、全量自检与手机 ADB 安装工具，适配 **Ver 10704（2026-12-10）及其后续版本**（10704 起改用 v3 取密钥：读取运行中游戏的运行时数据 + Unicorn 仿真；同时向下兼容 1.6.91 的 v2 静态逆向，并可读取旧版明文键表作为跨版本翻译记忆）。

---

## 〇、名字对照表（必须遵守）

**名字、地名、称谓一律采用社区作者「如日然人」的译法**，以根目录的对照表为准：

- `D:\D-code\Trickcal汉化20261008_151704\名字对照表.md`：阅读版；`名字对照表.tsv`：正本（工具读取的就是它）。
- `Trickcal_OneClick\names\名字对照表.tsv` 是给 git 留档的副本；根目录那份被手工修改时以根目录为准。
- 表里的「中文」列是作者 2026-12-10 汉化包里用得最多的写法；「其他写法」列是他自己偶尔混用的写法，只用于识别旧译文，新译文不使用。
- 表里没有的新名字：先不要自己音译，等作者的新包出来后补进表里。

打包时工具会按这张表检查（`name_deviations`）：原句里出现角色名或地名、而译文里没有用表中写法的行数。这个数只是参考，里面包含作者本人行里他自己的另一种写法，以及和普通词同形的名字（如 `나타` 也是「出现」的一部分）。

**译文底本**：2026-12-13 起，翻译记忆库以作者的 2026-12-10 汉化包为底，他翻译过的行一律用他的译文（UI 65,015 行、剧情 254,628 行）；他没有翻译的 654 行（UI 428 行、剧情 226 行）由记忆库里原有的社区补全译文和本次会话的译文补齐。以后拿到作者的新包，按下面「场景 D」吸收进记忆库即可。

---

## 一、三代版本演进与核心技术总结

| 版本节点 | Unity 容器 | 文件名 | 加密方案 | 主 UI 表格式 | 剧情表格式 |
|---|---|---|---|---|---|
| **1.6.55 (2026-10-08)** | UnityFS v8 (`6000.3.13f1`, `0x243`) | 明文 `kr.client` / `scenariotextkr.client` | `PBKDF2-SHA1` 派生 48B (32B Key + 16B 固定 IV) → AES-256-CBC | MessagePack 字典 (LZ4BlockArray) | 单文件 MessagePack 字典 |
| **1.6.61 (2026-10-15)** | UnityFS v8 (`6000.3.13f1`, `0x243`) | 明文 `kr.client` / `paged/scenariotextkr` | 同上（旧 PBKDF2 Key + IV） | **`TXT1`**（UTF-8 键池 + UTF-16LE 值池） | **分页 `paged/`**（1,179 页 LZ4BlockArray + 1 索引） |
| **1.6.91 (2026-11-26)** | UnityFS v8 (`6000.3.13f1`, `0x243`) | **哈希混淆** `f69fee0f7f334b6a2.client` / `paged/t355496a9f1d10f66` | **原生安全库 `libpa*.so` 动态密钥 + 4B 魔数 + 每文件独立 IV** | **`TXT2`**（64 位 SplitMix64 键哈希升序表 + UTF-16LE 值池，65,456 行） | **分页 `paged/`**（1,229 页 LZ4BlockArray + 1 索引，255,079 行） |
| **10704 (2026-12-10)** | UnityFS v8 (`6000.3.13f1`, `0x243`) | **哈希混淆** `f3480ad8d009da8fa.client` / `paged/t3c64b81c5973313d` | **架构重写**：`libpa*.so` 只剩 1 个 `q…` 导出（返回 33 槽位置换函数表）+ `JNI_OnLoad`；种子由 il2cpp 分 4 段喂入；密钥由 16 个处理函数组成的状态机派生；**魔数改为按文件名计算** | **`TXT2`**（同结构，66,159 行） | **分页 `paged/`**（1,242 页 + 1 索引，258,081 行） |

### 1.6.91 加密与表结构完整规格（已实机验证）

1. **`global-metadata.dat` 混淆**：`libil2cpp.so` (`MetadataLoader::LoadMetadataFile`) 使用 `.rodata` 中 1,498 字节密钥表循环异或还原出标准 `0xFAB11BAF` (v39) 元数据。
2. **动态主密钥 `MASTER_KEY`（32 字节，每次更新随 `libil2cpp.so` 变化）**：
   - `libil2cpp.so` 在启动时动态构造 32 字节运行时种子 `seed32`，传入 `libpa*.so` 注册；
   - `libpa*.so` 拼接 `const16 (16B)` + `libil2cpp.so 的 ELF GNU Build-ID (20B)` + `seed32 (32B)` 计算 SHA-256，再经内部状态机产出 32 字节 **`MASTER_KEY`**；
   - 1.6.91 实测：`Build-ID = 6e9ed9c98882130633a390c57a896edaa3d4faa6` → `MASTER_KEY = ee668f0e54ede316d0a456b45878b54c9f7ebb82bc660442a173f6e3404f2c1d`。
   - **本工具不写死任何偏移地址**：`trickcal_crypto.py` 会自动扫描新版 `libpa*.so` 导出表、自动追踪 `libil2cpp.so` 中的 P/Invoke 调用链，并通过 ARM64 CPU 仿真器（Unicorn）直接跑出任意新版本的 `MASTER_KEY`。
3. **文件封装与加密**：
   - 文件格式：`[4B 魔数] + AES-256-CBC(key=MASTER_KEY, iv=IV, pkcs7(明文))`
   - 4B 魔数：`HMAC-SHA256(MASTER_KEY, b"check")[:4]`（1.6.91 为 `55 81 c7 9a`）
   - 每文件 IV：`HMAC-SHA256(MASTER_KEY, b"iv:" + TextAsset.m_Name.encode("utf-8"))[:16]`
4. **`TXT2` 主 UI 表结构与键哈希**：
   - 外层：`27B 表头` + `u32(outer_len)` + `MessagePack LZ4BlockArray (ext 98)` → `msgpack bin(TXT2)`
   - 内层：`b"TXT2"` + `u32 count` + `u32 ver` + `u64 key_hash[count]` + `u32 val_off[count+1]` + `UTF-16LE 值池`
   - `key_hash` 算法：取 `HMAC-SHA256(MASTER_KEY, b"text-key")[:16]` 作为两个 64 位种子 `(k0, k1)`，按 8 字节小端分块做 SplitMix64 混合。
   - **跨版本抗哈希轮换机制**：因为每次换 `MASTER_KEY` 所有 `TXT2` 的 64 位哈希都会整体变化，本工具的翻译记忆库 `tm/master_tm.json.gz` 同时保存 **① 历史明文键→中文**（用新 `MASTER_KEY` 实时重算新哈希匹配）和 **② 韩文原文→中文**（原文精确匹配），双重兜底确保更新后自动命中 99%+。
5. **UnityFS 容器规范**：
   - 必须使用 `UnityPy` 的 `save(packer="original")` 保持 **`UnityFS v8` / `6000.3.13f1` / `flags=0x243`**（16 字节对齐头部与块表、128KB LZ4HC 分块）。**切勿使用 `packer="lz4"`**（会把 `flags` 改成 `0xc2`）。

---

### 10704 加密变化与 v3 取密钥方式（已实机验证：小米 15 Pro / KernelSU root / 酷游空间）

1. **封装**：仍是 `[4B 魔数] + AES-256-CBC(MASTER_KEY, IV, pkcs7(明文))`，IV 仍是 `HMAC-SHA256(MASTER_KEY, b"iv:" + 名字)[:16]`；
   但魔数不再是固定值，而是**按文件名**计算：`HMAC-SHA256(MASTER_KEY, b"check:" + TextAsset.m_Name)[:4]`。
   所以每个表文件的头 4 字节都不一样，解密/加密时按文件名现算（工具会自动识别 v2/v3 两种规则）。
2. **`libpa*.so` 架构重写**，1.6.91 的静态特征全部失效：
   - 导出只剩 1 个 `q[16hex]`（参数是输出表指针和槽数，返回 33；内部把 27 个函数指针按 `.rodata` 里的置换表散到 33 个槽位，6 个是诱饵槽）和 `JNI_OnLoad`（注册 4 个 JNI 方法）；
   - 32 字节运行时种子不再一次性传入，而是由 il2cpp 分 **4 段（各 8 字节）** 经不同槽位函数喂入 libpa 的 `.bss`（地址 `0x98229`，喂满 4 段后置就绪标志）；
   - 摘要 = 对「ELF 头片段 + 种子 + 另两段 32 字节素材」做定制哈希，缓存在 libpa `.bss`；
   - `MASTER_KEY` 由一个 **16 个处理函数组成的状态机**（初态 `0x4afe6a53`、终态 `0x399cf5dd`，经 16 项函数表 + 16 字节选择表分发）从摘要派生，每次解密现算，不落地缓存。
3. **v3 取密钥的做法**（`trickcal_crypto.derive_master_key_v3`）：
   - 不再去静态追 il2cpp 的 4 段种子。游戏运行时，用 root **只读**读取游戏进程里 libpa 的 `.data+.bss`（约 12KB）；
   - 把 libpa 按 vaddr 原样映射进 Unicorn，完成 RELATIVE 重定位，装入读出的运行时数据，再**直接调用 libpa 自己的「取密钥」函数**（`0x62d60`），导入的 libc 函数（memcpy/memset/strlen 等）在 PLT 处模拟；
   - 函数地址不写死：由 SplitMix64 常量 `0x94D049BB133111EB` 找到文本键哈希函数 → 它的懒加载初始化调用是 HMAC 封装（含 ipad `0x36`/opad `0x5c`）→ 封装内第一个 `bl` 就是取密钥函数；
   - 结果用手机上的真实表文件做解密回环校验（魔数 + PKCS7 + 能解出明文），校验不过不会写入密钥缓存。
4. **因此流程有一处变化**：v3 取密钥时**游戏必须正在运行并已进入主界面**（种子在运行时才会生成）；
   安装前工具会自动结束游戏进程（酷游里的游戏不在系统 `pm` 里，有 root 时按 pid 结束，不影响酷游本身）。需要 root（adb shell 为 root 或已授予 su）。

## 二、目录结构说明

```text
Trickcal_OneClick/
├── 一键工具.bat          # 双击即可使用的中文交互菜单
├── trickcal_tool.py      # 主命令行程序（拉取/建库/打包/体检/安装/回滚）
├── trickcal_crypto.py    # 动态逆向密钥提取 + 加解密 + TXT2/Paged 编解码引擎
├── README.md             # 本说明文档
├── fonts/                # 最新 4K 中文字体（one mobile pop + systemfont）
├── requirements.txt      # Python 依赖清单 (pip install -r requirements.txt)
├── tm/
│   └── master_tm.json.gz # 压缩持久化翻译记忆库（已预置 1127 版 + 1011 补全，共 31 万+ 译文；10704 新增的 3,525 行已于 2026-12-13 并入）
├── cache/
│   └── latest_key.json   # 最近一次提取的新版 MASTER_KEY 缓存
├── backups/              # 安装前自动备份的手机原版文件（支持一键还原）
├── work_pull/            # 从手机自动拉取的新版二进制与原版大表
└── output/               # 生成并通过全量自检的汉化补丁及新增未翻文本 TSV
    ├── Packages/         # 可直接覆盖到游戏的完整补丁目录
    ├── untranslated_ui.tsv
    └── untranslated_story.tsv
```

---

## 三、以后游戏更新时的标准操作流程

### 场景 A：游戏刚更新完，一键自动出新版汉化包并装进手机
1. 先在酷游（Kuyo）里把游戏更新到最新版并**进到主界面（大厅）**，让游戏把新版原表全部下载完。**保持游戏运行，不要关闭**——10704 起取密钥要从运行中的游戏进程读取运行时种子（安装前工具会自动结束游戏）。
2. 手机连电脑（确保 `adb devices` 能看到设备；连着多台设备时用 `--serial` 或环境变量 `ANDROID_SERIAL` 指定），双击 **`一键工具.bat`**。
3. 选择 **`[1]`**（或命令行执行 `python trickcal_tool.py auto-update --install`）：
   - 自动从手机拉取新版 `libpa*.so` 与整个 `Packages/table` 目录（文件名每次更新都会变，不再按体积猜）；
   - 自动定位新版 `libpa*.so` 的取密钥函数，只读读取运行中进程的运行时数据，用 Unicorn 仿真派生新版 `MASTER_KEY`，并用手机上的真实表文件做解密回环校验；
   - 自动扫描定位新版 UI 表和剧情分页表（哪怕官方再次改混淆文件名也能自动找到）；
   - 从 `tm/master_tm.json.gz` 自动继承全部已有译文并无损重建 `TXT2` 与全部分页；
   - 自动执行 **100% 解密回环体检**（校验 `flags=0x243` 且 0 损坏页）；
   - 自动先备份手机当前原文件到 `backups/`，再推送新版补丁、修复 `uid:gid` 与 `660` 权限、校验设备端 MD5。

### 场景 B：要把新版本新增的几百条韩文也顺手翻完
1. 选 **`[2]`** 跑完后，打开 `output\untranslated_ui.tsv` 和 `output\untranslated_story.tsv`。
2. 在第 3 列 `chinese` 填入中文翻译（可以丢给 AI 批量翻译），保存为 `custom_extra.tsv`。
3. 选 **`[3]`** 重新打包并自动安装到手机；确认没问题后还可以运行 `export-tm --tsv custom_extra.tsv` 把新译文永久合并进 `tm/master_tm.json.gz`。

---

## 环境安装（换新电脑时）

需要 Python 3.10+ 与 ADB（`platform-tools`）：

```bash
pip install -r requirements.txt
```

> 致谢与声明：本仓库内预置的中文字体（`ONE Mobile POP CJK Combined` / 4K `SystemFont`）与基础译文记忆整理自社区作者 `如日然人` 发布的汉化补丁及社区补全记录，仅供个人学习研究与跨版本自用备份。

### 场景 C：如果某次装完进不去游戏，一键回滚
- 双击 `一键工具.bat` 选择 **`[5]`**（或执行 `python trickcal_tool.py restore`），即可把最近一次自动备份的原版文件原样推回手机。

### 场景 D：以后如果别人发了新的第三方 `.7z` 补丁，想吸收它的新译文进自己的记忆库
```bash
python trickcal_tool.py export-tm ^
  --orig-ui "work_pull\orig_table\<原版UI表>.client" ^
  --patch-ui "<新补丁>\Packages\table\<新UI表>.client" ^
  --orig-paged "work_pull\orig_table\paged\<原版剧情>" ^
  --patch-paged "<新补丁>\Packages\table\paged\<新剧情>"
```

更省事的做法（2026-12-13 实际使用的就是它）：`python tools\rebase_tm.py "<新补丁>\Packages"`。
它会把作者包里已翻译的行全部设为记忆库条目，并把他没翻的行里的名字按《名字对照表》改正，然后重新 `build` 即可。

对照表本身也是从作者的包里提取的：`python tools\build_glossary.py "<作者包>\Packages" tools\glossary_auto.tsv`，再运行 `tools\finalize_glossary.py` 生成根目录的对照表（最终写法和备注写在 `finalize_glossary.py` 的 `FINAL` / `ALT` / `NOTE` 里，新增名字时在那里登记）。

---

## 四、未来大改时的边界提醒

- **自动覆盖的场景**：常规周更/活动更新、更换 `Build-ID`/`seed32`/`MASTER_KEY`、更换混淆文件名、增删文本条目与剧情页数，**全部由本工具自动消化**。
- **需要人工再逆向一次的场景**：仅当官方彻底重写加密架构（例如放弃 `libpa` 6 槽位 vtable 架构、新增 `TXT3` 新二进制格式、或上线强制全量 MD5 防篡改拦截）时，才需要重新分析新版 `libil2cpp.so` / `libpa*.so` 并更新 `trickcal_crypto.py`。
