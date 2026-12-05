# TW_PVF-HM：台服黑猫 PVF 目录树转换

用于本地格式互操作研究：将已有 classic 头、但目录不是标准编码的黑猫 `Script.pvf` 转成新的容器。**它不是 Headerless 转换器**；`pvf_headerless_to_classic_converter.py` 是保留的历史文件名。程序不联网，不运行游戏或登录器，不解包成散文件。本仓库不提供原始或转换后的 PVF、客户端、登录器或第三方读取器。

## 使用方法

需要 Python 3.10+，仅用标准库。准备一份自己有权处理的 `Script.pvf`。Windows 下把它放到脚本同目录，再双击 `convert_default.cmd`。默认输出为：

- `黑猫_Script_tool_openable_classicrot.pvf`
- `黑猫_Script_tool_openable_classicrot.pvf.summary.json`

批处理接收输入、输出、摘要三个可选位置参数，并会传入 `--force`，可覆盖已有输出。想避开覆盖，保留原文件备份，改用下面的命令且不要加 `--force`：

```powershell
python .\pvf_headerless_to_classic_converter.py convert --src .\Script.pvf --out .\Script_classic.pvf --summary .\Script_classic.pvf.summary.json
```

不要把摘要路径设成输入或输出文件。转换可能占用较多内存和磁盘空间；不要把带绝对路径、容器内部路径的摘要提交到公开仓库。

## 识别和转换范围

- 默认 `--input-codec auto`，尝试 `none`、`legacy-rot`、`classic-rot`、`xor32`、`private-rot3`。旧样本笔记记录了 `private-rot3`，不能据此断言每个黑猫版本都相同。
- 输出默认 `classic-rot`，也可选择 `legacy-rot` 或 `none`。后者只改变目录的编码，不等于 payload 明文。
- 复制 payload 后，代码始终运行启发式标记检查，可能归一化部分脚本条目的起始两字节。**当前没有关闭此步骤的参数**；只有没有匹配项时才能预期整个 payload 不变，总字节数相同不能证明这一点。

## 验证

摘要里的 `input_codec` 是实际检测值，`output_codec` 是请求值，`verify_output_codec` 是重读时检测到的值。检查预期编码、`parsed_entries` 和 `verify_entries`，以及 `token_magic_normalization.normalized_token_magic_count`。再用自己安装的可信 classic PVF 读取器打开输出并抽查已知条目。

本次审阅只收到源码与文档，没有真实黑猫 PVF 或第三方读取器可测试。目录布局、候选检测和标记行为见 [转换过程与算法](./明文PVF转换过程_算法.md)。
