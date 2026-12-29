# Reference artifacts

- `original.rc` —— 用户提供的原始附件（ELFHARD 加壳的 Android ARM64 ELF）。
- `unpacked.elf` —— 由 `tools/elfhard_unpack.py` 还原出的干净 ELF，入口 `0x2add0`。
- `SHA256SUMS` —— 两个文件的 SHA-256。

> `unpacked.elf` 只完成了“壳”的还原，原程序实际执行的业务负载由配置中的 `check_url` 在运行时下载，不在本仓库中。
