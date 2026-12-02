## 变更说明

<!-- 说明改了什么，以及为什么改。 -->

## 关联 Issue

Closes #

## 变更类型

- [ ] Bug 修复
- [ ] 新功能
- [ ] 文档
- [ ] 构建或 CI
- [ ] 重构

## 测试平台

- [ ] Windows x64
- [ ] Windows x86
- [ ] Windows ARM64
- [ ] macOS x64
- [ ] macOS ARM64
- [ ] Linux x64
- [ ] Linux ARM64
- [ ] 不适用（仅文档或 CI）

> macOS 和 Linux 尚未实机测试。如果本次修改涉及这两个平台，请注明哪些内容实际运行过，哪些仅完成交叉编译。

## 验证

```text
go test ./...
GOOS=... GOARCH=... go build -trimpath -buildvcs=false -o ...
```

## 检查项

- [ ] 已执行 `gofmt`。
- [ ] Windows 下 `go test ./...` 通过。
- [ ] 受影响目标的交叉编译通过。
- [ ] 未提交证书、本地配置、凭证或构建产物。
- [ ] 行为变化已同步更新文档。
- [ ] 已明确说明 macOS/Linux 的测试状态。
