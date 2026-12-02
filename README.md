# 目标160+ B002 iOS
SwiftUI 原生客户端，iOS 16+，iPhone/iPad。与 B002 服务端配合使用。
首次 push 自动触发 macOS 构建；也支持 Actions 手动运行。构建成功后，在对应 run 的 Artifacts 下载 Target160Plus-B002-unsigned，解压获得未签名 IPA，必须签名后才能安装。尚未在 Xcode 实际编译或真机验证。
APP「我的」中配置 HTTPS 服务端地址和 study 密码。不要把密码或 DeepSeek API 密钥提交到 GitHub。保留 B002 原 bundle identifier，便于后续覆盖升级。
