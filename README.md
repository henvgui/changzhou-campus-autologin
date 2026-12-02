# 常州工学院校园网自动登录

用于 Windows 的普通校园网自动认证工具。连上 **常州工学院、常州工学院 2、eduroam、CZUST** 中的任意一个后，程序会检查网络状态。已联网时直接退出。识别到学校的普通校园网认证页后，会用你在本机保存的学号和密码登录，并检查能否上网。

当前版本为 **0.3.2**。普通校园网登录已通过实机验证。宿舍运营商登录暂未支持。

## 安装和使用

1. 在 GitHub 上选择 **Code → Download ZIP**。把压缩包解压到一个固定文件夹，供后台任务后续运行。
2. 安装 **Python 3.13（Windows x64）**，保留安装选项中的 Python Launcher，使 `py -3.13` 可用。 [Python 官方下载](https://www.python.org/downloads/windows/)
3. 双击项目里的 `setup.cmd`。首次安装需要互联网，看到 `Ready` 后即可关闭窗口。
4. 在项目文件夹内打开 PowerShell，复制执行下面这条命令，注册 Windows 后台任务。命令中的执行策略只适用于这次启动的 PowerShell 进程。

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\install-campus-auto.ps1"
   ```

5. 双击 `set-campus-credentials.cmd`，输入**你自己的学号和校园网密码**。输入密码时窗口不会显示字符。凭据保存在当前 Windows 用户的凭据管理器中。

完成后，正常连接校园 Wi-Fi 即可。Windows 用户登录时，任务也会检查一次当前网络。

## 常见操作

| 需求 | 操作 |
| --- | --- |
| 手动检查网络并尝试登录 | 双击 `login-campus.cmd` |
| 修改学号或密码 | 再次运行 `set-campus-credentials.cmd` |
| 查看当前联网状态 | 双击 `diagnose.cmd` |
| Wi-Fi 掉线后自动重连 | 在 Windows 的已知网络设置中，为使用的校园 Wi-Fi 开启「自动连接」 |
| 停用后台自动登录 | 在 Windows「任务计划程序」中禁用 `CampusAutoLogin-Changzhou` |
| 移除后台任务并删除已保存凭据 | 在任务计划程序中删除 `CampusAutoLogin-Changzhou`，再在项目目录执行下方命令 |

```powershell
.\.venv\Scripts\python.exe -m campus_autologin credentials delete
```

如果校园网拒绝认证或要求交互，先在浏览器查看提示，再通过 `set-campus-credentials.cmd` 更新凭据并恢复后台登录。日志位于 `%LOCALAPPDATA%\CampusAutoLogin\logs`。向他人反馈问题时，可以提供运行结果和大致时间。

## 凭据和传输

学号和密码由每位使用者在本机录入。仓库没有预设账号。程序只向已核对的校内认证地址提交凭据。该认证接口使用普通 HTTP，传输本身没有加密。HAR 可能包含学号、密码或登录会话，请留在本地。 [安全说明](SECURITY.md)

## 开发与验证

安装依赖后，在 PowerShell 中运行：

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m pyflakes src tests scripts
.\.venv\Scripts\python.exe -m pip check
```

了解项目结构、验证范围和离线诊断方法。 [实现说明](docs/ARCHITECTURE.md) · [验证记录](docs/TESTING.md) · [HAR 采集说明](docs/PORTAL_CAPTURE.md)
