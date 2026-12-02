import argparse
import asyncio
import getpass
import json
import os
import sys
import tempfile
import warnings
from pathlib import Path

from . import __version__
from .auto_login import login_automatically, reset_authentication_pause
from .campus_login import CampusLoginStatus, login_campus
from .config import ConfigError, data_directory, load_config
from .credentials import CredentialError, CredentialStore
from .diagnostics.har import HarError, analyze_har
from .models import Credentials
from .network import diagnose
from .safe_logging import EventLog


def write_report(path: Path, report: dict, *, source: Path | None = None) -> None:
    if path.suffix.lower() != ".json" or (source and path.resolve() == source.resolve()):
        raise HarError("报告必须另存为 .json 文件，不能覆盖原始 HAR。")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=".report-", suffix=".tmp", delete=False
        ) as handle:
            temporary = Path(handle.name)
            json.dump(report, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="校园网诊断与普通校园网登录")
    result.add_argument("--version", action="version", version=__version__)
    result.add_argument("--config", type=Path, help="不含账号密码的 TOML 配置")
    commands = result.add_subparsers(dest="command", required=True)
    doctor = commands.add_parser("doctor", help="只检测网络，不登录")
    doctor.add_argument("--save", action="store_true", help="保存到 private/reports/network.report.json")
    commands.add_parser("login-campus", help="检测网络并在已识别的普通校园网认证页尝试一次登录")
    commands.add_parser("login-campus-auto", help="由 Windows 在连接已知校园 Wi-Fi 时调用")
    har = commands.add_parser("har", help="离线分析一份 HAR；不显示参数值")
    har.add_argument("path", type=Path)
    har.add_argument("--scenario", required=True, choices=["dorm", "campus"])
    har.add_argument("--output", type=Path)
    commands.add_parser("har-batch", help="分析 private/captures 中的 dorm.har 和 campus.har")
    credentials = commands.add_parser("credentials", help="Windows 安全凭据操作")
    credentials.add_argument("action", choices=["set", "status", "delete"])
    return result


def _analyze(path: Path, scenario: str, output: Path | None, log: EventLog) -> None:
    report = analyze_har(path, scenario=scenario)
    destination = output or Path("private/reports") / f"{scenario}.report.json"
    write_report(destination, report, source=path)
    log.emit("har_complete", entries=report["entry_count"], candidates=report["candidate_count"])
    label = "宿舍" if scenario == "dorm" else "普通校园网"
    print(f"{label}：已分析 {report['entry_count']} 条请求，{report['candidate_count']} 条候选。")
    print("已保存结构报告；未发送任何 HAR 请求。原始 HAR 请暂留本地，不要公开上传。")


CAMPUS_LOGIN_MESSAGES = {
    CampusLoginStatus.ALREADY_ONLINE: ("当前已联网，已跳过认证。", 0),
    CampusLoginStatus.ALREADY_AUTHENTICATED: ("认证服务器显示已登录，已跳过重复认证。互联网连通性未确认。", 1),
    CampusLoginStatus.NO_SESSION: ("未找到当前网络的普通校园网认证参数。请在浏览器打开学校认证页查看。", 1),
    CampusLoginStatus.UNRECOGNIZED_PROFILE: ("当前认证状态或页面配置与实验室记录不一致，请用浏览器登录。", 1),
    CampusLoginStatus.REQUEST_ERROR: ("未能确认认证结果。请用浏览器查看校园网状态。", 1),
    CampusLoginStatus.NEEDS_BROWSER: ("认证服务器未接受本次登录。请在浏览器查看具体提示。", 1),
    CampusLoginStatus.AUTHENTICATED: ("校园网认证成功，已验证互联网连通性。", 0),
    CampusLoginStatus.INTERNET_UNVERIFIED: ("认证服务器确认成功，暂时未验证互联网连通性。请用浏览器查看。", 1),
    CampusLoginStatus.OTHER_WIFI: ("当前未连接已知校园 Wi-Fi。", 0),
    CampusLoginStatus.CREDENTIALS_REQUIRED: ("请运行 set-campus-credentials.cmd 保存校园网账号。", 1),
    CampusLoginStatus.COOLDOWN: ("最近提交过认证，本次跳过。", 0),
    CampusLoginStatus.AUTOMATIC_PAUSED: ("自动认证已暂停，请先用浏览器查看认证提示，再重新保存校园网账号。", 1),
}


def _set_credentials(store: CredentialStore, log: EventLog) -> Credentials:
    username = input("校园网账号（不写入日志）：").strip()
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass("校园网密码（不回显）：")
    credentials = Credentials(username, password)
    store.save(credentials)
    reset_authentication_pause(data_directory())
    log.emit("credentials_updated")
    print("已保存到 Windows 凭据管理器。")
    return credentials


def _login_credentials(log: EventLog) -> Credentials:
    store = CredentialStore()
    credentials = store.load()
    if credentials is not None:
        return credentials
    if not sys.stdin.isatty():
        raise CredentialError("请在交互式窗口运行 login-campus.cmd，并在本机输入账号密码。")
    print("首次使用程序登录，账号密码将保存到 Windows 凭据管理器。")
    return _set_credentials(store, log)


def main(argv: list[str] | None = None) -> int:
    # Windows terminals may not use UTF-8; escaped output is preferable to a crash.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    args = parser().parse_args(argv)
    log = None
    try:
        log = EventLog(data_directory() / "logs")
        if args.command == "doctor":
            result = asyncio.run(diagnose(load_config(args.config)))
            report = result.report()
            print(json.dumps(report, ensure_ascii=False, indent=2))
            if args.save:
                write_report(Path("private/reports/network.report.json"), report)
            log.emit("doctor_complete")
        elif args.command == "login-campus":
            status = asyncio.run(login_campus(load_config(args.config), lambda: _login_credentials(log)))
            message, exit_code = CAMPUS_LOGIN_MESSAGES[status]
            print(message)
            log.emit("login_complete", error=exit_code != 0, exit_code=exit_code)
            return exit_code
        elif args.command == "login-campus-auto":
            status = asyncio.run(login_automatically(load_config(args.config), data_directory()))
            message, exit_code = CAMPUS_LOGIN_MESSAGES[status]
            print(message)
            log.emit(f"auto_login_{status.value}", error=exit_code != 0, exit_code=exit_code)
            return exit_code
        elif args.command == "har":
            _analyze(args.path, args.scenario, args.output, log)
        elif args.command == "har-batch":
            found = False
            for scenario in ("dorm", "campus"):
                source = Path("private/captures") / f"{scenario}.har"
                if source.exists():
                    _analyze(source, scenario, None, log)
                    found = True
            if not found:
                print("请先将 HAR 保存到 private/captures/dorm.har 或 campus.har。")
                return 2
            print("报告位于 private/reports。只有一种场景也可先分析。")
        elif args.command == "credentials":
            store = CredentialStore()
            if args.action == "set":
                _set_credentials(store, log)
            elif args.action == "status":
                print("已保存凭据。" if store.load() else "尚未保存凭据。")
            else:
                store.delete()
                log.emit("credentials_updated")
                print("凭据已删除（或原本不存在）。")
        return 0
    except (HarError, ConfigError, CredentialError) as error:
        # These three exception classes exclusively use fixed messages in this package.
        print(str(error), file=sys.stderr)
        if log:
            log.emit("operation_failed", error=True, exit_code=2)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("操作已取消。", file=sys.stderr)
        return 130
    except Exception:
        print("操作失败。未输出原始异常，以防泄露认证信息；请反馈执行的步骤。", file=sys.stderr)
        if log:
            log.emit("operation_failed", error=True, exit_code=2)
        return 2
    finally:
        if log:
            log.close()
