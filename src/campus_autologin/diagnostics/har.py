"""Produce a structural report instead of trying to redact an arbitrary HAR.

Unknown strings (including parameter names, paths and hosts) are never copied to
output. Even innocently named fields can contain authentication secrets. Values
are compared only in memory; neither plaintext nor hashes leave this module.
"""

import base64
import json
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

MAX_BYTES = 50 * 1024 * 1024
MAX_ENTRIES = 10_000
MAX_FIELDS = 1000
MAX_DEPTH = 12

# Only these literal names may appear in reports. All other names become field_N.
ROLE_NAMES = {
    "account": {"username", "user", "user_name", "account", "userid", "user_id", "loginname",
                "ddddd", "login_name"},
    "password": {"password", "passwd", "pwd", "upass", "pass", "user_password"},
    "operator": {"operator", "carrier", "isp", "service", "serviceid", "service_id", "domain"},
    "client_ip": {"ip", "userip", "user_ip", "wlanuserip", "clientip", "client_ip"},
    "access_controller": {"ac_id", "acid", "acname", "ac_name", "wlanacname", "wlanacip",
                          "nasip", "nas_ip", "nasid", "nas_id"},
    "token_or_challenge": {"token", "csrf", "csrf_token", "_csrf", "csrftoken", "nonce",
                           "challenge", "access_token", "ticket", "state", "sessionid", "sid"},
    "captcha": {"captcha", "captchaid", "captcha_id", "verifycode", "vcode", "checkcode"},
    "encoded_payload": {"info", "chksum", "sign", "signature", "encryptedpassword", "encrypt"},
    "action": {"action", "method", "callback", "type", "login", "logout"},
    "timestamp": {"timestamp", "time", "_", "t"},
    "result": {"code", "result", "success", "error", "message", "msg", "ret_code"},
    "other": {"mac", "usermac", "wlanusermac", "os", "lang", "n", "double_stack", "redirect"},
}
NAME_ROLES = {name: role for role, names in ROLE_NAMES.items() for name in names}
MIME_TYPES = {
    "application/json", "application/x-www-form-urlencoded", "multipart/form-data",
    "text/html", "text/plain", "text/javascript", "application/javascript", "application/xml",
    "text/xml", "application/octet-stream", "text/css", "image/png", "image/jpeg",
}
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


class HarError(ValueError):
    pass


def read_har(path: Path) -> dict:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise HarError("HAR 超过 50 MB；请只录制一次校园网登录后重新导出。")
        data = json.loads(raw.decode("utf-8-sig"))
        entries = data["log"]["entries"]
        if not isinstance(entries, list) or not entries or len(entries) > MAX_ENTRIES:
            raise HarError("HAR 必须包含 1 到 10000 条请求。")
        if not all(isinstance(entry, dict) for entry in entries):
            raise HarError("HAR 请求记录格式不正确。")
        return data
    except HarError:
        raise
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, RecursionError):
        raise HarError("无法读取 HAR；请确认导出的是完整 HAR 文件。") from None


def _mime(value: object) -> str:
    if not isinstance(value, str):
        return "unknown"
    simple = value.split(";", 1)[0].strip().lower()
    return simple if simple in MIME_TYPES else "other"


def _json_fields(value: object, prefix: str = "", depth: int = 0) -> list[tuple[str, str]]:
    if depth > MAX_DEPTH:
        raise HarError("HAR JSON 嵌套过深；请缩小采集范围。")
    fields = []
    if isinstance(value, dict):
        for name, child in value.items():
            # Internal names stay in memory, only literal allowlisted leaf names are exported.
            fields.extend(_json_fields(child, str(name), depth + 1))
            if len(fields) > MAX_FIELDS:
                raise HarError("单个请求的字段过多。")
    elif isinstance(value, list):
        for child in value:
            fields.extend(_json_fields(child, prefix, depth + 1))
            if len(fields) > MAX_FIELDS:
                raise HarError("单个请求的字段过多。")
    else:
        fields.append((prefix, json.dumps(value, ensure_ascii=False, sort_keys=True)))
    return fields


def _pairs(value: object) -> list[tuple[str, str]]:
    if not isinstance(value, list) or len(value) > MAX_FIELDS:
        raise HarError("HAR 参数列表格式不正确或过大。")
    pairs = []
    for item in value:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise HarError("HAR 参数格式不正确。")
        pairs.append((item["name"], str(item.get("value", ""))))
    return pairs


def _parameters(request: dict, parsed) -> tuple[list[tuple[str, str, str]], str]:
    query = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=MAX_FIELDS)
    query.extend(_pairs(request.get("queryString", [])))
    # HAR usually duplicates URL query fields in queryString; preserve conflicting values.
    fields = [("query", name, value) for name, value in dict.fromkeys(query)]
    post = request.get("postData", {})
    if not isinstance(post, dict):
        raise HarError("HAR 请求正文格式不正确。")
    mime = _mime(post.get("mimeType"))
    text = post.get("text", "")
    if not isinstance(text, str):
        raise HarError("HAR 请求正文格式不正确。")
    if post.get("params"):
        fields.extend(("body", n, v) for n, v in _pairs(post["params"]))
        body_kind = "structured"
    elif text and mime == "application/x-www-form-urlencoded":
        fields.extend(("body", n, v) for n, v in parse_qsl(
            text, keep_blank_values=True, max_num_fields=MAX_FIELDS
        ))
        body_kind = "structured"
    elif text and mime == "application/json":
        try:
            fields.extend(("body", n, v) for n, v in _json_fields(json.loads(text)))
            body_kind = "structured"
        except (ValueError, RecursionError):
            body_kind = "opaque"
    else:
        body_kind = "opaque" if text else "none"
    if len(fields) > MAX_FIELDS:
        raise HarError("单个请求的字段过多。")
    return fields, body_kind


def analyze_har(path: Path, *, scenario: str) -> dict:
    if scenario not in {"dorm", "campus"}:
        raise HarError("场景必须是 dorm 或 campus。")
    data = read_har(path)
    hosts: dict[str, str] = {}
    endpoints: dict[tuple, str] = {}
    names: dict[str, str] = {}
    samples = defaultdict(list)
    records = []
    roles_total: Counter = Counter()
    try:
        for index, entry in enumerate(data["log"]["entries"]):
            request = entry["request"]
            response = entry["response"]
            if not isinstance(request, dict) or not isinstance(response, dict):
                raise HarError("HAR 缺少请求或响应结构。")
            parsed = urlsplit(request["url"])
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue
            host = parsed.hostname
            host_id = hosts.setdefault(host, f"host_{len(hosts) + 1}")
            endpoint_key = (parsed.scheme, host, parsed.port, parsed.path)
            endpoint_id = endpoints.setdefault(endpoint_key, f"endpoint_{len(endpoints) + 1}")
            parameters, body_kind = _parameters(request, parsed)
            fields = []
            for location, name, value in parameters:
                normalized = name.lower()
                role = NAME_ROLES.get(normalized, "unrecognized")
                label = normalized if normalized in NAME_ROLES else names.setdefault(
                    name, f"field_{len(names) + 1}"
                )
                fields.append({"location": location, "name": label, "role": role})
                samples[(endpoint_id, location, label)].append((index, value))
                roles_total[role] += 1
            roles = {f["role"] for f in fields}
            method = request.get("method", "unknown")
            method = method if method in METHODS else "unknown"
            # This is only prioritization for human review, never protocol/vendor detection.
            score = 4 * ("password" in roles) + 3 * ("account" in roles)
            score += 2 * ("operator" in roles) + int(method == "POST")
            score += 2 * any(word in parsed.path.lower() for word in ("login", "auth", "portal"))
            headers = request.get("headers", [])
            response_headers = response.get("headers", [])
            header_names = {n.lower() for n, _ in _pairs(headers)}
            response_names = {n.lower() for n, _ in _pairs(response_headers)}
            content = response.get("content", {})
            if not isinstance(content, dict):
                raise HarError("HAR 响应正文格式不正确。")
            content_text = content.get("text", "")
            response_fields = []
            if content_text and _mime(content.get("mimeType")) == "application/json":
                try:
                    if content.get("encoding") == "base64":
                        content_text = base64.b64decode(content_text, validate=True).decode("utf-8")
                    for name, _ in _json_fields(json.loads(content_text)):
                        label = name.lower() if name.lower() in NAME_ROLES else "unrecognized"
                        response_fields.append(label)
                except (ValueError, UnicodeError, RecursionError):
                    pass
            status = response.get("status")
            if type(status) is not int or not 0 <= status <= 599:
                status = None
            records.append({
                "entry_index": index, "host": host_id, "endpoint": endpoint_id,
                "scheme": parsed.scheme, "method": method, "status": status,
                "candidate_score": score, "fields": fields, "body_kind": body_kind,
                "response_mime": _mime(content.get("mimeType")),
                "response_body_present": bool(content.get("text")),
                "response_json_fields": sorted(set(response_fields)),
                "cookie_present": "cookie" in header_names or bool(request.get("cookies")),
                "authorization_present": "authorization" in header_names,
                "set_cookie_present": "set-cookie" in response_names or bool(response.get("cookies")),
                "redirect_present": bool(response.get("redirectURL")) or "location" in response_names,
            })
    except HarError:
        raise
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise HarError("HAR 结构不完整或不受支持；未生成部分报告。") from None
    observations = []
    for (endpoint, location, name), values in samples.items():
        distinct_requests = len({i for i, _ in values})
        variation = "insufficient_samples"
        if distinct_requests > 1:
            variation = "observed_change" if len({v for _, v in values}) > 1 else "same_in_capture"
        observations.append({
            "endpoint": endpoint, "location": location, "name": name,
            "request_count": distinct_requests, "observation": variation,
        })
    ranked = sorted(records, key=lambda item: (-item["candidate_score"], item["entry_index"]))
    return {
        "schema_version": 1, "scenario": scenario,
        "entry_count": len(data["log"]["entries"]), "http_entry_count": len(records),
        "host_count": len(hosts), "endpoint_count": len(endpoints),
        "candidate_count": sum(item["candidate_score"] >= 4 for item in records),
        "roles_seen": sorted(roles_total), "requests": ranked,
        "parameter_observations": observations,
        "privacy": "仅输出结构；所有参数值、未知名称、域名、路径、请求头值、正文均不输出。",
        "limitations": [
            "候选分数不是登录接口结论；单份 HAR 无法证明固定参数、加密算法或登录成功。",
            "同一文件中的值相同不表示它可硬编码；动态字段需跨会话验证。",
            "宿舍/校园网是采集者标注；运营商选择值和账号后缀需结合真实请求确认。",
            "报告不含原始接口地址，不能直接用于复现；原始 HAR 暂留本地供后续受控分析。",
        ],
    }
